"""Owner-only terminal setup; all password input belongs to sudo or the native child."""
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tempfile
import time

from . import __version__, broker
from .config import load_sites
from .mac_agent import enroll
from .protocol import Failure
from .setup_chrome import HOST, support_directory, extension_directory, register, unpacked_extension_id


def installed_cli():
    cli = (Path(sys.prefix) / "bin/kdbx-ai").resolve(strict=True)
    for path in (cli, *cli.parents):
        info = path.stat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise Failure("trusted_installation_required")
    return cli


def shown(path):
    return json.dumps(str(path), ensure_ascii=False).replace("\x7f", "\\u007f")


def explain(code):
    messages = {
        "agent_not_ready": "Keychain 已授权，后台服务尚未就绪。",
        "enrollment_cancelled": "已暂停 Keychain 授权。",
        "extension_prepare_failed": "Chrome 连接准备失败。请检查管理员授权。",
        "keychain_enrollment_failed": "Keychain 授权未完成。请确认系统的授权提示。",
        "launch_agent_failed": "Keychain 已授权，后台服务启动失败。",
        "password_confirmation_mismatch": "两次输入的密码库主密码不同。",
        "setup_requires_user_terminal": "请在登录用户的终端运行 kda。",
        "vault_authentication_failed": "无法用输入的主密码解锁密码库。",
        "vault_unreadable": "密码库无法读取。重新运行 kda 后可换选。",
    }
    print(f"\n  {messages.get(code, f'配置中断（{code}）。')}\n  运行 kda 继续。", flush=True)


def pick_vault(folder, pending):
    print("\n  1 / 2  选择密码库", flush=True)
    if pending:
        vault = Path(pending["vault"])
        print(f"\n  上次选择  {shown(vault)}", flush=True)
        choice = input("  [Enter] 继续  [N] 换选  [Q] 稍后继续  ").strip().lower()
        if not choice:
            # Creation can complete before the Keychain operation.
            return vault, pending["create"] and not os.path.lexists(vault)
        if choice != "n":
            raise Failure("setup_cancelled")
    while True:
        print("\n  1  使用已有密码库\n  2  新建密码库\n  Q  稍后继续", flush=True)
        choice = input("  选择 [1]  ").strip().lower() or "1"
        if choice == "q":
            raise Failure("setup_cancelled")
        if choice == "2":
            vault = folder / "vault.kdbx"
            if os.path.lexists(vault):
                print(f"  默认密码库已存在。请选择 1，输入 {shown(vault)}。", flush=True)
                continue
            return vault, True
        if choice != "1":
            continue
        selected = input("  密码库路径（可拖入终端，留空返回）  ").strip()
        if not selected:
            continue
        vault = Path(selected).expanduser()
        if not vault.is_file():
            try:
                parts = shlex.split(selected)
            except ValueError:
                parts = []
            if len(parts) == 1:
                vault = Path(parts[0]).expanduser()
        if not vault.is_symlink() and vault.is_file():
            return vault.resolve(strict=True), False
        print("  找不到可读的密码库，请检查路径。", flush=True)


def read_pending(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {}
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise Failure("unsafe_setup_progress")
        try:
            pending = json.loads(stream.read(65537))
            if (not isinstance(pending["create"], bool)
                    or any(not Path(pending[key]).is_absolute() for key in ("vault", "config", "key"))):
                raise ValueError
        except (KeyError, TypeError, ValueError):
            raise Failure("invalid_setup_progress") from None
        return pending


def save_pending(path, vault, create, config, key_path):
    fd, temporary = tempfile.mkstemp(prefix=".setup-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump({"vault": str(vault), "create": create, "config": str(config), "key": str(key_path)}, stream)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def broker_ready():
    try:
        return broker.call({"op": "status"}, timeout=0.5).get("status") == "ready"
    except Failure:
        return False


def setup(config, child, key_path, *, launch=False):
    if sys.platform != "darwin" or os.getuid() == 0 or not sys.stdin.isatty() or not sys.stdout.isatty():
        raise Failure("setup_requires_user_terminal")
    cli = installed_cli()
    folder = support_directory()
    folder.mkdir(parents=True, mode=0o700, exist_ok=True)
    info = folder.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise Failure("unsafe_setup_directory")
    folder.chmod(0o700)
    checkpoint = folder / "setup-pending.json"
    print(f"\n  KDBX AI {__version__}  ·  本机配置", flush=True)
    try:
        with broker.lock_task(folder / "setup.lock"):
            return configure(cli, folder, checkpoint, config, child, key_path, launch=launch)
    except (EOFError, KeyboardInterrupt):
        pass
    except Failure as error:
        if error.code != "setup_cancelled":
            raise
    print("\n  已安装 · 后台解锁待授权\n  运行 kda 继续。", flush=True)
    return {"ok": True, "status": "setup_paused"}


def configure(cli, folder, checkpoint, config, child, key_path, *, launch):
    pending = read_pending(checkpoint)
    if launch and not pending and broker_ready():
        print("\n  ✓ 后台解锁已就绪\n  kda entries  查找条目\n  kda --help   查看命令", flush=True)
        return {"ok": True, "status": "ready"}
    vault, create = pick_vault(folder, pending)
    if not create and (vault.is_symlink() or not vault.is_file()):
        raise Failure("vault_unreadable")
    config = Path(config or pending.get("config") or folder / "sites.json").expanduser().absolute()
    key_path = Path(key_path or pending.get("key") or folder / "native-host.key").expanduser().absolute()
    save_pending(checkpoint, vault, create, config, key_path)
    print(f"\n  2 / 2  授权后台解锁\n\n  密码库  {shown(vault)}", flush=True)
    print("  Keychain 将保存此密码库的解锁凭据。", flush=True)
    if input("  [Enter] 继续授权  [Q] 稍后继续  ").strip():
        raise Failure("setup_cancelled")

    try:
        fd = os.open(config, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, "w") as stream:
            stream.write("{}\n")
    config = config.resolve(strict=True)
    info = config.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise Failure("unsafe_site_config")
    load_sites(config)
    extension = extension_directory()
    print("\n  准备 Chrome 连接 · 如有提示，请输入 Mac 管理员密码。", flush=True)
    result = subprocess.run(["/usr/bin/sudo", "--", str(cli), "prepare-chrome",
                             "--config", str(config), "--output", str(extension)],
                            check=False, stdout=subprocess.DEVNULL)
    if result.returncode:
        raise Failure("extension_prepare_failed")
    extension_id = unpacked_extension_id(extension)
    print("  " + ("设置密码库主密码，再输入一次确认。" if create else "输入密码库主密码。"), flush=True)
    launcher = key_path.with_suffix("")
    manifest = Path.home() / "Library/Application Support/Google/Chrome/NativeMessagingHosts" / f"{HOST}.json"
    previous = {}
    for path in (launcher, launcher.with_suffix(".identity.json"), manifest):
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise Failure("unsafe_chrome_pairing")
        previous[path] = (path.read_bytes(), path.stat().st_mode & 0o777) if path.exists() else None
    committed = False
    try:
        register(extension_id, launcher, child=child, extension_dir=extension)
        reply = enroll(vault, config, child, key_path, create=create, reuse=bool(pending))
        committed = reply.get("ok") is True
    finally:
        if not committed:
            for path, saved in previous.items():
                if saved is None:
                    path.unlink(missing_ok=True)
                else:
                    fd, temporary = tempfile.mkstemp(dir=path.parent)
                    try:
                        with os.fdopen(fd, "wb") as stream:
                            stream.write(saved[0])
                        os.chmod(temporary, saved[1])
                        os.replace(temporary, path)
                    finally:
                        Path(temporary).unlink(missing_ok=True)
    if reply.get("ok"):
        reply.update(extension_id=extension_id, extension_dir=str(extension))
        print("\n  ✓ Keychain 已授权", flush=True)
        for _ in range(40):
            if broker_ready():
                break
            time.sleep(0.25)
        else:
            raise Failure("agent_not_ready")
        checkpoint.unlink()
        print("  ✓ 后台解锁已就绪", flush=True)
        print(f"\n  kda entries  查找条目\n  网页登录  在 chrome://extensions 加载或重载 {extension}", flush=True)
    elif reply.get("vault_created"):
        print(f"\n  密码库已创建并保留在 {shown(vault)}。", flush=True)
        explain(reply.get("error", "keychain_enrollment_failed"))
    return reply
