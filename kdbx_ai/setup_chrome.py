import json
import hashlib
import os
import re
import secrets
import shlex
import sys
import tempfile
from pathlib import Path

from .config import load_sites, origin
from .protocol import Failure
from . import __version__


HOST = "com.kdbx_ai.handoff"


def support_directory():
    return Path.home() / "Library/Application Support/KDBX AI"


def extension_directory():
    return Path("/Library/Application Support/KDBX AI/extension")


def unpacked_extension_id(directory):
    return hashlib.sha256(os.fsencode(directory.resolve())).hexdigest()[:32].translate(
        str.maketrans("0123456789abcdef", "abcdefghijklmnop"))


def prepare(config, output, version=__version__):
    sites = load_sites(config)
    output.mkdir(parents=True, exist_ok=True)
    permissions = set()
    settings = {}
    for key, site in sites.items():
        scheme, host, port = origin(site.success_url)
        permissions.add(f"{scheme}://{host}:{port}/*")
        settings[key] = site.browser_config()
    revision = version + "-" + hashlib.sha256(json.dumps(settings, sort_keys=True).encode()).hexdigest()[:16]
    # Chrome keeps the first copy of a service worker script it registered, so a
    # rebuilt extension can keep running old code after the files change. A new
    # script URL per release forces Chrome to load the files on disk.
    assets = {
        "sites": f"sites-{revision}.js",
        "guard": f"chrome-guard-{revision}.mjs",
        "login": f"chrome-login-{revision}.mjs",
        "form": f"keepassxc-form-{revision}.mjs",
        "worker": f"worker-{revision}.js",
    }
    manifest = {
        "manifest_version": 3,
        "name": "KDBX AI Private Login",
        "version": version,
        "incognito": "not_allowed",
        "background": {"service_worker": assets["worker"], "type": "module"},
        "permissions": ["nativeMessaging", "management", "storage", "scripting", "alarms", "debugger", "webRequest"],
        "host_permissions": sorted(permissions),
        "action": {"default_title": "Connect KDBX AI"},
    }
    files = {assets["sites"]: "export const sites = " + json.dumps(settings) + ";\n"}
    imports = {"sites.js": assets["sites"], "chrome-guard.mjs": assets["guard"],
               "chrome-login.mjs": assets["login"], "keepassxc-form.mjs": assets["form"]}
    for source in ("chrome-guard.mjs", "chrome-login.mjs", "keepassxc-form.mjs"):
        module = Path(__file__).with_name(source).read_text()
        for original, versioned in imports.items():
            module = module.replace(f'"./{original}"', f'"./{versioned}"')
        files[imports[source]] = module
    files["keepassxc-browser.LICENSE"] = Path(__file__).with_name("keepassxc-browser.LICENSE").read_text()
    worker = Path(__file__).with_name("extension.js").read_text()
    for original, versioned in imports.items():
        worker = worker.replace(f'"./{original}"', f'"./{versioned}"')
    files[assets["worker"]] = worker
    files["manifest.json"] = json.dumps(manifest, indent=2) + "\n"
    output.chmod(0o755)
    with tempfile.TemporaryDirectory(prefix=".kdbx-ai-extension-", dir=output.parent) as directory:
        staged = Path(directory)
        for name, contents in files.items():
            (staged / name).write_text(contents)
            (staged / name).chmod(0o644)
        # Publish the manifest last; existing workers retain their complete asset set.
        for name in files:
            os.replace(staged / name, output / name)


def register(extension_id, launcher, chrome_data=None, *, child=None, extension_dir=None):
    if not re.fullmatch(r"[a-p]{32}", extension_id):
        raise Failure("invalid_extension_id")
    if launcher is None:
        launcher = support_directory() / "native-host"
    launcher = launcher.resolve()
    launcher.parent.mkdir(parents=True, exist_ok=True)
    key_path = launcher.with_suffix(".key")
    if child is None:
        installed = Path(sys.prefix).parent / "libexec/kdbx-ai-vault"
        child = installed if installed.is_file() else Path("build/kdbx-ai-vault")
    executable = child.resolve(strict=True)
    release = executable.parent.parent
    if release.parent.name == "releases":
        executable = release.parent.parent / "current/libexec/kdbx-ai-vault"
    command = shlex.quote(str(executable))
    try:
        fd = os.open(key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(secrets.token_bytes(32))
    except FileExistsError:
        pass
    key = shlex.quote(str(key_path))
    launcher.write_text(f'#!/bin/sh\nexec {command} --chrome-host {key} {extension_id} "$@" 2>/dev/null\n')
    launcher.chmod(0o700)
    identity = {"extension_id": extension_id, "extension_dir": str((extension_dir or extension_directory()).resolve())}
    identity_path = launcher.with_suffix(".identity.json")
    identity_path.write_text(json.dumps(identity))
    identity_path.chmod(0o600)
    if chrome_data is None:
        chrome_data = Path.home() / "Library/Application Support/Google/Chrome"
    folder = chrome_data / "NativeMessagingHosts"
    folder.mkdir(parents=True, exist_ok=True)
    manifest = {
        "name": HOST,
        "description": "KDBX AI private login transport",
        "path": str(launcher),
        "type": "stdio",
        "allowed_origins": [f"chrome-extension://{extension_id}/"],
    }
    (folder / f"{HOST}.json").write_text(json.dumps(manifest, indent=2) + "\n")
