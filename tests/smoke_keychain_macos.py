"""Live macOS Keychain acceptance using an explicit disposable keychain."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile

from pykeepass import PyKeePass, create_database
from pykeepass.exceptions import CredentialsError
from test_password import Terminal, CURRENT, NEW, CONFIRM

OLD = "synthetic-old-鍵"
PASSWORD = "synthetic-new-密碼"


def preferences():
    default = subprocess.check_output(["security", "default-keychain", "-d", "user"], text=True).strip()
    search = shlex.split(subprocess.check_output(["security", "list-keychains", "-d", "user"], text=True))
    return default, search


def exercise(child, work):
    original = preferences()
    keychain = work / "isolated.keychain-db"
    vault = work / "synthetic.kdbx"
    database = create_database(vault, password=OLD)
    database.add_entry(database.root_group, "Fixture", "synthetic-user", "synthetic-entry-secret", "https://example.invalid/")
    database.save()
    vault.chmod(0o600)
    before = vault.read_bytes()

    def run(operation, ok=True, executable=child):
        result = subprocess.run([str(executable), operation, str(keychain), str(vault)], capture_output=True, timeout=20)
        assert OLD.encode() not in result.stdout and PASSWORD.encode() not in result.stdout, "master leaked"
        reply = json.loads(result.stdout)
        assert bool(reply.get("ok")) == ok and bool(result.returncode == 0) == ok, f"{operation}: {reply}"
        return reply

    def rotate(old, new=None, confirmation=None):
        terminal = Terminal(["rotate", keychain, vault], executable=child)
        try:
            terminal.answer(CURRENT, old)
            if new is not None:
                terminal.answer(NEW, new)
                terminal.answer(CONFIRM, confirmation)
            reply, status = terminal.result()
            for secret in (OLD, PASSWORD, "synthetic-entry-secret"):
                assert secret.encode() not in terminal.output, "terminal echoed a secret"
            return reply, status
        finally:
            terminal.close()

    try:
        run("seed")
        assert preferences()[0] == original[0], "fixture changed the default Keychain"
        assert len(run("check")["entries"]) == 1
        candidate = work / "next-core"
        shutil.copy2(child, candidate)
        subprocess.run(["codesign", "--force", "--sign", "-", "--identifier", "invalid.example.next-core",
                        str(candidate)], check=True, capture_output=True)
        assert run("check", ok=False, executable=candidate)["error"] == "keychain authorization required"
        run("reauthorize", executable=candidate)
        assert len(run("check", executable=candidate)["entries"]) == 1
        assert len(run("check")["entries"]) == 1, "new core overwrote the previous grant"
        denied, status = rotate("wrong-password")
        assert status == 1 and denied["error"] == "vault_authentication_failed"
        assert vault.read_bytes() == before and len(run("check")["entries"]) == 1
        denied, status = rotate(OLD, PASSWORD, "does-not-match")
        assert status == 1 and denied["error"] == "password_confirmation_mismatch"
        assert vault.read_bytes() == before and len(run("check")["entries"]) == 1
        result, status = rotate(OLD, PASSWORD, PASSWORD)
        assert status == 0 and result["password_changed"] and result["credential_updated"]
        assert Path(result["backup"]).read_bytes() == before
        PyKeePass(result["backup"], password=OLD)
        assert PyKeePass(vault, password=PASSWORD).entries[0].password == "synthetic-entry-secret"
        try:
            PyKeePass(vault, password=OLD)
        except CredentialsError:
            pass
        else:
            raise AssertionError("old password still unlocked the changed vault")
        assert len(run("check")["entries"]) == 1, "fresh process failed automatic unlock"
        assert run("wrong-scope", ok=False)["error"] == "keychain credential invalid"
        reader_source = work / "reader.c"
        reader_source.write_text('''#include <Security/Security.h>
#include <string.h>
int main(int argc,char**argv){SecKeychainSetUserInteractionAllowed(false);
SecKeychainRef k=0;if(SecKeychainOpen(argv[1],&k))return 2;UInt32 n=0;void*p=0;
const char s[]="com.kdbx-ai.unattended";
OSStatus e=SecKeychainFindGenericPassword(k,sizeof(s)-1,s,64,argv[2],&n,&p,0);
if(p){for(UInt32 i=0;i<n;++i)((volatile char*)p)[i]=0;SecKeychainItemFreeContent(0,p);}CFRelease(k);
return e==errSecInteractionNotAllowed||e==errSecAuthFailed||e==errSecUserCanceled?0:1;}
''')
        reader = work / "untrusted-reader"
        subprocess.run(["xcrun", "clang", str(reader_source), "-framework", "Security", "-framework", "CoreFoundation", "-o", str(reader)],
                       check=True, capture_output=True)
        signature = subprocess.run(["codesign", "-dvvv", str(child)], capture_output=True, check=True)
        cdhash = re.search(rb"^CDHash=([a-f0-9]+)$", signature.stderr, re.M)
        assert cdhash, "missing native signing identity"
        account = hashlib.sha256(os.fsencode(vault.resolve()) + b"\0" + bytes.fromhex(cdhash[1].decode())).hexdigest()
        denied = subprocess.run([str(reader), str(keychain), account], capture_output=True, timeout=20)
        assert denied.returncode == 0, "another executable read the Keychain item"
        assert len(run("lock-running")["entries"]) == 1, "running session failed after Keychain lock"
        assert run("check", ok=False)["error"] == "keychain authorization required"
        run("unlock")
        assert len(run("check")["entries"]) == 1
        print("Verified live Keychain: password rotation, fresh-process automatic unlock, encrypted old backup, "
              "wrong-password/mismatch safety, policy binding, locked-Keychain behavior and untrusted-reader denial.")
    finally:
        if keychain.exists():
            run("delete")
        assert preferences() == original, "default Keychain/search list changed"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--child", type=Path, required=True)
    args = parser.parse_args()
    if os.geteuid() == 0:
        raise SystemExit("Run Keychain acceptance as the logged-in Mac user.")
    with tempfile.TemporaryDirectory(prefix="kdbx-keychain-smoke-") as temporary:
        exercise(args.child.resolve(strict=True), Path(temporary))


if __name__ == "__main__":
    main()
