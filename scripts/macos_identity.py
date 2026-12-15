"""Issue a project certificate and use it only in a temporary signing keychain."""
import base64
import contextlib
import hashlib
import os
from pathlib import Path
import secrets
import shlex
import subprocess
import tempfile

OPENSSL = "/opt/homebrew/opt/openssl@3/bin/openssl"


def run(*args, data=None, env=None):
    result = subprocess.run(args, input=data, env=env, stdout=subprocess.PIPE)
    if result.returncode:
        # Commands can contain passwords. Never include their arguments in a traceback.
        raise RuntimeError(f"{Path(args[0]).name} failed with status {result.returncode}")
    return result.stdout


def issue(name):
    # The entire password-protected PKCS#12 and random transport password are
    # stored as one environment secret. Only the public fingerprint is logged.
    with tempfile.TemporaryDirectory() as tmp:
        key, crt = Path(tmp) / "private.key", Path(tmp) / "public.crt"
        run(OPENSSL, "req", "-x509", "-newkey", "rsa:3072", "-sha256", "-noenc",
            "-days", "3650", "-subj", "/CN=" + name, "-keyout", key, "-out", crt,
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "keyUsage=critical,digitalSignature", "-addext", "extendedKeyUsage=critical,codeSigning")
        der = run(OPENSSL, "x509", "-in", crt, "-outform", "DER")
        password = secrets.token_hex(32)
        payload = run(OPENSSL, "pkcs12", "-export", "-inkey", key, "-in", crt,
                      "-passout", "stdin", "-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES",
                      "-macalg", "sha1", data=password.encode() + b"\n")
        return password + "." + base64.b64encode(payload).decode(), hashlib.sha256(der).hexdigest()


@contextlib.contextmanager
def signing_identity(secret, fingerprint):
    if os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted" or os.environ.get("RUNNER_OS") != "macOS":
        raise RuntimeError("A disposable hosted macOS runner is required")
    password, payload = secret.split(".", 1)
    raw = base64.b64decode(payload, validate=True)
    pem = run(OPENSSL, "pkcs12", "-nokeys", "-clcerts", "-passin", "env:PASS",
              data=raw, env={"PASS": password})
    der = run(OPENSSL, "x509", "-outform", "DER", data=pem)
    if hashlib.sha256(der).hexdigest() != fingerprint:
        raise ValueError("unexpected_signing_certificate")
    # codesign and the requirement language select a certificate by its SHA-1.
    leaf = hashlib.sha1(der).hexdigest()
    with tempfile.TemporaryDirectory() as tmp:
        p12, chain = Path(tmp) / "identity.p12", Path(tmp) / "sign.keychain-db"
        p12.write_bytes(raw)
        unlock = secrets.token_hex(32)
        previous = shlex.split(run("security", "list-keychains", "-d", "user").decode())
        run("security", "create-keychain", "-p", unlock, chain)
        try:
            run("security", "unlock-keychain", "-p", unlock, chain)
            run("security", "import", p12, "-k", chain, "-P", password, "-T", "/usr/bin/codesign")
            p12.unlink()
            run("security", "set-key-partition-list", "-S", "apple-tool:,apple:", "-s", "-k", unlock, chain)
            run("security", "list-keychains", "-d", "user", "-s", chain, *previous)
            yield leaf, chain
        finally:
            try:
                run("security", "list-keychains", "-d", "user", "-s", *previous)
            finally:
                run("security", "delete-keychain", chain)


def certificate(path):
    with tempfile.TemporaryDirectory() as tmp:
        prefix = Path(tmp) / "signer"
        run("/usr/bin/codesign", "-d", "--extract-certificates=" + str(prefix), path)
        return Path(str(prefix) + "0").read_bytes()


def requirement(identifier, leaf):
    return f'identifier "{identifier}" and certificate leaf = H"{leaf}"'
