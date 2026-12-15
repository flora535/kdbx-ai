"""Sign standalone macOS executables, using ad hoc signatures for development only."""
import argparse
import hashlib
from pathlib import Path
import subprocess

from macos_identity import certificate, requirement


def sign(path, identity=None):
    path = Path(path).resolve(strict=True)
    names = {"kda": "com.kdbx-ai.cli", "kdbx-ai-vault": "com.kdbx-ai.broker"}
    identifier = names[path.name]
    links = subprocess.check_output(["/usr/bin/otool", "-L", path], text=True)
    for line in links.splitlines()[1:]:
        library = line.strip().partition(" (")[0]
        if not library.startswith(("/System/Library/", "/usr/lib/")):
            raise ValueError(f"non-system library: {library}")
    signing = ["--sign", "-"]
    verify = []
    if identity is not None:
        leaf, chain = identity
        rule = requirement(identifier, leaf)
        signing = ["--sign", leaf, "--keychain", chain, "--timestamp=none",
                   "--requirements", "=designated => " + rule]
        verify = ["-R", "=" + rule]
    subprocess.run(["/usr/bin/codesign", "--force", *signing, "--options", "runtime",
                    "--identifier", identifier, path], check=True)
    subprocess.run(["/usr/bin/codesign", "--verify", "--strict", *verify, path], check=True)
    if identity and hashlib.sha1(certificate(path)).hexdigest() != leaf:
        raise ValueError("wrong_signer")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("child", type=Path)
    sign(parser.parse_args().child)
