"""Sign a standalone macOS broker that links only macOS system libraries."""

import argparse
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("child", type=Path)
    child = str(parser.parse_args().child.resolve(strict=True))

    links = subprocess.check_output(["/usr/bin/otool", "-L", child], text=True)
    for line in links.splitlines()[1:]:
        library = line.strip().partition(" (")[0]
        if not library.startswith(("/System/Library/", "/usr/lib/")):
            parser.error(f"non-system library: {library}")
    identifier = "com.kdbx-ai.cli" if Path(child).name == "kda" else "com.kdbx-ai.broker"
    subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", "--options", "runtime",
                    "--identifier", identifier, child], check=True)
    subprocess.run(["/usr/bin/codesign", "--verify", "--strict", child], check=True)


if __name__ == "__main__":
    main()
