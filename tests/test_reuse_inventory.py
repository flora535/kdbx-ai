"""Keep the source inventory and the generated browser module reproducible."""
import hashlib
import json
import os
from pathlib import Path
import re
import tarfile
import unittest

from scripts.sync_browser import generate
from scripts.upstream import version as parse_version

ROOT = Path(__file__).resolve().parents[1]


class InventoryTests(unittest.TestCase):
    def test_browser_sources(self):
        self.assertEqual((ROOT / "kdbx_ai/keepassxc-form.mjs").read_text(), generate())

    def test_reviewed_upstream_inventory(self):
        lock = json.loads((ROOT / "keepassxc/upstream.json").read_text())
        version = lock["version"]
        archive = ROOT / "build/sources" / f"keepassxc-{version}.tar.gz"
        if not archive.exists() and os.getenv("GITHUB_ACTIONS") != "true":
            self.skipTest("Requires the pinned KeePassXC archive")
        self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), lock["sha256"])
        src = Path(f"keepassxc-{version}/src")
        with tarfile.open(archive, "r:gz") as files:
            commands = files.extractfile(str(src / "cli/Command.cpp")).read().decode()
            core_files = [path.stem for path in map(Path, files.getnames())
                          if path.parent == src / "core" and path.suffix == ".cpp"]
        cli = (ROOT / "docs/keepassxc-cli-reuse.md").read_text()
        registered = re.findall(r's_commands\.insert\(QStringLiteral\("([^"]+)"\).*?new (\w+)\(', commands)
        reviewed = re.findall(r"^\| `([\w-]+)` \| (\w+)\.cpp \|", cli, re.M)
        self.assertTrue(registered)
        self.assertCountEqual(registered, reviewed)
        core = (ROOT / "docs/keepassxc-core-reuse.md").read_text()
        inventory = [name for row in core.splitlines() if re.match(r"^\| C(0[1-9]|1[0-3]) \|", row)
                     for name in row.split("|")[2].split("`")[1::2]]
        if parse_version(version) >= (2, 8, 0):
            for moved in ("HibpDownloader", "MacPasteboard", "NetworkManager", "UrlTools"):
                inventory.remove(moved)
            inventory.append("EntryPlaceholders")
        self.assertCountEqual(core_files, inventory)
