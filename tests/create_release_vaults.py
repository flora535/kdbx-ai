"""Create synthetic vaults on a disposable release runner."""
import os
import shutil
from pathlib import Path

from pykeepass import create_database, PyKeePass

if os.environ.get('GITHUB_ACTIONS') != 'true':
    raise SystemExit('Use a disposable GitHub runner.')
path = Path(os.environ['RUNNER_TEMP']) / 'existing vault.kdbx'
db = create_database(path, password='synthetic-vault-only')
db.add_entry(db.root_group, 'Shared account', 'synthetic-personal', 'synthetic-entry-personal')
db.save()
second = path.with_name('work vault.kdbx')
shutil.copyfile(path, second)
work = PyKeePass(second, password='synthetic-vault-only')
work.entries[0].username = 'synthetic-work'
work.entries[0].password = 'synthetic-entry-work'
work.password = 'synthetic-work-only'
work.save()
path.chmod(0o600)
second.chmod(0o600)
