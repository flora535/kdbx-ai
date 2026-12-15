#!/usr/bin/env python3
"""Prepare a reviewed payload as an anonymous public commit, without pushing."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
from check_public_snapshot import check


def prepare(repo, payload, policy_path, scanner, parent=None, include_readme=False):
    repo, payload = repo.resolve(), payload.resolve()
    policy = json.loads(policy_path.read_text())
    # Keep the public export date without disclosing a developer's commit
    # time or time zone. Repeated preparations on the same UTC day agree.
    date = f'@{int(time.time()) // 86400 * 86400} +0000'
    environment = {key: value for key, value in os.environ.items() if not key.startswith(('GIT_', 'GITLEAKS_'))}
    environment.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null', GIT_NO_REPLACE_OBJECTS='1',
                       GIT_AUTHOR_NAME='KDBX AI Contributors', GIT_AUTHOR_EMAIL='contributors@kdbx-ai.invalid',
                       GIT_COMMITTER_NAME='KDBX AI Contributors', GIT_COMMITTER_EMAIL='contributors@kdbx-ai.invalid',
                       GIT_AUTHOR_DATE=date, GIT_COMMITTER_DATE=date)
    with tempfile.TemporaryDirectory(prefix='kda-public-index-') as temporary:
        environment['GIT_INDEX_FILE'] = str(Path(temporary) / 'index')

        def git(*args, data=None):
            return subprocess.run(['git', '-C', str(repo), *args], env=environment, input=data,
                                  stdin=subprocess.DEVNULL if data is None else None,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True).stdout

        if parent:
            check(repo, parent)
        git('read-tree', '--empty')
        for path in sorted(payload.rglob('*')):
            if path.is_symlink():
                raise ValueError('symlinks_are_not_public_payloads')
            if not path.is_file():
                continue
            relative = path.relative_to(payload).as_posix()
            if relative == 'README.md' and not include_readme:
                raise ValueError('readme_requires_explicit_inclusion')
            blob = git('hash-object', '-w', '--stdin', data=path.read_bytes()).decode().strip()
            mode = '100755' if path.stat().st_mode & 0o111 else '100644'
            git('update-index', '--add', '--cacheinfo', f'{mode},{blob},{relative}')
        tree = git('write-tree').decode().strip()
        arguments = ['commit-tree', tree, '-m', 'Publish source snapshot']
        if parent:
            arguments += ['-p', git('rev-parse', parent + '^{commit}').decode().strip()]
        commit = git(*arguments).decode().strip()
        result = check(repo, commit, denied=[value.encode() for value in policy.get('identifiers', [])],
                       forbidden_objects=set(policy.get('forbidden_objects', [])))
        subprocess.run([str(scanner.resolve()), 'git', str(repo), '--log-opts=' + commit,
                        '--redact', '--ignore-gitleaks-allow', '--no-banner'], env=environment, check=True, cwd=repo,
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, default=Path('.'))
    parser.add_argument('--payload', type=Path, required=True)
    parser.add_argument('--private-policy', type=Path, required=True)
    parser.add_argument('--gitleaks', type=Path, required=True)
    parser.add_argument('--parent', help='Previous public commit; omit only for the first publication')
    parser.add_argument('--include-readme', action='store_true')
    args = parser.parse_args()
    try:
        result = prepare(args.repo, args.payload, args.private_policy, args.gitleaks, args.parent, args.include_readme)
        print(json.dumps(result))
        return 0
    except (ValueError, OSError, subprocess.SubprocessError):
        print('Snapshot preparation failed; no public ref was moved and nothing was pushed.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
