#!/usr/bin/env python3
"""Git push transport for checked, anonymous source snapshots."""
import contextlib
import difflib
import fcntl
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib

sys.dont_write_bytecode = True
from check_public_snapshot import check
from publish_snapshot import prepare

PUBLIC = 'refs/heads/public'
MAIN = 'refs/heads/main'
ZERO = '0' * 40


class Stopped(Exception):
    pass


def environment():
    result = {k: v for k, v in os.environ.items() if not k.startswith(('GIT_', 'GITLEAKS_'))}
    result.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null',
                  GIT_NO_REPLACE_OBJECTS='1', GIT_TERMINAL_PROMPT='0')
    return result


def git(repo, *args, data=None):
    return subprocess.run(['git', '-C', str(repo), '-c', 'core.hooksPath=/dev/null', *args],
                          input=data, stdin=subprocess.DEVNULL if data is None else None,
                          env=environment(), stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, check=True).stdout


def oid(repo, ref):
    return git(repo, 'rev-parse', '--verify', ref).decode().strip()


def atomic_json(path, value):
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as output:
        json.dump(value, output)
        output.flush()
        os.fsync(output.fileno())
        temporary = Path(output.name)
    temporary.chmod(0o600)
    os.replace(temporary, path)


def translate(content, original, reviewed):
    if content == original:
        return reviewed
    if content == reviewed:
        return content
    old, new = original.splitlines(keepends=True), reviewed.splitlines(keepends=True)
    for kind, a, b, c, d in difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes():
        if kind == 'equal':
            continue
        before, after = b''.join(old[a:b]), b''.join(new[c:d])
        if before:
            content = content.replace(before, after)
        elif after not in content:
            anchor = old[a - 1] if a else (old[0] if old else b'')
            if not anchor or anchor not in content:
                raise Stopped('A reviewed sanitization rule no longer applies.')
            content = content.replace(anchor, anchor + after if a else after + anchor, 1)
    return content


class Publisher:
    def __init__(self, repo, control):
        self.repo, self.control = Path(repo).resolve(), Path(control).resolve()
        self.config = json.loads((self.control / 'automatic.json').read_text())
        common = Path(git(self.repo, 'rev-parse', '--path-format=absolute', '--git-common-dir').decode().strip())
        if common.resolve() != self.control.parent:
            raise Stopped('This checkout is not configured for snapshot publishing.')
        if git(self.repo, 'rev-parse', '--is-shallow-repository').strip() != b'false':
            raise Stopped('Snapshot publishing requires complete local history.')
        if (common / 'info/grafts').exists():
            raise Stopped('History grafts are not supported for publication.')
        self.target = self.config['destination']
        self.policy = self.control / 'private-policy.json'
        self.scanner = self.control / 'gitleaks'
        if hashlib.sha256(self.scanner.read_bytes()).hexdigest() != self.config['scanner_sha256']:
            raise Stopped('The configured secret scanner changed.')

    @contextlib.contextmanager
    def lock(self):
        with (self.control / 'automatic.lock').open('a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Stopped('Another snapshot publication is running.') from None
            yield

    def remote_tip(self):
        # Never use the private repository's URL rewrites or credential settings.
        with tempfile.TemporaryDirectory(prefix='kda-remote-check-') as temporary:
            folder = Path(temporary)
            git(folder, 'init', '--bare', '--template=', str(folder / 'lookup.git'))
            git(folder / 'lookup.git', 'remote', 'add', 'origin', self.target)
            output = git(folder / 'lookup.git', '-c', 'credential.helper=', '-c',
                         'credential.helper=!gh auth git-credential', 'ls-remote', self.target)
        refs = dict((ref, value) for value, ref in (line.split() for line in output.decode().splitlines()))
        if set(refs) - {'HEAD', MAIN} or MAIN not in refs:
            raise Stopped('The destination contains unexpected refs.')
        return refs[MAIN]

    def preflight(self, source=None):
        source = source or oid(self.repo, 'HEAD')
        # Policy is installed outside the source tree. A merge or branch rename
        # must not remove a freeze, and shared stable ancestors must stay usable.
        freeze = self.config['freeze']
        commits, blobs = freeze['commits'], freeze['blobs']
        if (not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', freeze['version'])
                or not isinstance(freeze['branches'], list) or not freeze['branches']
                or not all(isinstance(ids, list) and ids and all(re.fullmatch('[0-9a-f]{40}', x) for x in ids)
                           for ids in (commits, blobs))):
            raise Stopped('Invalid local freeze policy.')
        branch = git(self.repo, 'rev-parse', '--symbolic-full-name', 'HEAD').decode().strip()
        version = tomllib.loads(git(self.repo, 'show', source + ':Cargo.toml').decode())['package']['version']
        if (branch in freeze['branches'] or re.split(r'[-+]', version, 1)[0] == freeze['version']
                or not set(commits).isdisjoint(git(self.repo, 'rev-list', source).decode().splitlines())):
            raise Stopped('This development line is frozen. No source was uploaded.')
        return source

    def export(self, source, folder):
        entries = {}
        for row in git(self.repo, 'ls-tree', '-rz', '--full-tree', source).split(b'\0'):
            if not row:
                continue
            info, raw_name = row.split(b'\t', 1)
            mode, kind, blob = info.decode().split()
            name = raw_name.decode()
            if blob in self.config['freeze']['blobs']:
                raise Stopped('Snapshot contains a frozen upgrade file. No source was uploaded.')
            if name in self.config['omit']:
                continue
            if mode not in {'100644', '100755'} or kind != 'blob':
                raise Stopped('A source entry is not a regular file.')
            if name.startswith('/') or '\\' in name or any(p in {'', '.', '..', '.git'} for p in name.split('/')):
                raise Stopped('A source path is not publishable.')
            if int(git(self.repo, 'cat-file', '-s', blob)) > 2 * 1024 * 1024:
                raise Stopped('A source file is too large to publish.')
            content = git(self.repo, 'cat-file', 'blob', blob)
            rule = self.config['translations'].get(name)
            if rule:
                content = translate(content, git(self.repo, 'cat-file', 'blob', rule['original']),
                                    git(self.repo, 'cat-file', 'blob', rule['reviewed']))
            entries[name] = (mode, content)
        for name, expected_blob in self.config.get('required_files', {}).items():
            expected = git(self.repo, 'cat-file', 'blob', expected_blob)
            if name in entries and entries[name] != ('100644', expected):
                raise Stopped('Publication controls differ from the reviewed configuration.')
            entries[name] = ('100644', expected)
        for name, (mode, content) in entries.items():
            path = folder / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            path.chmod(0o755 if mode == '100755' else 0o644)

    def finish(self, receipt):
        # Only this already-scanned public bundle crosses into the private ODB.
        git(self.repo, 'bundle', 'unbundle', str(self.control / 'pending.bundle'))
        current = oid(self.repo, PUBLIC)
        if current != receipt['commit']:
            if current != receipt['parent']:
                raise Stopped('The local public ref changed; the checked receipt was retained.')
            git(self.repo, 'update-ref', PUBLIC, receipt['commit'], current)
        git(self.repo, 'update-ref', 'refs/remotes/origin/main', receipt['commit'])
        atomic_json(self.control / 'last-push.json', receipt)
        (self.control / 'pending.json').unlink(missing_ok=True)
        (self.control / 'pending.bundle').unlink(missing_ok=True)

    def recover(self):
        journal = self.control / 'pending.json'
        if not journal.exists():
            return
        receipt = json.loads(journal.read_text())
        bundle = self.control / 'pending.bundle'
        if not bundle.exists() or hashlib.sha256(bundle.read_bytes()).hexdigest() != receipt['bundle_sha256']:
            raise Stopped('The previous publication receipt needs local recovery.')
        actual = self.remote_tip()
        if actual == receipt['commit']:
            self.finish(receipt)
        elif actual == receipt['parent']:
            journal.unlink()
            bundle.unlink()
        else:
            raise Stopped('The destination changed after an interrupted publication.')

    def publish(self, source, dry_run=False):
        with self.lock():
            if not dry_run:
                self.recover()
            self.preflight(source)
            parent = oid(self.repo, PUBLIC)
            check(self.repo, parent)
            with tempfile.TemporaryDirectory(prefix='kda-publish-') as temporary:
                folder = Path(temporary)
                payload, transport = folder / 'payload', folder / 'transport.git'
                payload.mkdir()
                self.export(source, payload)
                git(self.repo, 'bundle', 'create', str(folder / 'parent.bundle'), PUBLIC)
                git(self.repo, 'init', '--bare', '--template=', str(transport))
                git(transport, 'remote', 'add', 'origin', self.target)
                git(transport, 'fetch', '--no-tags', str(folder / 'parent.bundle'), PUBLIC + ':' + PUBLIC)
                policy = json.loads(self.policy.read_text())
                # Newly created private commit IDs must not become public provenance.
                private_ids = git(self.repo, 'rev-list', '--all', source, '--not', parent).decode().splitlines()
                policy['identifiers'] = sorted(set(policy.get('identifiers', []) + private_ids))
                local_policy = folder / 'private-policy.json'
                local_policy.write_text(json.dumps(policy))
                local_policy.chmod(0o600)
                result = prepare(transport, payload, local_policy, self.scanner, parent=parent)
                candidate = result['commit']
                if oid(transport, candidate + '^{tree}') == oid(transport, parent + '^{tree}'):
                    candidate = parent
                git(transport, 'update-ref', PUBLIC, candidate, parent)
                if candidate != parent:
                    ancestry = git(transport, 'rev-list', '--parents', '-n', '1', candidate).decode().split()
                    if ancestry != [candidate, parent]:
                        raise Stopped('A snapshot must have exactly the previous public parent.')
                    git(transport, 'merge-base', '--is-ancestor', parent, candidate)
                git(transport, 'fsck', '--full', '--strict', '--no-reflogs', '--no-dangling')
                # No alternates, private refs or private ancestors are available to send-pack.
                if (transport / 'objects/info/alternates').exists():
                    raise Stopped('The public transport must be isolated.')
                actual = self.remote_tip()
                if actual != parent:
                    raise Stopped('Remote main differs from the checked public tip.')
                if oid(self.repo, PUBLIC) != parent or oid(self.repo, 'HEAD') != source:
                    raise Stopped('Source or public refs changed during checking; retry the push.')
                if dry_run or candidate == parent:
                    return parent, candidate
                git(transport, 'bundle', 'create', str(folder / 'candidate.bundle'), PUBLIC)
                bundle = folder / 'candidate.bundle'
                receipt = {'source': source, 'parent': parent, 'commit': candidate,
                           'bundle_sha256': hashlib.sha256(bundle.read_bytes()).hexdigest()}
                temporary_bundle = self.control / 'pending.bundle.tmp'
                with temporary_bundle.open('wb') as output:
                    output.write(bundle.read_bytes())
                    output.flush()
                    os.fsync(output.fileno())
                temporary_bundle.chmod(0o600)
                os.replace(temporary_bundle, self.control / 'pending.bundle')
                atomic_json(self.control / 'pending.json', receipt)
                try:
                    git(transport, '-c', 'credential.helper=', '-c',
                        'credential.helper=!gh auth git-credential', 'push', '--porcelain',
                        '--force-with-lease=' + MAIN + ':' + parent, self.target, PUBLIC + ':' + MAIN)
                except subprocess.SubprocessError:
                    if self.remote_tip() != candidate:
                        raise Stopped('The remote rejected the snapshot. Local public was not advanced.') from None
                if self.remote_tip() != candidate:
                    raise Stopped('The remote result could not be confirmed; the receipt was retained.')
                self.finish(receipt)
                return parent, candidate


def validate_request(repo, rows, source):
    if len(rows) != 1:
        raise Stopped('Only one snapshot update to main is allowed.')
    request = rows[0]
    if request.startswith('+') or ':' not in request:
        raise Stopped('Forced updates are not allowed.')
    local, remote = request.split(':', 1)
    if remote != MAIN or not local or local.startswith('refs/tags/') or oid(repo, local) != source:
        raise Stopped('Only the current committed HEAD can publish to main.')


def serve(publisher, remote, destination):
    if remote != 'origin' or destination != publisher.target:
        raise Stopped('Unconfigured publication destination.')
    dry_run, source = False, None
    for raw in sys.stdin:
        line = raw.rstrip('\n')
        if not line:
            return
        if line == 'capabilities':
            print('push\noption\nno-private-update\n', flush=True)
        elif line.startswith('option '):
            _, key, value = line.split(' ', 2)
            if key == 'dry-run' and value in {'true', 'false'}:
                dry_run = value == 'true'
                print('ok', flush=True)
            elif key in {'verbosity', 'progress', 'atomic'}:
                print('ok', flush=True)
            else:
                print('unsupported', flush=True)
        elif line == 'list for-push':
            source = publisher.preflight()
            # Source and public histories are deliberately unrelated. The helper,
            # rather than Git's source graph check, enforces the actual public FF.
            print('? ' + MAIN + '\n', flush=True)
        elif line.startswith('push '):
            rows = [line[5:]]
            complete = False
            for following in sys.stdin:
                if following == '\n':
                    complete = True
                    break
                if not following.startswith('push '):
                    raise Stopped('Unsupported push option.')
                rows.append(following.rstrip('\n')[5:])
            if not complete:
                raise Stopped('Incomplete push request; no snapshot was uploaded.')
            validate_request(publisher.repo, rows, source)
            before, after = publisher.publish(source, dry_run=dry_run)
            print('Dry run: snapshot checks passed; nothing uploaded.' if dry_run else 'Public snapshot: ' + after[:12], file=sys.stderr)
            # Git uses these actual public OIDs for status and tracking updates.
            print('ok ' + MAIN + '\noption old-oid ' + before + '\noption new-oid ' + after + '\n', flush=True)
        else:
            raise Stopped('Unsupported Git transport command.')


def main():
    try:
        repo = git(Path.cwd(), 'rev-parse', '--show-toplevel').decode().strip()
        common = Path(git(repo, 'rev-parse', '--path-format=absolute', '--git-common-dir').decode().strip())
        publisher = Publisher(repo, common / 'kda-publication')
        if len(sys.argv) == 4 and sys.argv[1] == '--pre-push':
            if sys.argv[2] != 'origin' or sys.argv[3] != 'kda-publish::' + publisher.target:
                raise Stopped('Unconfigured publication destination.')
            source = publisher.preflight()
            rows = [line.split() for line in sys.stdin.read().splitlines()]
            if any(len(row) != 4 or row[1] != source for row in rows):
                raise Stopped('The selected source changed; retry the push.')
            validate_request(repo, [row[0] + ':' + row[2] for row in rows], source)
            return 0
        if len(sys.argv) != 3:
            raise Stopped('Use git push to publish this checkout.')
        serve(publisher, sys.argv[1], sys.argv[2])
        return 0
    except Stopped as error:
        print('Publication stopped: ' + str(error), file=sys.stderr)
    except (OSError, TypeError, ValueError, KeyError, UnicodeError, subprocess.SubprocessError):
        print('Publication failed; inspect the local configuration or retained receipt.', file=sys.stderr)
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
