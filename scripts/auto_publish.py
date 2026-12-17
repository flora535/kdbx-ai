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
from check_public_snapshot import REPOSITORY, check
from publish_snapshot import prepare
import upstream

PUBLIC = 'refs/heads/public'
MAIN = 'refs/heads/main'
ANCHOR = 'refs/kda/last-core-sync'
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

    def remote_tip(self, *, dry_run=False, verified_tip=None):
        # Never use the private repository's URL rewrites or credential settings.
        with tempfile.TemporaryDirectory(prefix='kda-remote-check-') as temporary:
            folder = Path(temporary)
            git(folder, 'init', '--bare', '--template=', str(folder / 'lookup.git'))
            git(folder / 'lookup.git', 'remote', 'add', 'origin', self.target)
            output = git(folder / 'lookup.git', '-c', 'credential.helper=', '-c',
                         'credential.helper=!gh auth git-credential', 'ls-remote', self.target)
        refs = dict((ref, value) for value, ref in (line.split() for line in output.decode().splitlines()))
        self.verify_tags(refs, dry_run=dry_run, verified_tip=verified_tip)
        return refs[MAIN]

    def verify_tags(self, refs, *, dry_run=False, verified_tip=None):
        # Pin verified releases locally. A moved or missing pin is fatal.
        receipt = self.control / 'verified-tags.json'
        pinned = json.loads(receipt.read_text()) if receipt.exists() else {}
        approved = {**pinned, **self.config.get('release_tags', {})}
        tip = verified_tip or oid(self.repo, PUBLIC)
        extra = {name: value for name, value in refs.items() if name not in {'HEAD', MAIN}}
        if MAIN not in refs or any(extra.get(name) != commit for name, commit in approved.items()):
            raise Stopped('The destination contains unexpected refs.')
        for name, commit in extra.items():
            if (not re.fullmatch(r'refs/tags/v[0-9]+\.[0-9]+\.[0-9]+', name)
                    or not re.fullmatch('[0-9a-f]{40}', commit)):
                raise Stopped('Invalid release tag.')
            if name not in approved:
                if self.target != f'https://github.com/{REPOSITORY}.git':
                    raise Stopped('Unexpected release tag.')
                self.verify_release(name.removeprefix('refs/tags/'), commit)
                if refs[MAIN] != tip:
                    # Synchronization checks ancestry again after verifying the remote chain.
                    continue
                pinned[name] = commit
            git(self.repo, 'merge-base', '--is-ancestor', commit, tip)
            version = tomllib.loads(git(self.repo, 'show', commit + ':Cargo.toml').decode())['package']['version']
            if name != 'refs/tags/v' + version:
                raise Stopped('Release tag does not match its public version.')
        if not dry_run and extra != approved and refs[MAIN] == tip:
            atomic_json(receipt, pinned)

    def verify_release(self, tag, commit):
        release = self.lookup('releases/tags/' + tag)
        marker = re.escape(f'[Release checks](https://github.com/{REPOSITORY}/actions/runs/')
        runs = re.findall(marker + r'([1-9][0-9]*)\)', release.get('body') or '')
        if (release['draft'] or release['prerelease'] or release['tag_name'] != tag or len(runs) != 1):
            raise Stopped('Unverified release.')
        endpoint = 'actions/runs/' + runs[0]
        run = self.lookup(endpoint)
        if (run['head_sha'] != commit or run['head_branch'] != 'main' or run['event'] != 'workflow_dispatch'
                or run['path'] != '.github/workflows/cloud-release.yml' or run['conclusion'] != 'success'):
            raise Stopped('Mismatched release run.')
        jobs = self.lookup(endpoint + '/jobs')['jobs']
        for name in (f'Sign {tag} for production', 'signed-accept', 'publish'):
            if [j['conclusion'] for j in jobs if j['name'] == name] != ['success']:
                raise Stopped('Incomplete production release.')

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
        anchor = git(self.repo, 'for-each-ref', '--format=%(objectname)', ANCHOR).decode().strip()
        if anchor and anchor not in git(self.repo, 'rev-list', source).decode().splitlines():
            raise Stopped('This branch predates a verified core update. Integrate local main first.')
        return source

    def export(self, source, folder):
        entries = {}
        for row in git(self.repo, 'ls-tree', '-rz', '--full-tree', source).split(b'\0'):
            if not row:
                continue
            info, raw_name = row.split(b'\t', 1)
            mode, kind, blob = info.decode().split()
            name = raw_name.decode()
            if blob in self.config['freeze']['blobs'] and not (
                    name == upstream.LOCK and oid(self.repo, PUBLIC + ':' + name) == blob):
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

    @staticmethod
    def lookup(endpoint):
        return json.loads(subprocess.check_output(
            ['gh', 'api', f'repos/{REPOSITORY}/{endpoint}'], env=environment(),
            stdin=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=60))

    def clean_main(self, source):
        if (oid(self.repo, 'HEAD') != source or git(self.repo, 'symbolic-ref', 'HEAD').strip() != MAIN.encode()
                or git(self.repo, 'status', '--porcelain', '--untracked-files=normal')):
            raise Stopped('A core update is waiting. Run git sync-keepassxc on a clean local main.')
        for marker in ('MERGE_HEAD', 'CHERRY_PICK_HEAD', 'REVERT_HEAD', 'rebase-merge', 'rebase-apply', 'sequencer'):
            path = git(self.repo, 'rev-parse', '--git-path', marker).decode().strip()
            if (self.repo / path).exists():
                raise Stopped('Finish the current Git operation before synchronizing.')

    def import_verified(self, parent, tip):
        # Fetch in a fresh database so negotiation cannot advertise any private commit.
        with tempfile.TemporaryDirectory(prefix='kda-sync-') as temporary:
            bare = Path(temporary) / 'public.git'
            git(temporary, 'init', '--bare', '--template=', str(bare))
            git(bare, '-c', 'credential.helper=', '-c', 'credential.helper=!gh auth git-credential',
                'fetch', '--no-tags', self.target, MAIN + ':' + MAIN)
            if oid(bare, MAIN) != tip:
                raise Stopped('Public main changed during synchronization. Retry.')
            git(bare, 'merge-base', '--is-ancestor', parent, tip)
            policy = json.loads(self.policy.read_text())
            check(bare, tip, denied=[x.encode() for x in policy['identifiers']],
                  forbidden_objects=set(policy['forbidden_objects']))
            previous = parent
            for commit in git(bare, 'rev-list', '--reverse', parent + '..' + tip).decode().splitlines():
                upstream.verify_update(bare, previous, commit, self.lookup)
                previous = commit
            if previous != tip:
                raise Stopped('Missing verified public update.')
            subprocess.run([str(self.scanner), 'git', str(bare), '--log-opts=' + tip, '--redact',
                            '--ignore-gitleaks-allow', '--no-banner'], env=environment(), cwd=bare,
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
            bundle = str(Path(temporary) / 'verified.bundle')
            git(bare, 'bundle', 'create', bundle, MAIN)
            git(self.repo, 'bundle', 'unbundle', bundle)

    def sync(self, source, dry_run=False):
        parent, tip = oid(self.repo, PUBLIC), self.remote_tip(dry_run=dry_run)
        if parent == tip:
            return source
        if dry_run:
            raise Stopped('Public main advanced. Run git sync-keepassxc before a dry run.')
        self.clean_main(source)
        try:
            self.import_verified(parent, tip)
        except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError):
            raise Stopped('Public update or Actions acceptance could not be verified. Nothing was uploaded.') from None
        try:
            tree = git(self.repo, 'merge-tree', '--write-tree', '--merge-base=' + parent,
                       source, tip).decode().strip()
            changed = git(self.repo, 'diff', '--no-renames', '--name-only', '-z', source, tree).decode().split('\0')
            if set(changed) - {'', *upstream.PATHS}:
                raise ValueError('unexpected_path')
            expected = upstream.files_at(self.repo, tip)
            merged = upstream.files_at(self.repo, tree)
            for path in upstream.PATHS:
                if not git(self.repo, 'ls-tree', tree, '--', path).startswith(b'100644 blob '):
                    raise ValueError('unexpected_mode')
            version = expected['keepassxc/core-version.txt'].strip()
            if (any(merged[p] != expected[p] for p in (upstream.LOCK, *upstream.VERSION_FILES[2:]))
                    or tomllib.loads(merged['Cargo.toml'])['package']['version'] != version
                    or [p['version'] for p in tomllib.loads(merged['Cargo.lock'])['package']
                        if p['name'] == 'kda'] != [version]):
                raise ValueError('inconsistent_version')
        except (ValueError, KeyError, TypeError, subprocess.SubprocessError):
            raise Stopped('Core update conflicts with local changes. Resolve the version changes and retry git sync-keepassxc.') from None
        updated = source
        if tree != oid(self.repo, source + '^{tree}'):
            updated = git(self.repo, '-c', 'user.name=KDBX AI Contributors', '-c',
                          'user.email=contributors@kdbx-ai.invalid', 'commit-tree', tree, '-p', source,
                          '-m', 'Sync verified KeePassXC ' + json.loads(expected[upstream.LOCK])['version']).decode().strip()
        self.preflight(updated)
        if self.remote_tip(verified_tip=tip) != tip or oid(self.repo, PUBLIC) != parent:
            raise Stopped('Public main changed during synchronization. Retry.')
        self.clean_main(source)
        # A restart after the fast-forward merges the identical tree and only finishes the refs.
        if updated != source:
            git(self.repo, 'merge', '--ff-only', '--no-overwrite-ignore', '--no-autostash', updated)
        git(self.repo, 'update-ref', '--stdin', data=(
            f'verify {MAIN} {updated}\nupdate {PUBLIC} {tip} {parent}\n'
            f'update refs/remotes/origin/main {tip}\nupdate {ANCHOR} {updated}\n').encode())
        print('Verified and synchronized public update ' + tip[:12], file=sys.stderr)
        return updated

    def publish(self, source, dry_run=False):
        with self.lock():
            if not dry_run:
                self.recover()
            self.preflight(source)
            source = self.sync(source, dry_run)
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
                result = prepare(transport, payload, local_policy, self.scanner, parent=parent, include_readme=True)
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
                actual = self.remote_tip(dry_run=dry_run)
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
        if sys.argv[1:] == ['--sync-keepassxc']:
            with publisher.lock():
                publisher.recover()
                source = publisher.preflight()
                if publisher.sync(source) == source:
                    print('Local source is up to date.')
            return 0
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
