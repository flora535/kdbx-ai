#!/usr/bin/env python3
"""Validate the complete history and payload of a publication snapshot."""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
from urllib.parse import quote

IDENTITY = b'KDBX AI Contributors <contributors@kdbx-ai.invalid>'
REPOSITORY = 'flora535/kdbx-ai'
EMAIL = re.compile(rb'[A-Za-z0-9_.+%-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})')
EXAMPLE_DOMAINS = {b'example.com', b'example.invalid', b'example.test', b'kdbx-ai.invalid'}
HOME = re.compile(rb'/(?:Users|home|var/home)/[^/\s"\x27]+|[A-Za-z]:[\\/]Users[\\/][^/\\\s"\x27]+')
SECRET = re.compile(rb'(?:ghp_|github_pat_|glpat-|xox[baprs]-|sk_live_|AKIA)[A-Za-z0-9_-]{16,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----')
BLOCKED_DIRECTORIES = {'.git', '.venv', '__pycache__', 'build', 'target', 'work', 'logs', 'dist', '.codex', '.agents', '.ccc'}
BLOCKED_SUFFIXES = {'.kdbx', '.key', '.pem', '.p12', '.pfx', '.har', '.cast', '.log', '.mp4', '.mov', '.zip', '.gz', '.bundle'}


def git_environment():
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith(('GIT_', 'GITLEAKS_'))}
    environment.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null', GIT_NO_REPLACE_OBJECTS='1')
    return environment


def git(repo, *args):
    environment = git_environment()
    return subprocess.check_output(['git', '-C', str(repo), *args], env=environment,
                                   stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def reject(reason, path=''):
    raise ValueError(reason + (':' + path if path else ''))


def inspect_text(data, path, denied):
    if HOME.search(data):
        reject('personal_home_path', path)
    if SECRET.search(data):
        reject('credential_pattern', path)
    for match in EMAIL.finditer(data):
        if match[0] == b'git' + b'@github.com' and data[match.end():].startswith(b':'):
            continue
        domain = match[1].lower()
        if domain not in EXAMPLE_DOMAINS:
            reject('non_example_email', path)
    for term in denied:
        forms = (term, base64.b64encode(term), term.hex().encode(), quote(term.decode(), safe='').encode())
        if any(form.lower() in data.lower() for form in forms if form):
            reject('private_identifier', path)


def check_png(data, path):
    if not data.startswith(b'\x89PNG\r\n\x1a\n'):
        reject('invalid_image', path)
    offset = 8
    while offset + 12 <= len(data):
        size = struct.unpack('>I', data[offset:offset + 4])[0]
        kind = data[offset + 4:offset + 8]
        if kind in {b'tEXt', b'zTXt', b'iTXt', b'eXIf'}:
            reject('image_metadata', path)
        offset += size + 12
        if kind == b'IEND':
            if offset != len(data):
                reject('invalid_image', path)
            return
    reject('invalid_image', path)


def check(repo, ref='HEAD', denied=(), forbidden_objects=()):
    if git(repo, 'cat-file', '-t', ref).strip() == b'tag':
        reject('annotated_tags_are_not_public_snapshots')
    commit = git(repo, 'rev-parse', '--verify', ref + '^{commit}').decode().strip()
    history = git(repo, 'rev-list', commit).decode().splitlines()
    for oid in history:
        raw = git(repo, 'cat-file', 'commit', oid)
        headers, message = raw.split(b'\n\n', 1)
        lines = headers.splitlines()
        if (any(not line.startswith((b'tree ', b'parent ', b'author ', b'committer ')) for line in lines)
                or any(sum(line.startswith(role) for line in lines) != 1
                       for role in (b'tree ', b'author ', b'committer '))):
            reject('unexpected_commit_metadata')
        if sum(line.startswith(b'parent ') for line in lines) > 1:
            reject('merge_commit')
        for role in (b'author ', b'committer '):
            field = next(line[len(role):] for line in lines if line.startswith(role))
            if not re.fullmatch(re.escape(IDENTITY) + rb' [0-9]+ \+0000', field):
                reject('non_anonymous_commit')
        if any(line.startswith((b'gpgsig', b'mergetag', b'encoding')) for line in lines):
            reject('unexpected_commit_metadata')
        inspect_text(message, 'commit-message', denied)
    seen = set()
    for oid in history:
        for row in git(repo, 'ls-tree', '-rz', '--full-tree', oid).split(b'\0'):
            if not row:
                continue
            metadata, raw_path = row.split(b'\t', 1)
            mode, kind, object_id = metadata.decode().split()
            path = raw_path.decode('utf-8')
            relative = Path(path)
            inspect_text(raw_path, path, denied)
            if (mode not in {'100644', '100755'} or kind != 'blob'
                    or set(relative.parts) & BLOCKED_DIRECTORIES
                    or relative.name.lower().endswith(tuple(BLOCKED_SUFFIXES))
                    or relative.name.startswith('.env') and relative.name != '.env.example'
                    or relative.name in {'.gitleaks.toml', '.gitleaksignore'}
                    or '.keychain' in relative.name.lower()
                    or relative.name == 'sites.local.json'):
                reject('unpublishable_file', path)
            if object_id in forbidden_objects:
                reject('unapproved_object', path)
            if object_id in seen:
                continue
            seen.add(object_id)
            content = git(repo, 'cat-file', 'blob', object_id)
            if len(content) > 2 * 1024 * 1024:
                reject('oversized_file', path)
            if relative.suffix.lower() == '.png':
                check_png(content, path)
            else:
                try:
                    content.decode('utf-8')
                except UnicodeDecodeError:
                    reject('binary_payload', path)
                if b'\0' in content:
                    reject('binary_payload', path)
                inspect_text(content, path, denied)
    return {'commit': commit, 'commits': len(history), 'blobs': len(seen)}


def check_push(repo, rows, remote='origin', url=None, **policy):
    if remote != 'origin' or url not in {f'git@github.com:{REPOSITORY}.git', f'https://github.com/{REPOSITORY}.git'}:
        reject('unapproved_remote')
    public = git(repo, 'rev-parse', 'refs/heads/public').decode().strip()
    for row in rows.splitlines():
        local_ref, local_oid, remote_ref, remote_oid = row.split()
        if (local_ref != 'refs/heads/public' or remote_ref != 'refs/heads/main'
                or local_oid != public):
            reject('only_public_to_main_is_allowed')
        if remote_oid != '0' * 40:
            result = subprocess.run(['git', '-C', str(repo), 'merge-base', '--is-ancestor', remote_oid, public], env=git_environment(), capture_output=True)
            if result.returncode:
                reject('remote_is_not_public_ancestor')
    if not rows.strip():
        return {'no_updates': True}
    return check(repo, public, **policy)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, default=Path('.'))
    parser.add_argument('--ref', default='HEAD')
    parser.add_argument('--push-input', type=Path)
    parser.add_argument('--push-remote')
    parser.add_argument('--push-url')
    parser.add_argument('--all-refs', action='store_true')
    parser.add_argument('--private-policy', type=Path)
    parser.add_argument('--gitleaks', type=Path, required=True)
    args = parser.parse_args()
    try:
        private = json.loads(args.private_policy.read_text()) if args.private_policy else {}
        policy = {'denied': [s.encode() for s in private.get('identifiers', [])],
                  'forbidden_objects': set(private.get('forbidden_objects', []))}
        result = (check_push(args.repo, args.push_input.read_text(), args.push_remote, args.push_url, **policy)
                  if args.push_input else check(args.repo, args.ref, **policy))
        if args.all_refs:
            for ref in git(args.repo, 'for-each-ref', '--format=%(refname)').decode().splitlines():
                check(args.repo, ref, **policy)
        if args.gitleaks and 'commit' in result:
            environment = git_environment()
            subprocess.run([str(args.gitleaks.resolve()), 'git', str(args.repo.resolve()),
                            '--log-opts=' + result['commit'], '--redact', '--ignore-gitleaks-allow',
                            '--no-banner'], env=environment, check=True)
        print(json.dumps({'ok': True, **result}))
        return 0
    except (ValueError, OSError, UnicodeError, StopIteration, subprocess.SubprocessError):
        # Deliberately omit file contents, identifiers and command stderr.
        print('Public snapshot check failed. Inspect the candidate locally.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
