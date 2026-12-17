import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
import auto_publish as publication
import upstream


class AutomaticPushTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.repo, self.remote = self.root / 'private', self.root / 'destination.git'
        self.repo.mkdir()
        self.env = publication.environment()
        self.env.update(GIT_AUTHOR_NAME='Development contributor', GIT_AUTHOR_EMAIL='developer@example.invalid',
                        GIT_COMMITTER_NAME='Development contributor', GIT_COMMITTER_EMAIL='developer@example.invalid',
                        GIT_AUTHOR_DATE='2020-01-02T00:00:00+0000', GIT_COMMITTER_DATE='2020-01-02T00:00:00+0000')
        self.git('init', '--template=', '-b', 'development')
        (self.repo / 'Cargo.toml').write_text('[package]\nname="synthetic"\nversion="0.5.1"\n')
        (self.repo / 'core.txt').write_text('Accepted product\n')
        (self.repo / 'notes.txt').write_text('Public baseline\n')
        self.commit()
        clean = dict(self.env, GIT_AUTHOR_NAME='KDBX AI Contributors', GIT_AUTHOR_EMAIL='contributors@kdbx-ai.invalid',
                     GIT_COMMITTER_NAME='KDBX AI Contributors', GIT_COMMITTER_EMAIL='contributors@kdbx-ai.invalid',
                     GIT_AUTHOR_DATE='2000-01-01T00:00:00+0000', GIT_COMMITTER_DATE='2000-01-01T00:00:00+0000')
        public = self.run_git('commit-tree', self.git('rev-parse', 'HEAD^{tree}'), '-m', 'Publish source snapshot', env=clean).stdout.strip()
        self.git('update-ref', publication.PUBLIC, public)
        self.git('init', '--bare', '--template=', str(self.remote))
        self.git('push', str(self.remote), publication.PUBLIC + ':' + publication.MAIN)
        self.git('remote', 'add', 'origin', str(self.remote))
        self.git('fetch', 'origin')
        self.git('config', 'remote.origin.push', 'HEAD:' + publication.MAIN)
        self.git('config', 'remote.origin.pushurl', 'kda-publish::' + str(self.remote))
        self.git('config', 'push.followTags', 'false')
        self.control = self.repo / '.git/kda-publication'
        self.control.mkdir()
        for name in ('auto_publish.py', 'publish_snapshot.py', 'check_public_snapshot.py', 'upstream.py'):
            shutil.copyfile(SCRIPTS / name, self.control / name)
        self.scanner = self.control / 'gitleaks'
        self.scanner.write_text('#!/bin/sh\nexit 0\n')
        self.scanner.chmod(0o700)
        (self.control / 'private-policy.json').write_text(json.dumps({'identifiers': ['synthetic-private-marker'], 'forbidden_objects': []}))
        self.git('switch', '-c', 'upgrade')
        (self.repo / 'core.txt').write_text('Frozen upgrade implementation\n')
        self.commit()
        self.frozen = self.git('rev-parse', 'HEAD')
        self.git('switch', 'development')
        self.config = {'destination': str(self.remote), 'omit': [], 'translations': {},
                       'scanner_sha256': hashlib.sha256(self.scanner.read_bytes()).hexdigest(),
                       'freeze': {'version': '0.6.0', 'branches': ['refs/heads/upgrade'],
                                  'commits': [self.frozen], 'blobs': [self.git('rev-parse', 'upgrade:core.txt')]}}
        self.save_config()
        binary = self.root / 'bin'
        binary.mkdir()
        helper = binary / 'git-remote-kda-publish'
        helper.write_text('#!/bin/sh\nexec ' + shlex.quote(sys.executable) + ' -B ' + shlex.quote(str(self.control / 'auto_publish.py')) + ' "$@"\n')
        helper.chmod(0o700)
        self.env['PATH'] = str(binary) + os.pathsep + self.env['PATH']
        # A value that existed only in private history must never reach the remote.
        (self.repo / 'old-private.txt').write_text('Private historical content\n')
        self.commit('Private historical detail')
        self.private_blob = self.git('rev-parse', 'HEAD:old-private.txt')
        (self.repo / 'old-private.txt').unlink()
        (self.repo / 'notes.txt').write_text('Updated public content\n')
        self.commit('Private development detail')

    def run_git(self, *args, env=None):
        return subprocess.run(['git', '-C', str(self.repo), *args], env=env or self.env, capture_output=True, text=True)

    def git(self, *args):
        result = self.run_git(*args)
        if result.returncode:
            self.fail(result.stderr)
        return result.stdout.strip()

    def commit(self, message='Development change'):
        self.git('add', '--all')
        self.git('commit', '-m', message)

    def save_config(self):
        (self.control / 'automatic.json').write_text(json.dumps(self.config))

    def tip(self):
        return self.git('--git-dir=' + str(self.remote), 'rev-parse', publication.MAIN)

    def assert_stopped(self, result, before):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.tip(), before)
        self.assertEqual(self.git('rev-parse', publication.PUBLIC), before)

    def cloud_fixture(self):
        self.git('branch', '-m', 'main')
        self.git('config', 'alias.sync-keepassxc', '!git-remote-kda-publish --sync-keepassxc')
        files = {upstream.LOCK: json.dumps({'version': '2.7.12', 'sha256': '1' * 64}),
                 'Cargo.toml': '[package]\nname = "kda"\nversion = "0.5.1"\n',
                 'Cargo.lock': '[[package]]\nname = "kda"\nversion = "0.5.1"\n',
                 'kdbx_ai/__init__.py': '__version__ = "0.5.1"\n',
                 'keepassxc/core-version.txt': '0.5.0\n'}
        for name, content in files.items():
            path = self.repo / name
            path.parent.mkdir(exist_ok=True)
            path.write_text(content)
        self.commit()
        self.git('push')
        self.base = self.tip()
        self.private = self.git('rev-parse', 'HEAD')
        stub = self.root / 'bin/gh'
        stub.write_text('#!/bin/sh\nset -eu\n[ "$1" = api ]\ncase "$2" in */jobs) cat "$KDA_TEST_API/$2";; *) cat "$KDA_TEST_API/${2%/*}/info";; esac\n')
        stub.chmod(0o700)
        self.env['KDA_TEST_API'] = str(self.root / 'mock')
        self.advance_cloud('2.8.0', upstream.REVIEWED_2_8_0_SHA256, '123')
        self.config['freeze']['blobs'].append(self.git('--git-dir=' + str(self.remote), 'rev-parse',
                                                       self.tip() + ':' + upstream.LOCK))
        self.save_config()

    def advance_cloud(self, release, digest, run):
        parent = self.tip()
        commit = upstream.candidate(self.remote, parent, release, digest, run, '1', '1767225600')
        self.git('--git-dir=' + str(self.remote), 'update-ref', publication.MAIN, commit, parent)
        root = Path(self.env['KDA_TEST_API']) / 'repos' / publication.REPOSITORY / 'actions/runs' / run / 'attempts'
        (root / '1').mkdir(parents=True)
        info = dict(id=int(run), run_attempt=1, path=upstream.WORKFLOW, head_branch='main', run_started_at='2026-01-01T00:00:00Z',
                    head_sha=parent, event='schedule', conclusion='success')
        (root / 'info').write_text(json.dumps(info))
        self.jobs = root / '1/jobs'
        self.jobs.write_text(json.dumps({'jobs': [dict(name=name, conclusion='success') for name in
                                                   ('prepare', 'linux / build', 'macos', 'baseline', 'Publish ' + commit)]}))

    def test_push_syncs_before_export_and_preserves_private_history(self):
        self.cloud_fixture()
        cloud = self.tip()
        (self.repo / 'notes.txt').write_text('Parallel local work\n')
        self.commit('Keep this message private')
        private = self.git('rev-parse', 'HEAD')
        self.git('push')
        self.assertEqual(self.git('rev-parse', 'HEAD^'), private)
        self.assertEqual(self.git('--git-dir=' + str(self.remote), 'rev-parse', self.tip() + '^'), cloud)
        self.assertEqual(self.git('rev-parse', 'HEAD^{tree}'), self.git('rev-parse', 'public^{tree}'))
        self.assertEqual(self.git('show', 'public:notes.txt'), 'Parallel local work')
        self.assertEqual(self.git('show', 'HEAD:keepassxc/core-version.txt'), '0.5.2')
        self.assertNotEqual(self.run_git('--git-dir=' + str(self.remote), 'cat-file', '-e', private).returncode, 0)

    def test_sync_multiple_updates_then_noop_and_reject_stale_branch(self):
        self.cloud_fixture()
        self.advance_cloud('2.8.1', '2' * 64, '124')
        self.advance_cloud('2.10.0', '3' * 64, '125')
        self.advance_cloud('3.0.0', '4' * 64, '126')
        cloud = self.tip()
        self.git('sync-keepassxc')
        self.assertEqual(self.git('rev-parse', 'public'), cloud)
        self.assertEqual(self.git('show', 'HEAD:keepassxc/core-version.txt'), '0.5.5')
        self.assertEqual(json.loads(self.git('show', 'HEAD:' + upstream.LOCK)),
                         {'version': '3.0.0', 'sha256': '4' * 64})
        synced = self.git('rev-parse', 'HEAD')
        self.git('push')
        self.git('sync-keepassxc')
        self.assertEqual(self.git('rev-parse', 'HEAD'), synced)
        self.git('switch', '-c', 'old-work', self.private)
        self.assert_stopped(self.run_git('push'), cloud)

    def test_sync_refuses_dirty_conflict_and_dry_run(self):
        self.cloud_fixture()
        self.assertNotEqual(self.run_git('push', '--dry-run').returncode, 0)
        path = self.repo / 'keepassxc/core-version.txt'
        path.write_text('0.5.9\n')
        self.assertNotEqual(self.run_git('sync-keepassxc').returncode, 0)
        self.commit()
        before = self.git('show-ref')
        self.assertNotEqual(self.run_git('push').returncode, 0)
        self.assertEqual(self.git('show-ref'), before)
        self.assertEqual(path.read_text(), '0.5.9\n')
        self.assertEqual(self.git('rev-parse', 'public'), self.base)

    def test_sync_rejects_incomplete_acceptance(self):
        self.cloud_fixture()
        self.jobs.write_text('{"jobs":[]}')
        self.assertNotEqual(self.run_git('push').returncode, 0)
        self.assertEqual(self.git('rev-parse', 'HEAD'), self.private)
        self.assertEqual(self.git('rev-parse', 'public'), self.base)

    def test_sync_resumes_after_fast_forward_without_duplicate_commit(self):
        self.cloud_fixture()
        original = publication.git

        def interrupted(repo, *args, **kwargs):
            if args == ('update-ref', '--stdin'):
                raise OSError('interrupted')
            return original(repo, *args, **kwargs)

        with patch.dict(os.environ, self.env), patch.object(publication, 'git', side_effect=interrupted):
            with self.assertRaises(OSError):
                publication.Publisher(self.repo, self.control).sync(self.private)
        synced = self.git('rev-parse', 'HEAD')
        self.assertNotEqual(synced, self.private)
        self.assertEqual(self.git('rev-parse', 'public'), self.base)
        self.git('sync-keepassxc')
        self.assertEqual(self.git('rev-parse', 'HEAD'), synced)
        self.assertEqual(self.git('rev-parse', 'public'), self.tip())

    def test_normal_push_squashes_private_history_and_updates_correct_tracking_oid(self):
        before, private = self.tip(), self.git('rev-parse', 'HEAD')
        old_history = self.git('rev-list', 'HEAD')
        result = self.run_git('push', '--porcelain')
        self.assertEqual(result.returncode, 0, result.stderr)
        after = self.tip()
        self.assertNotEqual(before, after)
        self.assertEqual(self.git('rev-parse', publication.PUBLIC), after)
        self.assertEqual(self.git('rev-parse', 'refs/remotes/origin/main'), after)
        self.assertEqual(self.git('rev-list', 'HEAD'), old_history)
        self.assertEqual(self.git('rev-parse', 'HEAD'), private)
        self.assertEqual(self.git('--git-dir=' + str(self.remote), 'rev-list', '--count', '--all'), '2')
        for secret_object in [*old_history.splitlines(), self.private_blob]:
            self.assertNotEqual(self.run_git('--git-dir=' + str(self.remote), 'cat-file', '-e', secret_object).returncode, 0)
        self.assertEqual(publication.check(self.remote, publication.MAIN)['commits'], 2)
        self.assertNotIn('Private development detail', self.git('--git-dir=' + str(self.remote), 'log', '--format=%B', '--all'))

    def test_repeat_push_is_a_noop(self):
        self.assertEqual(self.run_git('push').returncode, 0)
        before = self.tip()
        self.assertEqual(self.run_git('push').returncode, 0)
        self.assertEqual(self.tip(), before)

    def test_dry_run_changes_no_refs_or_receipts(self):
        before = self.tip()
        refs = self.git('show-ref')
        result = self.run_git('push', '--dry-run')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.tip(), before)
        self.assertEqual(self.git('show-ref'), refs)
        self.assertFalse((self.control / 'last-push.json').exists())

    def test_unaccepted_version_stops_even_without_pre_push_hook(self):
        before = self.tip()
        (self.repo / 'Cargo.toml').write_text('[package]\nname="synthetic"\nversion="0.6.0"\n')
        self.commit()
        self.assert_stopped(self.run_git('push', '--no-verify'), before)

    def test_normal_product_edits_and_new_versions_publish_without_acceptance(self):
        (self.repo / 'core.txt').write_text('New product code\n')
        self.commit()
        self.assertEqual(self.run_git('push').returncode, 0)
        (self.repo / 'Cargo.toml').write_text('[package]\nname="synthetic"\nversion="0.7.0"\n')
        (self.repo / 'new.rs').write_text('fn main() {}\n')
        self.commit()
        self.git('push')
        self.assertEqual(self.git('--git-dir=' + str(self.remote), 'show', publication.MAIN + ':core.txt'),
                         'New product code')
        self.assertEqual(self.git('--git-dir=' + str(self.remote), 'show', publication.MAIN + ':new.rs'),
                         'fn main() {}')

    def test_frozen_commit_survives_branch_rename_and_version_change(self):
        self.git('switch', '-c', 'renamed', self.frozen)
        (self.repo / 'core.txt').write_text('Modified implementation\n')
        (self.repo / 'Cargo.toml').write_text('[package]\nversion="0.7.0"\n')
        self.commit()
        self.assert_stopped(self.run_git('push', '--no-verify'), self.tip())

    def test_merge_with_clean_tree_still_has_frozen_second_parent(self):
        self.git('merge', '-s', 'ours', '--no-edit', 'upgrade')
        self.assert_stopped(self.run_git('push'), self.tip())

    def test_branch_name_remains_frozen_after_rewriting_history(self):
        self.git('switch', '-C', 'upgrade', 'development')
        self.assert_stopped(self.run_git('push'), self.tip())

    def test_copied_upgrade_file_is_blocked_even_under_new_path(self):
        (self.repo / 'copy.txt').write_text('Frozen upgrade implementation\n')
        self.commit()
        self.assert_stopped(self.run_git('push'), self.tip())

    def test_frozen_release_candidate_is_blocked(self):
        (self.repo / 'Cargo.toml').write_text('[package]\nversion="0.6.0-rc.1+build"\n')
        self.commit()
        self.assert_stopped(self.run_git('push'), self.tip())

    def test_missing_freeze_config_stops_publication(self):
        del self.config['freeze']
        self.save_config()
        self.assert_stopped(self.run_git('push'), self.tip())

    def test_private_id_from_another_branch_is_blocked(self):
        (self.repo / 'core.txt').write_text(self.frozen)
        self.commit()
        self.assert_stopped(self.run_git('push'), self.tip())

    def test_private_identifier_blocks_upload_without_echoing_value(self):
        before = self.tip()
        (self.repo / 'README.md').write_text('synthetic-private-marker\n')
        self.commit()
        result = self.run_git('push')
        self.assert_stopped(result, before)
        self.assertNotIn('synthetic-private-marker', result.stdout + result.stderr)

    def test_new_private_commit_references_are_also_blocked(self):
        before = self.tip()
        private = self.git('rev-parse', 'HEAD')
        (self.repo / 'notes.txt').write_text('Private provenance: ' + private + '\n')
        self.commit()
        result = self.run_git('push')
        self.assert_stopped(result, before)
        self.assertNotIn(private, result.stdout + result.stderr)

    def test_scanner_failure_blocks_upload(self):
        before = self.tip()
        self.scanner.write_text('#!/bin/sh\nprintf "scanner-private-output"\nexit 1\n')
        self.config['scanner_sha256'] = hashlib.sha256(self.scanner.read_bytes()).hexdigest()
        self.save_config()
        result = self.run_git('push')
        self.assert_stopped(result, before)
        self.assertNotIn('scanner-private-output', result.stdout + result.stderr)

    def test_changed_scanner_blocks_upload(self):
        before = self.tip()
        self.scanner.write_text('#!/bin/sh\nexit 1\n')
        self.assert_stopped(self.run_git('push'), before)

    def test_only_committed_readme_is_exported(self):
        readme = self.repo / 'README.md'
        readme.write_text('# Public guide\n')
        self.commit()
        readme.write_text('Private draft\n')
        (self.repo / 'notes.txt').write_text('Uncommitted private note\n')
        result = self.run_git('push')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.git('--git-dir=' + str(self.remote), 'show', publication.MAIN + ':README.md'), '# Public guide')
        self.assertEqual(readme.read_text(), 'Private draft\n')
        self.assertEqual(self.git('--git-dir=' + str(self.remote), 'show', publication.MAIN + ':notes.txt'), 'Updated public content')
        self.assertEqual((self.repo / 'notes.txt').read_text(), 'Uncommitted private note\n')

    def test_pinned_public_tag_allows_normal_push_but_rejects_drift(self):
        tag = 'refs/tags/v0.5.1'
        initial = self.tip()
        self.git('--git-dir=' + str(self.remote), 'update-ref', tag, initial)
        self.assert_stopped(self.run_git('push'), initial)
        self.config['release_tags'] = {tag: initial}
        self.save_config()
        self.git('push')
        current = self.tip()
        self.assertNotEqual(initial, current)
        self.assertEqual(self.git('--git-dir=' + str(self.remote), 'rev-parse', tag), initial)
        self.git('--git-dir=' + str(self.remote), 'update-ref', tag, current)
        self.assert_stopped(self.run_git('push'), current)
        self.git('--git-dir=' + str(self.remote), 'update-ref', '-d', tag)
        self.assert_stopped(self.run_git('push'), current)

    def test_cloud_release_must_be_signed_tested_and_published_and_pins_cannot_move(self):
        publisher = publication.Publisher(self.repo, self.control)
        publisher.target = f'https://github.com/{publication.REPOSITORY}.git'
        sha = self.tip()
        tag = 'refs/tags/v0.5.1'
        refs = {publication.MAIN: sha, tag: sha}
        endpoint = 'actions/runs/710'
        responses = {
            'releases/tags/v0.5.1': dict(tag_name='v0.5.1', prerelease=False, draft=False,
                body=f'[Release checks](https://github.com/{publication.REPOSITORY}/{endpoint})'),
            endpoint: dict(head_sha=sha, head_branch='main', event='workflow_dispatch',
                           path='.github/workflows/cloud-release.yml', conclusion='success'),
            endpoint + '/jobs': {'jobs': [dict(name=name, conclusion='success')
                                          for name in ('Sign v0.5.1 for production', 'signed-accept', 'publish')]},
        }
        with patch.object(publisher, 'lookup', side_effect=responses.__getitem__):
            for job in responses[endpoint + '/jobs']['jobs']:
                with patch.dict(job, conclusion='skipped'), self.assertRaises(publication.Stopped):
                    publisher.verify_tags(refs)
            with patch.dict(responses[endpoint], head_sha='f' * 40), self.assertRaises(publication.Stopped):
                publisher.verify_tags(refs)
            publisher.verify_tags(refs, dry_run=True)
            self.assertFalse((self.control / 'verified-tags.json').exists())
            publisher.verify_tags(refs)
        with patch.object(publisher, 'lookup', side_effect=AssertionError):
            publisher.verify_tags(refs)
            with self.assertRaises(publication.Stopped):
                publisher.verify_tags({publication.MAIN: sha, tag: 'e' * 40})

    def test_force_tags_deletion_and_multiple_refs_are_rejected(self):
        before = self.tip()
        self.git('tag', 'v0.5.1')
        for args in [('push', '--force'), ('push', '--tags'), ('push', '--mirror'), ('push', 'origin', ':' + publication.MAIN),
                     ('push', 'origin', 'HEAD:' + publication.MAIN, 'HEAD:refs/heads/other')]:
            with self.subTest(args=args):
                self.assert_stopped(self.run_git(*args), before)

    def test_remote_rejection_does_not_advance_local_public(self):
        before = self.tip()
        (self.remote / 'hooks').mkdir(exist_ok=True)
        hook = self.remote / 'hooks/pre-receive'
        hook.write_text('#!/bin/sh\nexit 1\n')
        hook.chmod(0o700)
        self.assert_stopped(self.run_git('push'), before)
        self.assertTrue((self.control / 'pending.json').exists())

    def test_receipt_recovers_successful_push_after_local_failure(self):
        before = self.tip()
        publisher = publication.Publisher(self.repo, self.control)
        source = self.git('rev-parse', 'HEAD')
        with patch.object(publisher, 'finish', side_effect=publication.Stopped('Synthetic local interruption')):
            with self.assertRaises(publication.Stopped):
                publisher.publish(source)
        after = self.tip()
        self.assertNotEqual(after, before)
        self.assertEqual(self.git('rev-parse', publication.PUBLIC), before)
        publisher.publish(source)
        self.assertEqual(self.tip(), after)
        self.assertEqual(self.git('rev-parse', publication.PUBLIC), after)
        self.assertFalse((self.control / 'pending.json').exists())

    def test_concurrent_publish_is_stopped(self):
        publisher = publication.Publisher(self.repo, self.control)
        with publisher.lock():
            self.assert_stopped(self.run_git('push'), self.tip())

    def test_foreign_destination_is_rejected(self):
        before = self.tip()
        self.git('config', 'remote.origin.pushurl', 'kda-publish::' + str(self.root / 'other.git'))
        self.assert_stopped(self.run_git('push'), before)

    def test_reviewed_text_transform_is_applied_without_changing_private_file(self):
        original = self.git('rev-parse', 'HEAD:notes.txt')
        (self.repo / 'notes.txt').write_text('Reviewed public content\n')
        reviewed = self.git('hash-object', '-w', 'notes.txt')
        (self.repo / 'notes.txt').write_text('Updated public content\n')
        self.config['translations']['notes.txt'] = {'original': original, 'reviewed': reviewed}
        self.save_config()
        result = self.run_git('push')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.repo / 'notes.txt').read_text(), 'Updated public content\n')
        self.assertEqual(self.git('--git-dir=' + str(self.remote), 'show', publication.MAIN + ':notes.txt'), 'Reviewed public content')

    def test_local_pre_push_mode_accepts_only_the_selected_head(self):
        source = self.git('rev-parse', 'HEAD')
        args = [sys.executable, '-B', str(self.control / 'auto_publish.py'), '--pre-push', 'origin', 'kda-publish::' + str(self.remote)]
        valid = f'HEAD {source} {publication.MAIN} {publication.ZERO}\n'
        result = subprocess.run(args, cwd=self.repo, env=self.env, input=valid, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        result = subprocess.run(args, cwd=self.repo, env=self.env, input=valid.replace(source, self.tip()), capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)

    def test_remote_race_does_not_overwrite_other_publication(self):
        before = self.tip()
        publisher = publication.Publisher(self.repo, self.control)
        source = self.git('rev-parse', 'HEAD')
        original_git = publication.git
        other = []

        def race(repo, *args, **kwargs):
            if 'push' in args and Path(repo).name == 'transport.git':
                neutral = dict(self.env, GIT_AUTHOR_NAME='KDBX AI Contributors', GIT_AUTHOR_EMAIL='contributors@kdbx-ai.invalid',
                               GIT_COMMITTER_NAME='KDBX AI Contributors', GIT_COMMITTER_EMAIL='contributors@kdbx-ai.invalid')
                tree = self.git('--git-dir=' + str(self.remote), 'rev-parse', before + '^{tree}')
                new = self.run_git('--git-dir=' + str(self.remote), 'commit-tree', tree, '-p', before, '-m', 'Other public snapshot', env=neutral).stdout.strip()
                self.git('--git-dir=' + str(self.remote), 'update-ref', publication.MAIN, new, before)
                other.append(new)
            return original_git(repo, *args, **kwargs)

        with patch.object(publication, 'git', side_effect=race), self.assertRaises(publication.Stopped):
            publisher.publish(source)
        self.assertEqual(self.tip(), other[0])
        self.assertEqual(self.git('rev-parse', publication.PUBLIC), before)

    def test_missing_publication_controls_are_retained(self):
        path = self.repo / 'enforcement.txt'
        path.write_text('Reviewed publication control\n')
        blob = self.git('hash-object', '-w', str(path))
        path.unlink()
        self.config['required_files'] = {'enforcement.txt': blob}
        self.save_config()
        result = self.run_git('push')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.git('--git-dir=' + str(self.remote), 'show', publication.MAIN + ':enforcement.txt'), 'Reviewed publication control')

    def test_changed_publication_controls_stop_upload(self):
        before = self.tip()
        path = self.repo / 'enforcement.txt'
        path.write_text('Reviewed publication control\n')
        blob = self.git('hash-object', '-w', str(path))
        self.config['required_files'] = {'enforcement.txt': blob}
        self.save_config()
        path.write_text('Disabled controls\n')
        self.commit()
        self.assert_stopped(self.run_git('push'), before)

    def test_unrelated_candidate_is_rejected_before_upload(self):
        before = self.tip()
        original_prepare = publication.prepare

        def unrelated(transport, *args, **kwargs):
            result = original_prepare(transport, *args, **kwargs)
            tree = publication.oid(transport, result['commit'] + '^{tree}')
            neutral = dict(self.env, GIT_AUTHOR_NAME='KDBX AI Contributors', GIT_AUTHOR_EMAIL='contributors@kdbx-ai.invalid',
                           GIT_COMMITTER_NAME='KDBX AI Contributors', GIT_COMMITTER_EMAIL='contributors@kdbx-ai.invalid')
            result['commit'] = subprocess.check_output(['git', '-C', str(transport), 'commit-tree', tree, '-m', 'Unrelated snapshot'], env=neutral).decode().strip()
            return result

        publisher = publication.Publisher(self.repo, self.control)
        with patch.object(publication, 'prepare', side_effect=unrelated), self.assertRaises(publication.Stopped):
            publisher.publish(self.git('rev-parse', 'HEAD'))
        self.assertEqual(self.tip(), before)
        self.assertEqual(self.git('rev-parse', publication.PUBLIC), before)

    def test_caller_git_environment_cannot_supply_private_alternates_or_config(self):
        before = self.tip()
        self.env.update(GIT_ALTERNATE_OBJECT_DIRECTORIES=str(self.repo / '.git/objects'),
                        GIT_CONFIG_COUNT='1', GIT_CONFIG_KEY_0='url.file:///unconfigured/.insteadOf',
                        GIT_CONFIG_VALUE_0=str(self.remote))
        result = self.run_git('push')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotEqual(self.tip(), before)
        self.assertNotEqual(self.run_git('--git-dir=' + str(self.remote), 'cat-file', '-e', self.private_blob,
                                        env=publication.environment()).returncode, 0)

    def test_incomplete_protocol_batch_stops_without_upload(self):
        before = self.tip()
        args = [sys.executable, '-B', str(self.control / 'auto_publish.py'), 'origin', str(self.remote)]
        transcript = 'capabilities\nlist for-push\npush HEAD:' + publication.MAIN + '\n'
        result = subprocess.run(args, cwd=self.repo, env=self.env, input=transcript, capture_output=True, text=True)
        self.assert_stopped(result, before)

    def test_archive_substitution_never_expands_private_commit_metadata(self):
        self.save_config()
        (self.repo / '.gitattributes').write_text('notes.txt export-subst\n')
        (self.repo / 'notes.txt').write_text('$Format:%H$\n')
        self.commit()
        result = self.run_git('push')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.git('--git-dir=' + str(self.remote), 'show', publication.MAIN + ':notes.txt'), '$Format:%H$')

    @patch('publish_snapshot.time.time', return_value=1767225678)
    def test_export_uses_utc_day_not_private_commit_time(self, _clock):
        self.git('config', 'user.name', 'Development contributor')
        publisher = publication.Publisher(self.repo, self.control)
        _, commit = publisher.publish(self.git('rev-parse', 'HEAD'))
        self.assertEqual(self.git('show', '-s', '--format=%aI %cI', commit),
                         '2026-01-01T00:00:00Z 2026-01-01T00:00:00Z')

    def test_repeated_preparation_produces_the_same_public_commit(self):
        publisher = publication.Publisher(self.repo, self.control)
        source = self.git('rev-parse', 'HEAD')
        first = publisher.publish(source, dry_run=True)
        self.assertEqual(publisher.publish(source, dry_run=True), first)
        self.assertEqual(self.tip(), first[0])


if __name__ == '__main__':
    unittest.main()
