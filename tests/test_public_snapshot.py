import importlib.util
import base64
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('public_guard', Path(__file__).resolve().parents[1] / 'scripts/check_public_snapshot.py')
guard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guard)


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.repo = Path(folder.name)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
        self.env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null',
                        GIT_AUTHOR_NAME='KDBX AI Contributors', GIT_AUTHOR_EMAIL='contributors@kdbx-ai.invalid',
                        GIT_COMMITTER_NAME='KDBX AI Contributors', GIT_COMMITTER_EMAIL='contributors@kdbx-ai.invalid',
                        GIT_AUTHOR_DATE='2000-01-01T00:00:00+0000', GIT_COMMITTER_DATE='2000-01-01T00:00:00+0000')
        self.git('init', '--template=', '-b', 'public')
        self.git('config', 'commit.gpgsign', 'false')
        self.git('config', 'core.hooksPath', '/dev/null')
        (self.repo / 'source.txt').write_text('Public source\n')
        self.commit()

    def git(self, *args):
        return subprocess.check_output(['git', *args], cwd=self.repo, env=self.env, stderr=subprocess.DEVNULL).decode().strip()

    def commit(self):
        self.git('add', '--all')
        self.git('commit', '-m', 'Publish snapshot')
        return self.git('rev-parse', 'HEAD')

    def test_accepts_public_chain(self):
        (self.repo / 'source.txt').write_text('Updated public source\n')
        self.commit()
        self.assertEqual(guard.check(self.repo)['commits'], 2)

    def test_rejects_private_ancestor_even_when_head_is_anonymous(self):
        original = self.env['GIT_AUTHOR_NAME']
        self.env['GIT_AUTHOR_NAME'] = 'Development author'
        (self.repo / 'source.txt').write_text('Private development\n')
        self.commit()
        self.env['GIT_AUTHOR_NAME'] = original
        (self.repo / 'source.txt').write_text('Cleaned contents\n')
        self.commit()
        with self.assertRaisesRegex(ValueError, 'non_anonymous_commit'):
            guard.check(self.repo)

    def test_checks_old_blobs_even_after_they_are_deleted(self):
        (self.repo / 'local.txt').write_text('/' + 'Users' + '/example/project\n')
        self.commit()
        (self.repo / 'local.txt').unlink()
        self.commit()
        with self.assertRaisesRegex(ValueError, 'personal_home_path'):
            guard.check(self.repo)

    def test_rejects_real_email_and_private_identifiers(self):
        path = self.repo / 'source.txt'
        path.write_text('person' + '@' + 'personal.invalid\n')
        self.commit()
        with self.assertRaisesRegex(ValueError, 'non_example_email'):
            guard.check(self.repo)

    def test_private_policy_rejects_known_terms(self):
        with self.assertRaisesRegex(ValueError, 'private_identifier'):
            guard.check(self.repo, denied=[b'Public source'])

    def test_checks_encoded_private_identifiers(self):
        term = b'private marker'
        for content in (term, base64.b64encode(term), term.hex().encode(), b'private%20marker'):
            with self.subTest(content=content), self.assertRaisesRegex(ValueError, 'private_identifier'):
                guard.inspect_text(content, 'source.txt', [term])

    def test_ssh_repository_url_is_not_a_personal_email(self):
        guard.inspect_text(b'git@github.com:example/repository.git', 'source.txt', [])
        with self.assertRaisesRegex(ValueError, 'non_example_email'):
            guard.inspect_text(b'person' + b'@github.com', 'source.txt', [])

    def test_rejects_credentials_and_local_artifact_paths(self):
        (self.repo / '.env').write_text('SYNTHETIC=1\n')
        self.commit()
        with self.assertRaisesRegex(ValueError, 'unpublishable_file'):
            guard.check(self.repo)

    def test_checks_names_and_dotfile_suffixes(self):
        (self.repo / 'private-marker.txt').write_text('Plain source\n')
        self.commit()
        with self.assertRaisesRegex(ValueError, 'private_identifier'):
            guard.check(self.repo, denied=[b'private-marker'])
        (self.repo / '.har').write_text('Synthetic capture\n')
        self.commit()
        with self.assertRaisesRegex(ValueError, 'unpublishable_file'):
            guard.check(self.repo)

    def test_rejects_annotated_tag_metadata(self):
        self.git('tag', '-a', 'v1.0.0', '-m', 'Tag message')
        with self.assertRaisesRegex(ValueError, 'annotated_tags'):
            guard.check(self.repo, 'v1.0.0')

    def test_cannot_merge_development_into_public(self):
        base = self.git('rev-parse', 'HEAD')
        tree = self.git('rev-parse', 'HEAD^{tree}')
        other = self.git('commit-tree', tree, '-m', 'Other root')
        merge = self.git('commit-tree', tree, '-p', base, '-p', other, '-m', 'Merge')
        with self.assertRaisesRegex(ValueError, 'merge_commit'):
            guard.check(self.repo, merge)

    def test_push_blocks_private_refs_tags_deletion_and_rewritten_remote(self):
        head = self.git('rev-parse', 'HEAD')
        zero = '0' * 40
        url = 'git@github.com:' + guard.REPOSITORY + '.git'
        self.assertIn('commit', guard.check_push(self.repo, f'refs/heads/public {head} refs/heads/main {zero}\n', url=url))
        with self.assertRaisesRegex(ValueError, 'unapproved_remote'):
            guard.check_push(self.repo, f'refs/heads/public {head} refs/heads/main {zero}\n', url='https://example.com/repo.git')
        for local, remote, sha in [('refs/heads/dev', 'refs/heads/main', head),
                                   ('refs/heads/public', 'refs/heads/dev', head),
                                   ('refs/tags/v1.0.0', 'refs/tags/v1.0.0', head),
                                   ('(delete)', 'refs/heads/main', zero)]:
            with self.subTest(local=local, remote=remote), self.assertRaises(ValueError):
                guard.check_push(self.repo, f'{local} {sha} {remote} {zero}\n', url=url)
        unrelated = self.git('commit-tree', self.git('rev-parse', 'HEAD^{tree}'), '-m', 'Unrelated')
        with self.assertRaisesRegex(ValueError, 'remote_is_not_public_ancestor'):
            guard.check_push(self.repo, f'refs/heads/public {head} refs/heads/main {unrelated}\n', url=url)


if __name__ == '__main__':
    unittest.main()
