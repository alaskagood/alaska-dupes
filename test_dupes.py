import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import dupes


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
    def tearDown(self):
        self.tmp.cleanup()
    def test_exact_content_not_name_or_size(self):
        for name, content in [('a.txt', b'abc'), ('b.bin', b'abc'), ('c.txt', b'xyz')]:
            (self.root / name).write_bytes(content)
        report = dupes.scan(self.root)
        self.assertEqual(report['files_scanned'], 3)
        self.assertEqual(report['groups'][0]['files'], ['a.txt', 'b.bin'])
        self.assertEqual(report['redundant_bytes'], 3)
        self.assertEqual((self.root / 'a.txt').read_bytes(), b'abc')
    def test_hardlinks_not_counted_as_wasted_space(self):
        source = self.root / 'a'
        source.write_bytes(b'abc')
        os.link(source, self.root / 'b')
        self.assertEqual(dupes.scan(self.root)['groups'], [])
    def test_empty_files_and_nested_paths(self):
        (self.root / 'a').touch()
        (self.root / 'nested').mkdir()
        (self.root / 'nested' / 'b').touch()
        report = dupes.scan(self.root)
        self.assertEqual(len(report['groups']), 1)
        self.assertEqual(report['redundant_bytes'], 0)
    def test_errors_are_reported(self):
        for name in ['a', 'b']:
            (self.root / name).write_text('a')
        with patch('dupes.fingerprint', side_effect=OSError('Changed during scan')):
            report = dupes.scan(self.root)
        self.assertEqual(len(report['errors']), 2)
        self.assertEqual(report['groups'], [])
    def test_html_escapes_filenames(self):
        report = {'files_scanned': 2, 'redundant_bytes': 1, 'errors': [], 'groups': [
            {'files': ['<script>alert(1)</script>', 'b'], 'size': 1, 'redundant_bytes': 1, 'sha256': 'abc'}]}
        page = dupes.render(report)
        self.assertNotIn('<script>', page)
        self.assertIn('&lt;script&gt;', page)
    def test_invalid_directory(self):
        with self.assertRaises(ValueError):
            dupes.scan(self.root / 'missing')


if __name__ == '__main__':
    unittest.main()
