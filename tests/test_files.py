import io
import os
import tempfile
import time
import unittest
import zipfile
from unittest import mock

from tests.samples import NORMAL, NUKE_BOT, fake_token
from wings_guard import files
from wings_guard.files import Folder
from wings_guard.findings import is_certain, judge
from wings_guard.rules import Rules

RULES = Rules()
SELFBOT = 'require("discord.js-selfbot-v13")'


class Scan(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = temporary.name

    def write(self, path, content):
        full = os.path.join(self.root, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, 'wb') as file:
            file.write(content if isinstance(content, bytes) else content.encode())
        return full

    def scan(self, **options):
        return Folder().scan(RULES, self.root, **options)

    def verdict(self):
        return judge(self.scan()[0], lambda _: 'stop')[0]

    def test_normal_folder(self):
        for name, text in NORMAL.items():
            self.write(name, text)
        self.assertEqual(self.scan(), ([], {}, True))

    def test_deep_file(self):
        self.write('a/b/c/d.js', SELFBOT)
        found, _, _ = self.scan()
        self.assertEqual((found[0]['where'], self.verdict()), ('a/b/c/d.js', 'stop'))

    def test_name_does_not_matter(self):
        self.write('notes', SELFBOT)
        self.assertEqual(self.verdict(), 'stop')

    def test_utf16(self):
        self.write('a.js', SELFBOT.encode('utf-16'))
        self.assertEqual(self.verdict(), 'stop')

    def test_code_in_a_package_is_a_suspicion(self):
        self.write('node_modules/mine/index.js', NUKE_BOT)
        self.assertEqual(self.verdict(), 'alert')

    def test_accounts_are_listed_by_file(self):
        self.write('.env', f'TOKEN={fake_token(642000000000000000)}')
        self.assertEqual(self.scan()[1], {'.env': {642000000000000000}})

    def test_no_token_in_the_findings(self):
        self.write('.env', f'TOKEN={fake_token(642000000000000000)}\nx = {SELFBOT}')
        self.assertNotIn('GabcDE', repr(self.scan()))

    def test_links_are_not_followed(self):
        with tempfile.TemporaryDirectory() as outside:
            with open(os.path.join(outside, 'a.js'), 'w', encoding='utf-8') as file:
                file.write(SELFBOT)
            os.symlink(outside, os.path.join(self.root, 'folder'))
            os.symlink(os.path.join(outside, 'a.js'), os.path.join(self.root, 'file.js'))
            self.assertEqual(self.scan()[0], [])

    def test_pipes_and_sparse_files_do_not_block(self):
        os.mkfifo(os.path.join(self.root, 'pipe.js'))
        with open(os.path.join(self.root, 'big.bin'), 'wb') as file:
            file.truncate(1 << 40)
        begin = time.monotonic()
        self.assertEqual(self.scan(), ([], {}, True))
        self.assertLess(time.monotonic() - begin, 5)

    def test_huge_code_file_is_a_suspicion(self):
        self.write('a.js', 'x')
        with open(os.path.join(self.root, 'b.js'), 'wb') as file:
            file.write(b'// ' + b'a' * 5000)
            file.truncate(61 << 20)
        self.assertEqual(self.verdict(), 'alert')

    def test_archive_is_a_suspicion(self):
        content = io.BytesIO()
        with zipfile.ZipFile(content, 'w', zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('src/index.js', SELFBOT)
        self.write('bot.zip', content.getvalue())
        found, _, _ = self.scan()
        self.assertEqual((found[0]['where'], self.verdict()), ('bot.zip/src/index.js', 'alert'))

    def test_broken_archive(self):
        self.write('a.zip', b'PK\x03\x04' + b'x' * 500)
        self.assertEqual(self.scan(), ([], {}, True))

    def test_archive_bomb_is_limited(self):
        content = io.BytesIO()
        with zipfile.ZipFile(content, 'w', zipfile.ZIP_DEFLATED) as archive:
            for number in range(40):
                archive.writestr(f'{number}.js', b' ' * (50 << 20) if number < 2 else b' ' * (1 << 20))
        self.write('a.zip', content.getvalue())
        begin = time.monotonic()
        self.assertEqual(self.scan()[0], [])
        self.assertLess(time.monotonic() - begin, 20)

    def test_slow_file_is_a_suspicion_and_the_rest_is_checked(self):
        self.write('a.js', 'slow file here')
        self.write('b.js', SELFBOT)
        real = files.scan_text

        def slow(rules, data, path):
            if path == 'a.js':
                time.sleep(5)
            return real(rules, data, path)

        with mock.patch.object(files, 'scan_text', slow), mock.patch.object(files, 'SECONDS_PER_FILE', 0.2):
            found, _, complete = self.scan()
        self.assertTrue(complete)
        self.assertEqual({item['category'] for item in found}, {'evasion', 'selfbot'})

    def test_file_that_crashed_the_scanner_is_skipped(self):
        self.write('a.js', SELFBOT)
        folder = Folder()
        folder.broken['a.js'] = 'File that stops the scanner'
        found, _, _ = folder.scan(RULES, self.root)
        self.assertEqual([item['category'] for item in found], ['evasion'])

    def test_too_many_files_is_a_suspicion(self):
        for number in range(20):
            self.write(f'{number}.txt', 'nothing here')
        with mock.patch.object(files, 'FILES_MAX', 10):
            self.assertEqual(self.verdict(), 'alert')

    def test_second_look_reads_only_what_changed(self):
        self.write('a.js', SELFBOT)
        self.write('b.js', 'console.log("hello")')
        folder, notes = Folder(), []
        first = folder.scan(RULES, self.root, note=notes.append)
        self.assertEqual(sorted(notes), ['a.js', 'b.js'])
        self.assertEqual(folder.scan(RULES, self.root, note=notes.append), first)
        self.assertEqual(len(notes), 2)
        self.write('b.js', 'console.log("hello again")')
        folder.scan(RULES, self.root, note=notes.append)
        self.assertEqual(notes[2:], ['b.js'])

    def test_unfinished_look_continues(self):
        for number in range(5):
            self.write(f'{number}.js', 'console.log("hello")')
        folder, notes = Folder(), []
        self.assertFalse(folder.scan(RULES, self.root, seconds=-1)[2])
        folder.scan(RULES, self.root, stop=lambda found: len(notes) == 3, note=notes.append)
        self.write('5.js', SELFBOT)
        self.assertTrue(folder.scan(RULES, self.root, note=notes.append)[2])
        self.assertEqual(len(notes), 6)

    def test_stops_early(self):
        self.write('a.js', SELFBOT)
        self.write('z.js', NUKE_BOT)
        found, _, complete = self.scan(stop=is_certain)
        self.assertFalse(complete)
        self.assertEqual(len({item['category'] for item in found}), 1)
