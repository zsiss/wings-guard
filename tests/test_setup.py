import json
import os
import pty
import select
import signal
import stat
import tempfile
import time
import unittest

from tests.web import FakeWeb
from wings_guard.config import load
from wings_guard.setup import run_setup

A = '00000000-0000-4000-8000-00000000000a'


class Setup(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = os.path.join(temporary.name, 'settings', 'config.json')
        web = FakeWeb(self.panel)
        self.addCleanup(web.close)
        self.web = web

    def panel(self, *_):
        if self.web.calls[-1][2].get('Authorization') != 'Bearer right':
            return 401, None
        return 200, {'data': [], 'meta': {'pagination': {'total_pages': 1}}}

    def answer(self, answers):
        child, terminal = pty.fork()
        if child == 0:
            code = 1
            try:
                import wings_guard.setup
                wings_guard.setup.shutil.which = lambda _: None
                run_setup(self.path)
                code = 0
            except Exception as error:
                print(error)
            finally:
                os._exit(code)
        shown, left, deadline = '', list(answers), time.monotonic() + 20
        while time.monotonic() < deadline:
            if select.select([terminal], [], [], 0.2)[0]:
                try:
                    shown += os.read(terminal, 4096).decode()
                except OSError:
                    break
            elif left and shown.rstrip(' ').endswith(':'):
                os.write(terminal, (left.pop(0) + '\n').encode())
                shown += '>'
        else:
            os.kill(child, signal.SIGKILL)
        os.close(terminal)
        return os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]), shown, left

    def test_first_time(self):
        code, shown, left = self.answer([self.web.url, 'wrong', self.web.url, 'right', '', 'maybe', 'no', 'yes'])
        self.assertEqual((code, left), (0, []), shown)
        self.assertIn('The key is wrong', shown)
        self.assertNotIn('right', shown)
        config = load(self.path)
        self.assertEqual((config['panel']['key'], config['enforce']), ('right', False))
        self.assertFalse(config['readable_by_others'])
        self.assertIn('mining', config['suspend']['at_once'])

    def test_enter_keeps_what_is_there(self):
        os.makedirs(os.path.dirname(self.path))
        given = {
            'enforce': True, 'panel': {'url': self.web.url, 'key': 'right'}, 'actions': {'vpn': 'ignore'},
            'discord': {'bot_token': 'b', 'webhook': ''}, 'suspend': {'at_once': []}}
        with open(self.path, 'w', encoding='utf-8') as file:
            json.dump(given, file)
        code, shown, _ = self.answer([''] * 5)
        self.assertEqual(code, 0, shown)
        with open(self.path, encoding='utf-8') as file:
            self.assertEqual(json.load(file), given)
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_without_a_panel(self):
        code, shown, left = self.answer(['', 'https://example.com', '', 'yes'])
        self.assertEqual((code, left), (0, []), shown)
        self.assertIn('not a Discord webhook', shown)
        self.assertTrue(load(self.path)['enforce'])
