import os
import tempfile
import unittest

from tests.samples import ABUSE, MINER_CONFIG, NORMAL, encoded
from wings_guard.files import scan_text
from wings_guard.findings import judge
from wings_guard.rules import RuleError, Rules

RULES = Rules()


def verdict(name, text):
    found, _ = scan_text(RULES, text.encode(), name)
    action, items = judge(found, lambda _: 'stop')
    return action, items[0]['category'] if items else None


class BuiltIn(unittest.TestCase):
    def test_every_name_is_used_once(self):
        names = [rule['rule'] for rule in RULES.table]
        self.assertEqual(len(names), len(set(names)))

    def test_abuse_is_found(self):
        for name, (text, category) in ABUSE.items():
            with self.subTest(name):
                self.assertEqual(verdict(name, text), ('stop', category))

    def test_abuse_hidden_in_base64_is_found(self):
        for name, (text, category) in ABUSE.items():
            with self.subTest(name):
                self.assertEqual(verdict(name, f'run(decode("{encoded(text)}"))'), ('stop', category))

    def test_normal_code_is_left_alone(self):
        for name, text in NORMAL.items():
            with self.subTest(name):
                self.assertIsNone(verdict(name, text)[0])

    def test_miner_configuration_in_json_is_a_suspicion(self):
        self.assertEqual(verdict('config.json', MINER_CONFIG), ('alert', 'mining'))

    def test_a_transcript_is_a_suspicion(self):
        text = '\n'.join(text for text, _ in ABUSE.values())
        self.assertEqual(verdict('transcript.txt', text)[0], 'alert')
        self.assertIsNone(verdict('README.md', text)[0])

    def test_comments_do_not_break_the_rules(self):
        text = 'const a = require(/* x */"discord.js-selfbot-v13");'
        self.assertEqual(verdict('a.js', text), ('stop', 'selfbot'))

    def test_a_hint_does_not_switch_off_the_other_steps(self):
        decoy = 'from pytransform import x\n'
        text = decoy + 'const a = require(/* x */"discord.js-selfbot-v13");'
        self.assertEqual(verdict('a.js', text), ('stop', 'selfbot'))

    def test_padding_does_not_hide_a_small_script(self):
        nuke = ABUSE['nuke.py'][0]
        padding = '\n'.join(f'value_{number} = {number}' for number in range(90_000))
        self.assertGreater(len(padding), 1 << 20)
        self.assertEqual(verdict('main.py', padding + nuke + padding), ('alert', 'nuke'))


class Extra(unittest.TestCase):
    def load(self, text):
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, 'mine.yar'), 'w', encoding='utf-8') as file:
                file.write(text)
            return Rules(folder)

    def test_added(self):
        rules = self.load(
            'rule mine { meta: category = "proxy" level = "certain" scope = "source" reason = "Mine" '
            'strings: $a = "only-here" condition: $a }')
        self.assertEqual(len(rules.table), len(RULES.table) + 1)
        self.assertEqual(rules.match_text(b'x only-here', 'source', 'a')[0][0]['reason'], 'Mine')

    def test_mistakes_are_explained(self):
        for text in ('rule a { condition: }', 'rule a { condition: true }',
                     'rule a { meta: category = "x" level = "certain" scope = "source" reason = "r" condition: true }'):
            with self.subTest(text), self.assertRaises(RuleError):
                self.load(text)
