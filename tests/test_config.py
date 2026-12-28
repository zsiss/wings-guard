import json
import os
import tempfile
import unittest

from wings_guard.config import DEFAULTS, ConfigError, load, parse

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Config(unittest.TestCase):
    def assert_wrong(self, given, text):
        with self.assertRaises(ConfigError) as caught:
            parse(given)
        self.assertIn(text, str(caught.exception))

    def test_empty_means_watching_only(self):
        self.assertEqual(parse({}), DEFAULTS)
        self.assertFalse(parse({})['enforce'])

    def test_example_is_valid(self):
        with open(os.path.join(HERE, 'examples', 'config.json'), encoding='utf-8') as file:
            self.assertEqual(parse(json.load(file)), DEFAULTS)

    def test_one_action_changes_only_itself(self):
        actions = parse({'actions': {'vpn': 'ignore'}})['actions']
        self.assertEqual((actions['vpn'], actions['mining']), ('ignore', 'stop'))

    def test_defaults_are_never_changed(self):
        parse({'immune': {'servers': []}})['immune']['servers'].append('x')
        self.assertEqual(DEFAULTS['immune']['servers'], [])

    def test_mistakes(self):
        panel = {'url': 'https://panel.example.com', 'key': 'x'}
        for given, text in (
            ([], 'JSON object'),
            ({'enforced': True}, 'enforced: unknown'),
            ({'enforce': 'yes'}, 'enforce: must be true or false'),
            ({'suspend': {'after_stops': True}}, 'suspend.after_stops: must be a whole number'),
            ({'panel': 'x'}, 'panel: must be an object'),
            ({'actions': {'vpn': 'kill'}}, 'actions.vpn'),
            ({'actions': {'games': 'stop'}}, 'actions.games: unknown'),
            ({'immune': {'servers': ['abc']}}, 'full server UUIDs'),
            ({'immune': {'users': ['1']}, 'panel': panel}, 'whole numbers'),
            ({'immune': {'users': [1]}}, 'needs panel'),
            ({'suspend': {'after_stops': 3}}, 'needs panel'),
            ({'suspend': {'at_once': ['games']}}, 'suspend.at_once'),
            ({'messages': {'stopped': {'color': 'red'}}}, 'messages.stopped.color'),
            ({'messages': {'alert': {'text': '{token}'}}}, 'unknown placeholder {token}'),
            ({'messages': {'alert': {'title': ' '}}}, 'messages.alert.title'),
            ({'messages': {'alert': {'mention': True}}}, 'needs messages.mention_role'),
            ({'messages': {'mention_role': '@staff'}}, 'messages.mention_role'),
            ({'messages': {'fields': ['token']}}, 'messages.fields'),
            ({'messages': {'avatar': 'http://a.b/c.png'}}, 'messages.avatar'),
            ({'messages': {'name': 'Discord Guard'}}, 'messages.name'),
            ({'panel': {'url': 'https://panel.example.com'}}, 'both url and key'),
            ({'panel': {'url': 'panel.example.com', 'key': 'x'}}, 'panel.url'),
            ({'discord': {'webhook': 'https://example.com/api/webhooks/1/x'}}, 'discord.webhook'),
            ({'limits': {'parallel_checks': 0}}, 'at least 1'),
        ):
            with self.subTest(text):
                self.assert_wrong(given, text)

    def test_files(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, 'config.json')
            with self.assertRaises(ConfigError):
                load(path)
            with open(path, 'w', encoding='utf-8') as file:
                file.write('{"enforce": true,}')
            with self.assertRaises(ConfigError):
                load(path)
            with open(path, 'w', encoding='utf-8') as file:
                file.write('{"enforce": true}')
            os.chmod(path, 0o644)
            self.assertTrue(load(path)['readable_by_others'])
            os.chmod(path, 0o600)
            self.assertFalse(load(path)['readable_by_others'])
