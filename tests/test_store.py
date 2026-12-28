import os
import stat
import tempfile
import time
import unittest
from unittest import mock

from wings_guard import store
from wings_guard.store import Store

A = '00000000-0000-4000-8000-00000000000a'


class Stored(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = temporary.name

    def test_stops_are_counted_for_a_day(self):
        kept = Store(self.folder)
        kept.stops[A] = [time.time() - 90000, time.time() - 10]
        self.assertEqual((kept.count_stop(A), kept.recent_stops(A)), (2, 2))
        kept.save()
        self.assertEqual(Store(self.folder).recent_stops(A), 2)

    def test_old_entries_are_forgotten(self):
        kept = Store(self.folder)
        kept.stops[A] = [1]
        kept.told['x'] = 1
        kept.accounts.update({str(number): False for number in range(6000)})
        accounts = kept.accounts
        kept.save()
        self.assertIs(kept.accounts, accounts)
        kept = Store(self.folder)
        self.assertEqual((kept.stops, kept.told, len(kept.accounts)), ({}, {}, 5000))

    def test_tells_once(self):
        kept = Store(self.folder)
        self.assertEqual([kept.should_tell('a'), kept.should_tell('a'), kept.should_tell('b')], [True, False, True])

    def test_allowed_is_shared_with_a_running_guard(self):
        guard, command = Store(self.folder), Store(self.folder)
        self.assertEqual(guard.allowed(), {})
        command.allow(A, ['vpn', 'proxy'])
        self.assertEqual(guard.allowed(), {A: ['proxy', 'vpn']})
        command.disallow(A, ['vpn'])
        self.assertEqual(guard.allowed(), {A: ['proxy']})
        command.disallow(A, ['proxy'])
        self.assertEqual(guard.allowed(), {})

    def test_history_turns_over(self):
        kept = Store(self.folder)
        with mock.patch.object(store, 'HISTORY_MAX', 200):
            for number in range(30):
                kept.remember({'number': number})
        self.assertEqual([event['number'] for event in kept.events(3)], [27, 28, 29])
        self.assertLess(os.path.getsize(kept.history), 400)

    def test_files_are_private(self):
        kept = Store(self.folder)
        kept.save()
        kept.allow(A, ['vpn'])
        kept.remember({})
        for name in ('state.json', 'allowed.json', 'history.jsonl'):
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.folder, name)).st_mode), 0o600)

    def test_damaged_files(self):
        for name in ('state.json', 'allowed.json', 'history.jsonl'):
            with open(os.path.join(self.folder, name), 'w', encoding='utf-8') as file:
                file.write('{"a')
        kept = Store(self.folder)
        self.assertEqual((kept.stops, kept.allowed(), kept.events(5)), ({}, {}, []))
