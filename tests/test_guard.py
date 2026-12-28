import json
import os
import tempfile
import time
import unittest

from tests.web import FakeWeb
from wings_guard.config import parse
from wings_guard.findings import finding
from wings_guard.guard import Guard
from wings_guard.server import FINDINGS_MAX, Server

A = '00000000-0000-4000-8000-00000000000a'
OWNER = {'name': 'bot', 'owner': 5, 'username': 'someone', 'admin': False, 'panel_id': 9}
PROXY = [finding('proxy', 'certain', 'SOCKS5 proxy', 'port 1080')]


class FakeDocker:
    def __init__(self, folder):
        self.gone = os.path.join(folder, 'gone')

    def stop(self):
        with open(self.gone, 'w', encoding='utf-8'):
            pass

    def running(self):
        return {} if os.path.exists(self.gone) else {A: 'one'}


class Decisions(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.docker, self.fresh_owner, self.works = FakeDocker(temporary.name), dict(OWNER), True
        self.may_suspend = True
        web = FakeWeb(self.wings)
        self.addCleanup(web.close)
        path = os.path.join(temporary.name, 'wings.yml')
        with open(path, 'w', encoding='utf-8') as file:
            json.dump({'token': 'x', 'api': {'port': int(web.url.rsplit(':', 1)[1])}}, file)
        self.settings = {
            'enforce': True, 'panel': {'url': web.url, 'key': 'x'}, 'immune': {'users': [1]},
            'paths': {'wings_config': path, 'state': temporary.name, 'rules': ''}}
        self.web = web

    def wings(self, method, path):
        if path.endswith('/power'):
            if self.works:
                self.docker.stop()
            return (202, None) if self.works else (500, None)
        if path.endswith('/suspend'):
            return (204, None) if self.may_suspend else (403, None)
        owner = self.fresh_owner
        user = {'attributes': {'id': owner['owner'], 'username': 'x', 'root_admin': owner['admin']}}
        return 200, {'data': [{'attributes': {
            'id': 9, 'uuid': A, 'name': 'bot', 'user': self.fresh_owner['owner'], 'relationships': {'user': user}}}],
            'meta': {'pagination': {'total_pages': 1}}}

    def guard(self, **changes):
        guard = Guard(parse({**self.settings, **changes}))
        guard.docker = self.docker
        self.addCleanup(guard.end)
        server = guard.servers[A] = Server(A, 10000)
        server.box, server.owner, server.host_network = {'id': 'one', 'pid': 0}, dict(OWNER), True
        server.add_running(PROXY)
        return guard, server

    def finish(self, guard, server):
        deadline = time.monotonic() + 20
        while 'stop' in server.jobs and time.monotonic() < deadline:
            guard.collect(server)
            time.sleep(0.05)

    def posts(self):
        return [call[1].rsplit('/', 1)[1] for call in self.web.calls if call[0] == 'POST']

    def test_stopped(self):
        guard, server = self.guard()
        guard.act(server)
        self.finish(guard, server)
        self.assertTrue(server.stopped)
        self.assertEqual((self.posts(), guard.store.events(5)[0]['action']), (['power'], 'stopped'))

    def test_only_watching(self):
        guard, server = self.guard(enforce=False)
        guard.act(server)
        guard.act(server)
        self.assertEqual((self.posts(), [event['action'] for event in guard.store.events(5)]), ([], ['would_stop']))

    def test_new_owner_is_immune(self):
        self.fresh_owner['owner'] = 1
        guard, server = self.guard()
        guard.act(server)
        self.finish(guard, server)
        self.assertEqual((self.posts(), guard.store.events(5), server.stopped), ([], [], False))

    def test_grave_and_certain_is_suspended_at_once(self):
        miner, suspicion = finding('mining', 'certain', 'Miner', 'x'), finding('mining', 'strong', 'Miner', 'x')
        guard, _ = self.guard()
        self.assertTrue(guard.should_suspend(A, [miner]))
        self.assertFalse(guard.should_suspend(A, PROXY))
        self.assertFalse(guard.should_suspend(A, [*PROXY, suspicion]))
        guard, _ = self.guard(actions={'mining': 'alert'})
        self.assertFalse(guard.should_suspend(A, [*PROXY, miner]))
        guard, _ = self.guard(suspend={'at_once': []})
        self.assertFalse(guard.should_suspend(A, [miner]))
        guard.panel = None
        self.assertFalse(guard.should_suspend(A, [miner]))

    def test_stopped_when_the_panel_does_not_allow_to_suspend(self):
        self.may_suspend = False
        guard, server = self.guard(suspend={'after_stops': 1})
        guard.act(server)
        self.finish(guard, server)
        event = guard.store.events(5)[0]
        self.assertEqual((event['action'], '403' in event['problem']), ('stopped', True))

    def test_suspended(self):
        guard, server = self.guard(suspend={'after_stops': 1})
        guard.act(server)
        self.finish(guard, server)
        self.assertEqual((self.posts(), guard.store.events(5)[0]['action']), (['power', 'suspend'], 'suspended'))

    def test_failure_is_told_once_and_tried_later(self):
        guard, server = self.guard()
        for _ in range(2):
            server.stop_after = 0
            server.verdict = PROXY
            guard.stop_done(server, 'failed')
        self.assertEqual([event['action'] for event in guard.store.events(5)], ['failed'])
        guard.act(server)
        self.assertNotIn('stop', server.jobs)

    def test_allowed_category(self):
        guard, server = self.guard()
        guard.store.allow(A, ['proxy'])
        guard.act(server)
        self.assertEqual((server.jobs, guard.store.events(5)), ({}, []))
        self.assertFalse(guard.enough(A)(PROXY))

    def test_immune(self):
        guard, _ = self.guard(immune={'users': [1], 'servers': [A]})
        self.assertTrue(guard.is_immune(A, OWNER))
        guard, _ = self.guard()
        self.assertFalse(guard.is_immune(A, OWNER))
        self.assertTrue(guard.is_immune(A, {**OWNER, 'owner': 1}))
        self.assertTrue(guard.is_immune(A, {**OWNER, 'admin': True}))


class Findings(unittest.TestCase):
    def test_a_long_flood_is_one_finding(self):
        server = Server(A, 10000)
        for number in range(100):
            server.add_running([finding('ddos', 'certain', f'Packet flood ({number})', 'network', 'packet flood')])
        self.assertEqual(len(server.found), 1)

    def test_findings_are_limited(self):
        server = Server(A, 10000)
        server.add_running([finding('vps', 'hint', 'x', str(number)) for number in range(FINDINGS_MAX + 50)])
        self.assertEqual(len(server.found), FINDINGS_MAX)
