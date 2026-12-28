import copy
import json
import os
import tempfile
import time
import unittest

from tests.web import FakeWeb
from wings_guard.accounts import Accounts
from wings_guard.config import DEFAULTS, parse
from wings_guard.findings import finding
from wings_guard.notify import Notifier, discord_message, make_event, signature
from wings_guard.panel import Panel
from wings_guard.store import Store
from wings_guard.web import WebError, request
from wings_guard.wings import Wings, WingsError

A = '00000000-0000-4000-8000-00000000000a'
B = '00000000-0000-4000-8000-00000000000b'
OWNER = {'name': '@everyone [x](https://a.b)', 'owner': 7, 'username': '**some_one**'}
FOUND = [finding('proxy', 'certain', 'SOCKS5 proxy', 'port 1080'), finding('evasion', 'hint', 'Locked', 'a.py')]


def panel_server(number, uuid, admin=False):
    user = {'attributes': {'id': 7, 'username': 'someone', 'root_admin': admin}}
    return {'attributes': {
        'id': number, 'uuid': uuid, 'name': f'server {number}', 'user': 7, 'relationships': {'user': user},
    }}


class Web(unittest.TestCase):
    def start(self, answers):
        web = FakeWeb(answers)
        self.addCleanup(web.close)
        return web

    def folder(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        return temporary.name


class Requests(Web):
    def test_redirects_are_not_followed(self):
        other = self.start(lambda *_: (200, {}))
        web = self.start(lambda *_: (302, None, ('Location', other.url)))
        with self.assertRaises(WebError) as caught:
            request(web.url, {'Authorization': 'Bearer secret'})
        self.assertEqual((caught.exception.status, other.calls), (302, []))

    def test_errors_have_no_details(self):
        web = self.start(lambda *_: (200, b'<html>'))
        for url, text in ((web.url, 'JSON'), ('http://127.0.0.1:1/secret', 'did not answer')):
            with self.assertRaises(WebError) as caught:
                request(url)
            self.assertIn(text, str(caught.exception))
            self.assertNotIn('secret', str(caught.exception))


class PanelCalls(Web):
    def test_every_page_is_read(self):
        def answers(_, path):
            page = 2 if 'page=2' in path else 1
            data = [panel_server(page, A if page == 1 else B, admin=page == 2)]
            return 200, {'data': data, 'meta': {'pagination': {'total_pages': 2}}}

        web = self.start(answers)
        servers = Panel(web.url + '/', 'ptla_test').servers()
        self.assertEqual([servers[A]['admin'], servers[B]['admin']], [False, True])
        self.assertEqual(servers[A]['username'], 'someone')
        self.assertEqual(web.calls[0][2]['Authorization'], 'Bearer ptla_test')

    def test_one_server(self):
        web = self.start(lambda *_: (200, {'data': [panel_server(1, B), panel_server(2, A)]}))
        self.assertEqual(Panel(web.url, 'x').server(A)['panel_id'], 2)
        self.assertIn(f'filter%5Buuid%5D={A}', web.calls[0][1])

    def test_suspend(self):
        web = self.start(lambda *_: (204, None))
        Panel(web.url, 'x').suspend(5)
        self.assertEqual(web.calls[0][:2], ('POST', '/api/application/servers/5/suspend'))


class WingsCalls(Web):
    def config(self, text):
        path = os.path.join(self.folder(), 'config.yml')
        with open(path, 'w', encoding='utf-8') as file:
            file.write(text)
        return path

    def test_servers_and_kill(self):
        listed = [{'is_suspended': False, 'configuration': {'uuid': A, 'meta': {'name': 'bot'}}}]
        web = self.start(lambda method, _: (200, listed) if method == 'GET' else (202, b''))
        port = web.url.rsplit(':', 1)[1]
        wings = Wings(self.config(f'token: abc\napi: {{host: 0.0.0.0, port: {port}, ssl: {{enabled: false}}}}'))
        self.assertEqual(wings.servers(), {A: {'name': 'bot', 'suspended': False}})
        wings.kill(A)
        self.assertEqual(web.calls[1][:2], ('POST', f'/api/servers/{A}/power'))
        self.assertEqual(json.loads(web.calls[1][3]), {'action': 'kill'})
        self.assertEqual(web.calls[1][2]['Authorization'], 'Bearer abc')

    def test_settings(self):
        secret = os.path.join(self.folder(), 'token')
        with open(secret, 'w', encoding='utf-8') as file:
            file.write('from-file\n')
        wings = Wings(self.config(f'token: file://{secret}\napi: {{ssl: {{enabled: true}}}}\nsystem: {{data: /v}}'))
        self.assertEqual((wings._token, wings.address, wings.volumes), ('from-file', 'https://127.0.0.1:8080', '/v'))

    def test_mistakes(self):
        for text in ('', 'a: b', 'token: [', '- x'):
            with self.subTest(text), self.assertRaises(WingsError):
                Wings(self.config(text))


class Messages(Web):
    def notifier(self, url, secret=''):
        config = copy.deepcopy(DEFAULTS)
        config['webhook'] = {'url': url, 'secret': secret}
        return Notifier(config, Store(self.folder()).outbox)

    def test_delivered_with_a_signature(self):
        web = self.start(lambda *_: (200, b'thanks'))
        notifier = self.notifier(web.url, 'key')
        notifier.queue(make_event('stopped', A, OWNER, FOUND, 1))
        self.assertEqual((notifier.deliver(), notifier.waiting()), ([], []))
        body = web.calls[0][3]
        self.assertEqual(web.calls[0][2]['X-Guard-Signature'], signature('key', body))
        event = json.loads(body)
        self.assertEqual((event['category'], len(event['findings']), event['owner']['id']), ('proxy', 1, 7))

    def test_kept_until_the_other_side_works(self):
        status = [500]
        web = self.start(lambda *_: (status[0], None))
        notifier = self.notifier(web.url)
        for _ in range(3):
            notifier.queue(make_event('alert', A, OWNER, FOUND, 0))
        self.assertEqual(len(notifier.deliver()), 1)
        self.assertEqual((len(notifier.waiting()), len(web.calls)), (3, 1))
        status[0] = 204
        self.assertEqual((notifier.deliver(), notifier.waiting()), ([], []))

    def test_old_messages_are_dropped(self):
        web = self.start(lambda *_: (204, None))
        notifier = self.notifier(web.url)
        notifier.queue({**make_event('alert', A, OWNER, FOUND, 0), 'at': time.time() - 9 * 86400})
        notifier.deliver()
        self.assertEqual((notifier.waiting(), web.calls), ([], []))

    def test_discord_message_is_safe(self):
        message = discord_message(make_event('stopped', A, OWNER, FOUND, 3), DEFAULTS['messages'])
        self.assertEqual(message['allowed_mentions'], {'parse': []})
        text = json.dumps(message)
        self.assertNotIn('](https', text)
        self.assertNotIn('"**some', text)

    def test_custom_discord_message(self):
        messages = parse({'messages': {
            'name': 'Node watch', 'avatar': 'https://example.com/a.png', 'footer': 'node 1', 'mention_role': '123',
            'fields': ['server'],
            'stopped': {'title': '{server} was stopped', 'color': '#010203', 'mention': True,
                        'text': '{owner_id} {category}: {reason} at {where}, {stops}, {link}'},
        }})['messages']
        owner = {**OWNER, 'name': '{reason}', 'panel_id': 4}
        event = make_event('stopped', A, owner, FOUND, 3, 'It broke', 'https://p.example.com')
        message = discord_message(event, messages)
        embed = message['embeds'][0]
        self.assertEqual((message['username'], message['avatar_url']), ('Node watch', 'https://example.com/a.png'))
        self.assertEqual(message['content'], '<@&123>')
        self.assertEqual(message['allowed_mentions'], {'parse': [], 'roles': ['123']})
        self.assertEqual((embed['title'], embed['color']), ('{reason} was stopped', 66051))
        self.assertEqual(embed['footer']['text'], 'node 1')
        self.assertEqual(
            embed['description'],
            '7 Proxy server: SOCKS5 proxy at port 1080, 3, https://p.example.com/admin/servers/view/4\n\nIt broke')
        self.assertEqual([field['name'] for field in embed['fields']], ['Server'])

    def test_switched_off_message_is_not_queued(self):
        config = parse({'discord': {'webhook': 'https://discord.com/api/webhooks/1/x'},
                        'messages': {'alert': {'send': False}}})
        notifier = Notifier(config, Store(self.folder()).outbox)
        notifier.queue(make_event('alert', A, OWNER, FOUND, 0))
        self.assertEqual(notifier.waiting(), [])
        notifier.queue(make_event('stopped', A, OWNER, FOUND, 1))
        self.assertEqual(len(notifier.waiting()), 1)

    def test_server_without_owner(self):
        event = make_event('stopped', A, {'name': 'x', 'owner': None}, FOUND, 1)
        self.assertIsNone(event['owner'])
        self.assertEqual(len(discord_message(event, DEFAULTS['messages'])['embeds'][0]['fields']), 3)


class People(unittest.TestCase):
    known = {'1': True, '2': False, '3': None, '4': True}

    def test_files(self):
        accounts = Accounts('', self.known)
        for place, numbers, levels in (
            ('config.json', {1}, ['certain']), ('.env', {2}, []), ('notes.txt', {1, 4}, ['strong']),
            ('start command', {1}, ['certain']), ('a.js', {3, 9}, []),
        ):
            with self.subTest(place):
                self.assertEqual([item['level'] for item in accounts.in_files({place: numbers})], levels)

    def test_memory(self):
        accounts = Accounts('', self.known)
        for numbers, levels in (({1}, ['certain']), ({1, 2}, ['strong']), ({2}, []), (set(), []), ({9}, [])):
            with self.subTest(numbers):
                self.assertEqual([item['level'] for item in accounts.in_memory(numbers)], levels)

    def test_without_a_bot_token_nobody_is_asked(self):
        accounts = Accounts('', {})
        self.assertIsNone(accounts.is_person(5))
        self.assertEqual(accounts.learned, {})
