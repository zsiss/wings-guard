import datetime
import hashlib
import hmac
import json
import os
import re
import secrets
import time

from wings_guard.config import PLACEHOLDER
from wings_guard.findings import CATEGORIES, clean
from wings_guard.store import read_json, write_json
from wings_guard.web import WebError, request

FINDINGS_MAX = 6
KEEP_SECONDS = 3 * 86400
RETRY_SECONDS = 30
BATCH = 10
TEST = {'send': True, 'mention': False, 'title': 'Test message', 'color': '#2E86C1', 'text': '{findings}'}


def make_event(action, uuid, owner, found, count, problem='', panel=''):
    now = time.time()
    shown = [item for item in found if item['level'] != 'hint'] or found
    return {
        'version': 1,
        'id': f'{int(now * 1000)}-{secrets.token_hex(4)}',
        'at': int(now),
        'action': action,
        'server': {
            'uuid': uuid,
            'name': clean(owner['name'], 191),
            'link': f'{panel}/admin/servers/view/{owner["panel_id"]}' if panel and owner.get('panel_id') else None,
        },
        'owner': None if owner.get('owner') is None else {
            'id': owner['owner'], 'username': clean(owner.get('username') or '', 191),
        },
        'category': shown[0]['category'],
        'findings': [
            {key: item[key] for key in ('category', 'level', 'reason', 'where')} for item in shown[:FINDINGS_MAX]
        ],
        'stops_today': count,
        'problem': problem,
    }


def _plain(text):
    return re.sub(r'([\\`*_~|<>\[\]()#@:])', r'\\\1', text)


def _values(event):
    owner, first = event['owner'] or {}, event['findings'][0]
    return {
        'server': _plain(event['server']['name']),
        'uuid': event['server']['uuid'],
        'owner': _plain(owner.get('username') or 'unknown'),
        'owner_id': str(owner.get('id', 'unknown')),
        'category': CATEGORIES[event['category']],
        'reason': _plain(first['reason']),
        'where': _plain(first['where']),
        'findings': '\n\n'.join(
            f'**{_plain(item["reason"])}**\n{_plain(item["where"])}' for item in event['findings']),
        'stops': str(event['stops_today']),
        'problem': _plain(event['problem']),
        'link': event['server']['link'] or '',
    }


def _fields(event, values, wanted):
    server = f'{values["server"]}\n`{values["uuid"]}`'
    if values['link']:
        server += f'\n[Open in the panel]({values["link"]})'
    fields = {'server': ('Server', server), 'category': ('Category', values['category'])}
    if event['owner']:
        fields['owner'] = ('Owner', f'{values["owner"]}\nID {values["owner_id"]}')
    if event['stops_today']:
        fields['stops'] = ('Stops in 24 hours', values['stops'])
    return [
        {'name': fields[name][0], 'value': fields[name][1], 'inline': True} for name in wanted if name in fields
    ]


def discord_message(event, messages):
    settings, values = messages.get(event['action'], TEST), _values(event)

    def fill(text, size):
        return PLACEHOLDER.sub(lambda match: values[match[1]], text)[:size]

    text = fill(settings['text'], 3500)
    if event['problem'] and '{problem}' not in settings['text']:
        text += f'\n\n{values["problem"]}'
    embed = {
        'title': fill(settings['title'], 250),
        'color': int(settings['color'][1:], 16),
        'description': text,
        'fields': _fields(event, values, messages['fields']),
        'timestamp': datetime.datetime.fromtimestamp(event['at'], datetime.timezone.utc).isoformat(),
    }
    if messages['footer']:
        embed['footer'] = {'text': messages['footer'][:2000]}
    message = {'embeds': [embed], 'allowed_mentions': {'parse': []}}
    if settings['mention']:
        message['content'] = f'<@&{messages["mention_role"]}>'
        message['allowed_mentions'] = {'parse': [], 'roles': [messages['mention_role']]}
    if messages['name']:
        message['username'] = messages['name']
    if messages['avatar']:
        message['avatar_url'] = messages['avatar']
    return message


def signature(secret, body):
    return 'sha256=' + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


class Notifier:
    def __init__(self, config, folder):
        self._discord = config['discord']['webhook']
        self._url = config['webhook']['url']
        self._secret = config['webhook']['secret']
        self._messages = config['messages']
        self._folder = folder
        self.targets = [name for name, used in (('discord', self._discord), ('webhook', self._url)) if used]
        self.next_try = 0

    def queue(self, event):
        for target in self.targets:
            if target == 'discord' and not self._messages.get(event['action'], TEST)['send']:
                continue
            write_json(os.path.join(self._folder, f'{event["id"]}.{target}.json'), event)

    def waiting(self):
        return sorted(name for name in os.listdir(self._folder) if name.endswith('.json'))

    def send(self, target, event):
        if target == 'discord':
            request(self._discord, body=discord_message(event, self._messages))
        else:
            body = json.dumps(event, ensure_ascii=False).encode()
            headers = {'X-Guard-Signature': signature(self._secret, body)} if self._secret else {}
            request(self._url, headers, body, parse=False)

    def deliver(self):
        problems, blocked = [], set()
        for name in self.waiting()[:BATCH * 5]:
            path = os.path.join(self._folder, name)
            target = name.split('.')[1]
            if target in blocked:
                continue
            event = read_json(path, None)
            if event is None or target not in self.targets or event['at'] < time.time() - KEEP_SECONDS:
                os.unlink(path)
                continue
            try:
                self.send(target, event)
            except WebError as error:
                blocked.add(target)
                problems.append(f'{target} {error}')
                if error.status in (400, 413):
                    os.unlink(path)
                continue
            os.unlink(path)
        return problems
