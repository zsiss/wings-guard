import copy
import json
import os
import re
import urllib.parse

from wings_guard.docker import UUID
from wings_guard.findings import ACTIONS, CATEGORIES

PLACEHOLDERS = (
    'server', 'uuid', 'owner', 'owner_id', 'category', 'reason', 'where', 'findings', 'stops', 'problem', 'link',
)
PLACEHOLDER = re.compile(r'\{(\w+)\}')
COLOR = re.compile(r'#[0-9a-fA-F]{6}')


def _message(title, color, text='{findings}'):
    return {'send': True, 'mention': False, 'title': title, 'color': color, 'text': text}


DEFAULT_PATH = '/etc/wings-guard/config.json'
DEFAULTS = {
    'enforce': False,
    'actions': {category: 'stop' for category in CATEGORIES},
    'immune': {'admins': True, 'users': [], 'servers': []},
    'suspend': {'at_once': ['stealer', 'phishing', 'ddos', 'mining'], 'after_stops': 0},
    'panel': {'url': '', 'key': ''},
    'discord': {'webhook': '', 'bot_token': ''},
    'webhook': {'url': '', 'secret': ''},
    'messages': {
        'name': '',
        'avatar': '',
        'footer': '',
        'mention_role': '',
        'fields': ['server', 'owner', 'category', 'stops'],
        'stopped': _message('Server stopped', '#C0392B'),
        'suspended': _message('Server stopped and suspended', '#8E2DA8'),
        'would_stop': _message('This server would be stopped', '#D68910'),
        'alert': _message('Suspicious server', '#D68910'),
        'failed': _message('Server could not be stopped', '#7B241C'),
    },
    'probe_ports': True,
    'limits': {
        'parallel_checks': 2,
        'files_every_seconds': 240,
        'live_every_seconds': 600,
        'flood_packets_per_second': 10000,
    },
    'paths': {
        'wings_config': '/etc/pterodactyl/config.yml',
        'docker_socket': '/var/run/docker.sock',
        'rules': '/etc/wings-guard/rules',
        'state': '/var/lib/wings-guard',
    },
}
FIELDS = ('server', 'owner', 'category', 'stops')
MINIMUM = {
    'after_stops': 0,
    'parallel_checks': 1,
    'files_every_seconds': 30,
    'live_every_seconds': 60,
    'flood_packets_per_second': 1000,
}
DISCORD_WEBHOOKS = ('https://discord.com/api/webhooks/', 'https://ptb.discord.com/api/webhooks/',
                    'https://canary.discord.com/api/webhooks/')


class ConfigError(Exception):
    pass


def _merge(defaults, given, place, problems):
    merged = copy.deepcopy(defaults)
    for key, value in given.items():
        name = f'{place}{key}'
        if key not in defaults:
            problems.append(f'{name}: unknown setting')
        elif isinstance(defaults[key], dict):
            if isinstance(value, dict):
                merged[key] = _merge(defaults[key], value, f'{name}.', problems)
            else:
                problems.append(f'{name}: must be an object')
        elif type(value) is not type(defaults[key]):
            wanted = {bool: 'true or false', int: 'a whole number', str: 'a text', list: 'a list'}[type(defaults[key])]
            problems.append(f'{name}: must be {wanted}')
        else:
            merged[key] = value
    return merged


def _check(config, problems):
    for category, action in config['actions'].items():
        if action not in ACTIONS:
            problems.append(f'actions.{category}: must be one of {", ".join(ACTIONS)}')
    for category in config['suspend']['at_once']:
        if category not in CATEGORIES:
            problems.append(f'suspend.at_once: must hold categories: {", ".join(CATEGORIES)}')
            break
    for user in config['immune']['users']:
        if type(user) is not int:
            problems.append('immune.users: must hold panel user ids, which are whole numbers')
            break
    for server in config['immune']['servers']:
        if not isinstance(server, str) or not UUID.fullmatch(server):
            problems.append('immune.servers: must hold full server UUIDs')
            break
    for name, value in (('after_stops', config['suspend']['after_stops']), *config['limits'].items()):
        if value < MINIMUM[name]:
            problems.append(f'{name}: must be at least {MINIMUM[name]}')
    for section in ('panel', 'webhook'):
        url = config[section]['url']
        parts = urllib.parse.urlsplit(url)
        if url and (parts.scheme not in ('http', 'https') or not parts.hostname):
            problems.append(f'{section}.url: must start with https:// or http://')
    if bool(config['panel']['url']) != bool(config['panel']['key']):
        problems.append('panel: needs both url and key')
    webhook = config['discord']['webhook']
    if webhook and not webhook.startswith(DISCORD_WEBHOOKS):
        problems.append('discord.webhook: is not a Discord webhook address')
    if not config['panel']['url']:
        if config['immune']['users']:
            problems.append('immune.users: needs panel, because Wings does not know who owns a server')
        if config['suspend']['after_stops']:
            problems.append('suspend.after_stops: needs panel, because Wings cannot suspend a server')


def _check_messages(messages, problems):
    for name in messages['fields']:
        if name not in FIELDS:
            problems.append(f'messages.fields: may hold {", ".join(FIELDS)}')
            break
    if messages['mention_role'] and not messages['mention_role'].isdecimal():
        problems.append('messages.mention_role: must be the ID of a role')
    if messages['avatar'] and not messages['avatar'].startswith('https://'):
        problems.append('messages.avatar: must start with https://')
    if len(messages['name']) > 80 or 'discord' in messages['name'].lower():
        problems.append('messages.name: Discord allows at most 80 characters, without the word discord')
    for action, message in messages.items():
        if not isinstance(message, dict):
            continue
        place = f'messages.{action}'
        if not COLOR.fullmatch(message['color']):
            problems.append(f'{place}.color: must look like #C0392B')
        if not message['title'].strip():
            problems.append(f'{place}.title: must not be empty')
        for name in PLACEHOLDER.findall(message['title'] + message['text']):
            if name not in PLACEHOLDERS:
                problems.append(f'{place}: unknown placeholder {{{name}}}, known: {", ".join(PLACEHOLDERS)}')
        if message['mention'] and not messages['mention_role']:
            problems.append(f'{place}.mention: needs messages.mention_role')


def parse(given):
    if not isinstance(given, dict):
        raise ConfigError('The configuration must be a JSON object')
    problems = []
    config = _merge(DEFAULTS, given, '', problems)
    if not problems:
        _check(config, problems)
        _check_messages(config['messages'], problems)
    if problems:
        raise ConfigError('\n'.join(problems))
    return config


def load(path):
    try:
        with open(path, encoding='utf-8') as file:
            given = json.load(file)
            mode = os.fstat(file.fileno()).st_mode
    except FileNotFoundError:
        raise ConfigError(f'{path} does not exist') from None
    except (OSError, ValueError) as error:
        raise ConfigError(f'{path} could not be read: {error}') from None
    config = parse(given)
    config['readable_by_others'] = bool(mode & 0o077)
    return config
