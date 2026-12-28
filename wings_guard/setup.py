import getpass
import json
import os
import shutil
import subprocess

from wings_guard.config import DISCORD_WEBHOOKS, ConfigError, parse
from wings_guard.notify import Notifier, make_event
from wings_guard.panel import Panel
from wings_guard.store import write_json
from wings_guard.web import WebError


class Questions:
    def __init__(self):
        self._terminal = open('/dev/tty', 'r+b', buffering=0)

    def say(self, text=''):
        self._terminal.write(f'{text}\n'.encode())

    def ask(self, text, current='', hidden=False):
        shown = 'keep the current one' if hidden and current else current
        prompt = f'{text}{f" [{shown}]" if shown else ""}: '
        if hidden:
            return getpass.getpass(prompt).strip() or current
        self._terminal.write(prompt.encode())
        answer = b''
        while not answer.endswith(b'\n'):
            part = self._terminal.read(1)
            if not part:
                raise EOFError
            answer += part
        return answer.decode('utf-8', 'replace').strip() or current

    def confirm(self, text, current):
        while True:
            answer = self.ask(f'{text} (yes/no)', 'yes' if current else 'no').lower()
            if answer in ('y', 'yes', 'n', 'no'):
                return answer.startswith('y')
            self.say('Please answer yes or no.')


def read_given(path):
    try:
        with open(path, encoding='utf-8') as file:
            given = json.load(file)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as error:
        raise ConfigError(f'{path} could not be read: {error}') from None
    parse(given)
    return given


def ask_panel(questions, given):
    current = given.get('panel', {})
    questions.say()
    questions.say('1. Panel')
    questions.say('The guard asks your panel who owns a server, so it can leave your own servers alone.')
    questions.say('Create a key in the admin area, Application API: Servers "Read & Write", Users "Read".')
    questions.say('Leave the address empty to go on without a panel.')
    while True:
        url = questions.ask('Address of the panel', current.get('url', '')).rstrip('/')
        if not url:
            return
        if '://' not in url:
            url = f'https://{url}'
        key = questions.ask('Application API key', current.get('key', ''), hidden=True)
        try:
            parse({'panel': {'url': url, 'key': key}})
            count = len(Panel(url, key).servers())
        except ConfigError as error:
            questions.say(str(error))
        except (WebError, KeyError, TypeError) as error:
            hints = {401: 'The key is wrong.', 403: 'The key may not read servers and users.'}
            hint = hints.get(getattr(error, 'status', None), 'Is this the address of the panel?')
            questions.say(f'The panel {error}. {hint}')
        else:
            questions.say(f'It works, the panel has {count} servers.')
            given['panel'] = {'url': url, 'key': key}
            return


def ask_discord(questions, given):
    current = given.get('discord', {})
    questions.say()
    questions.say('2. Messages')
    questions.say('In Discord: channel settings, Integrations, Webhooks, New Webhook, Copy Webhook URL.')
    questions.say('Leave it empty for no messages.')
    while True:
        webhook = questions.ask('Webhook address', current.get('webhook', ''), hidden=True)
        if not webhook:
            break
        if not webhook.startswith(DISCORD_WEBHOOKS):
            questions.say('This is not a Discord webhook address.')
            continue
        config = parse({'discord': {'webhook': webhook}})
        found = [{'category': 'evasion', 'level': 'hint', 'reason': 'It works', 'where': 'wings-guard setup'}]
        owner = {'name': 'Example server', 'owner': None}
        event = make_event('test', '00000000-0000-4000-8000-000000000000', owner, found, 0)
        try:
            Notifier(config, '').send('discord', event)
        except WebError as error:
            questions.say(f'Discord {error}.')
            continue
        questions.say('A test message was sent.')
        break
    given['discord'] = {**current, 'webhook': webhook}


def ask_mode(questions, given):
    questions.say()
    questions.say('3. What to do')
    questions.say('When it only watches, you are told what would be stopped. This is best for the first days.')
    given['enforce'] = questions.confirm('Stop servers that break the rules now?', given.get('enforce', False))
    if given.get('panel', {}).get('url'):
        at_once = parse(given)['suspend']['at_once']
        names = ', '.join(at_once or ['stealer', 'phishing', 'ddos', 'mining'])
        if questions.confirm(f'Also suspend at once when the proof is certain ({names})?', bool(at_once)):
            given.setdefault('suspend', {})['at_once'] = names.split(', ')
        else:
            given.setdefault('suspend', {})['at_once'] = []


def run_setup(path):
    given = read_given(path)
    try:
        questions = Questions()
    except OSError:
        raise ConfigError(f'There is no terminal to ask questions in. Edit {path} instead.') from None
    questions.say('Wings Guard setup. Press Enter to keep the value in brackets.')
    try:
        ask_panel(questions, given)
        ask_discord(questions, given)
        ask_mode(questions, given)
    except EOFError:
        raise ConfigError('Setup was stopped, nothing was saved') from None
    parse(given)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    write_json(path, given)
    questions.say()
    questions.say(f'Saved in {path}.')
    if shutil.which('systemctl') and os.path.exists('/etc/systemd/system/wings-guard.service'):
        if questions.confirm('Start the guard now, and after every restart of this machine?', True):
            subprocess.run(['systemctl', 'enable', '--quiet', 'wings-guard'], check=False)
            started = subprocess.run(['systemctl', 'restart', 'wings-guard'], check=False).returncode == 0
            questions.say('It is running.' if started else 'It did not start. Look at: journalctl -u wings-guard')
        else:
            questions.say('Start it later with: systemctl enable --now wings-guard')
    questions.say('Test everything with: wings-guard doctor')
