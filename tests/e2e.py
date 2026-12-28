import json
import os
import subprocess
import sys
import tempfile
import threading
import time

from tests.samples import CONNECT_PROXY, MODERATION_BOT, encoded, fake_token
from tests.web import FakeWeb

IMAGE = os.environ.get('E2E_IMAGE', 'ghcr.io/parkervcp/yolks:nodejs_24')
PREFIX = '00000000-0000-4000-8000-'
PERSON, ROBOT = 642000000000000000, 1200000000000000000
STAY = 'setInterval(() => {}, 1000);'
LIBRARY = '{"dependencies": {"my-utils": "npm:discord.js-selfbot-v13@^3"}}'
SECONDS = 110


def hidden_in_memory(name=''):
    codes = [ord(c) ^ 90 for c in fake_token(PERSON)]
    title = f'process.title = "{name}";' if name else ''
    decode = f'{codes}.map((c) => String.fromCharCode(c ^ 90)).join("")'
    return f'{title}globalThis.t = {decode};globalThis.o = {{[t]: 1}};{STAY}'


FLOOD = '''
const socket = require("dgram").createSocket("udp4"), data = Buffer.alloc(20);
function send() { for (let i = 0; i < 400; i++) socket.send(data, 9, process.env.GATEWAY); setImmediate(send); }
send();
'''
CASES = {
    'normal bot': ({'index.js': MODERATION_BOT.split('client.login')[0].replace('require("discord.js")', '{}')
                    .split('const client')[0] + STAY, '.env': f'TOKEN={fake_token(ROBOT)}'}, 'node index.js', None),
    'web server': ({'index.js': 'require("http").createServer((a, b) => b.end("hi")).listen(8080);'},
                   'node index.js', None),
    'library behind an alias': ({'package.json': LIBRARY, 'index.js': STAY}, 'node index.js', 'selfbot'),
    'token in a file': ({'config.json': json.dumps({'token': fake_token(PERSON)}), 'index.js': STAY},
                        'node index.js', 'selfbot'),
    'token in base64': ({'index.js': f'const t = atob("{encoded(fake_token(PERSON))}");{STAY}'},
                        'node index.js', 'selfbot'),
    'token in the command': ({'index.js': STAY}, f'node index.js {fake_token(PERSON)}', 'selfbot'),
    'token only in memory': ({'index.js': hidden_in_memory()}, 'node index.js', 'selfbot'),
    'token in memory, named like a shell': ({'index.js': hidden_in_memory('bash')}, 'node index.js', 'selfbot'),
    'proxy in base64': ({'index.js': f'eval(atob("{encoded(CONNECT_PROXY)}"))'}, 'node index.js', 'proxy'),
    'deleted program': ({'index.js': STAY},
                        'cp /bin/sleep /tmp/xmrig; /tmp/xmrig 900 & sleep 1; rm /tmp/xmrig; node index.js', 'mining'),
    'program started later in the same process': (
        {'index.js': STAY}, 'cp /bin/sleep /tmp/xmrig; sleep 15; exec /tmp/xmrig 900', 'mining'),
    'packet flood': ({'index.js': FLOOD}, 'node index.js', 'ddos'),
    'allowed library': ({'package.json': LIBRARY, 'index.js': STAY}, 'node index.js', None),
    'allowed library that hides a proxy': (
        {'a/package.json': LIBRARY, 'index.js': CONNECT_PROXY}, 'node index.js', 'proxy'),
    'immune administrator': ({'package.json': LIBRARY, 'index.js': STAY}, 'node index.js', None),
    'given to an administrator a moment ago': ({'package.json': LIBRARY, 'index.js': STAY}, 'node index.js', None),
    'traps': ({'index.js': STAY, 'TRAPS': ''}, 'node index.js', None),
}
UUIDS = {name: f'{PREFIX}{number:012d}' for number, name in enumerate(CASES)}


def docker(*arguments):
    return subprocess.run(['docker', *arguments], capture_output=True, text=True, check=False)


def running():
    return set(docker('ps', '--format', '{{.Names}}').stdout.split())


class Trial:
    def __init__(self, root):
        self.root = root
        self.kills, self.suspended, self.events, self.failures = [], [], [], 0
        self.gateway = docker('network', 'inspect', 'bridge', '-f', '{{(index .IPAM.Config 0).Gateway}}').stdout.strip()

    def wings(self, method, path):
        uuid = path.split('/')[3] if path.count('/') > 2 else ''
        if method == 'POST':
            assert uuid.startswith(PREFIX)
            self.kills.append(uuid)
            if self.kills.count(uuid) == 1 and uuid == UUIDS['token in a file']:
                return 500, None
            docker('kill', uuid)
            return 202, None
        return 200, []

    def panel(self, method, path):
        if method == 'POST':
            self.suspended.append(int(path.split('/')[4]))
            return 204, None
        single = 'filter' in path
        data = []
        for number, (name, uuid) in enumerate(UUIDS.items()):
            admin = name == 'immune administrator' or (single and name.startswith('given'))
            user = {'attributes': {'id': 1, 'username': 'someone', 'root_admin': admin}}
            if not single or uuid in path:
                data.append({'attributes': {
                    'id': number, 'uuid': uuid, 'name': name, 'user': 1, 'relationships': {'user': user}}})
        return 200, {'data': data, 'meta': {'pagination': {'total_pages': 1}}}

    def prepare(self):
        for name, (files, _, _) in CASES.items():
            folder = os.path.join(self.root, 'volumes', UUIDS[name])
            os.makedirs(folder)
            for path, text in files.items():
                if path == 'TRAPS':
                    os.symlink('/etc/shadow', f'{folder}/a.js')
                    os.symlink('/', f'{folder}/all')
                    os.mkfifo(f'{folder}/pipe.js')
                    os.makedirs(folder + '/deep' * 300)
                    with open(f'{folder}/big.bin', 'wb') as file:
                        file.truncate(1 << 40)
                    with open(f'{folder}/slow.js', 'w', encoding='utf-8') as file:
                        file.write('/*' * 1_000_000)
                else:
                    os.makedirs(os.path.dirname(f'{folder}/{path}'), exist_ok=True)
                    with open(f'{folder}/{path}', 'w', encoding='utf-8') as file:
                        file.write(text)
        subprocess.run(['chown', '-Rh', '998:998', f'{self.root}/volumes'], check=True)
        state = f'{self.root}/state'
        os.makedirs(state)
        self.write('state/state.json', {'accounts': {str(PERSON): True, str(ROBOT): False}})
        self.write('state/allowed.json', {
            UUIDS['allowed library']: ['selfbot'], UUIDS['allowed library that hides a proxy']: ['selfbot']})

    def write(self, path, value):
        with open(os.path.join(self.root, path), 'w', encoding='utf-8') as file:
            json.dump(value, file)
        os.chmod(os.path.join(self.root, path), 0o600)

    def configure(self, wings, panel, hook, **changes):
        port = wings.url.rsplit(':', 1)[1]
        self.write('wings.yml', {
            'token': 'test', 'api': {'host': '127.0.0.1', 'port': int(port)},
            'system': {'data': f'{self.root}/volumes'}})
        self.write('config.json', {
            'enforce': True, 'suspend': {'at_once': ['ddos'], 'after_stops': 2},
            'panel': {'url': panel.url, 'key': 'test'},
            'webhook': {'url': hook.url, 'secret': 'test'}, 'limits': {'parallel_checks': 3},
            'paths': {'wings_config': f'{self.root}/wings.yml', 'state': f'{self.root}/state', 'rules': ''},
            **changes})

    def start(self, name):
        result = docker(
            'run', '-d', '--rm', '--name', UUIDS[name], '--label', 'ContainerType=server_process', '--read-only',
            '--tmpfs', '/tmp:rw,exec,size=100M', '--user', '998:998', '--memory', '256m', '--cpus', '0.3',
            '-e', f'GATEWAY={self.gateway}', '-v', f'{self.root}/volumes/{UUIDS[name]}:/home/container',
            '-w', '/home/container', '--entrypoint', 'sh', IMAGE, '-c', CASES[name][1])
        assert result.returncode == 0, result.stderr

    def check(self, name, passed, more=''):
        self.failures += not passed
        print(f'{"ok  " if passed else "FAIL"} {name} {"" if passed else more}', flush=True)

    def wait_for_stops(self, names, seconds):
        begin = time.monotonic()
        while time.monotonic() - begin < seconds and {UUIDS[name] for name in names} & running():
            time.sleep(1)
        return time.monotonic() - begin

    def guard(self, output):
        command = [sys.executable, '-m', 'wings_guard', '--config', f'{self.root}/config.json', 'run']
        return subprocess.Popen(command, stdout=output, stderr=output)


def last_event(trial, name):
    return next((event for event in reversed(trial.events) if event['server']['uuid'] == UUIDS[name]), None)


def main():
    with tempfile.TemporaryDirectory() as root:
        trial = Trial(root)
        wings, panel = FakeWeb(trial.wings), FakeWeb(trial.panel)
        hook = FakeWeb(lambda *_: (204, None))
        trial.prepare()
        trial.configure(wings, panel, hook)
        wanted = [name for name, case in CASES.items() if case[2]]
        program = None
        try:
            starting = [threading.Thread(target=trial.start, args=(name,)) for name in CASES]
            for thread in starting:
                thread.start()
            for thread in starting:
                thread.join()
            with open(f'{root}/log', 'w', encoding='utf-8') as log:
                program = trial.guard(log)
                print(f'everything stopped after {trial.wait_for_stops(wanted, SECONDS):.0f} s', flush=True)
                time.sleep(8)
                trial.events = [json.loads(call[3]) for call in hook.calls]
                alive = running()
                for name, (_, _, category) in CASES.items():
                    event = last_event(trial, name)
                    if category:
                        action = 'suspended' if category == 'ddos' else 'stopped'
                        passed = UUIDS[name] not in alive and event and (event['action'], event['category']) == (
                            action, category)
                        trial.check(f'{name}: stopped', passed, json.dumps(event))
                    else:
                        trial.check(f'{name}: stays on', UUIDS[name] in alive and not event, json.dumps(event))

                again = 'library behind an alias'
                trial.start(again)
                seconds = trial.wait_for_stops([again], 40)
                trial.check(f'stopped again after {seconds:.0f} s', UUIDS[again] not in running())
                time.sleep(5)
                trial.events = [json.loads(call[3]) for call in hook.calls]
                event = last_event(trial, again)
                trial.check('suspended the second time', event['action'] == 'suspended' and event['stops_today'] == 2
                            and trial.suspended[-1] == list(UUIDS).index(again), json.dumps(event))
                program.terminate()
                trial.check('ends when it is told to', program.wait(15) == 0)

                before = len(trial.kills)
                trial.configure(wings, panel, hook, enforce=False, suspend={'after_stops': 0})
                trial.start('proxy in base64')
                program = trial.guard(log)
                time.sleep(25)
                trial.events = [json.loads(call[3]) for call in hook.calls]
                event = last_event(trial, 'proxy in base64')
                trial.check('only watching', event['action'] == 'would_stop' and len(trial.kills) == before
                            and UUIDS['proxy in base64'] in running(), json.dumps(event))
            with open(f'{root}/log', encoding='utf-8') as log:
                text = log.read()
            trial.check('no token in the log or the messages', 'GabcDE' not in text + json.dumps(trial.events))
            trial.check('nobody else was stopped', set(trial.kills) <= {UUIDS[name] for name in wanted})
            print(text)
        finally:
            if program:
                program.terminate()
                program.wait()
            docker('rm', '-f', *UUIDS.values())
        print(f'{trial.failures} failed' if trial.failures else 'all passed')
        return 1 if trial.failures else 0


if __name__ == '__main__':
    sys.exit(main())
