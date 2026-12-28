import argparse
import json
import os
import sys
import time

from wings_guard import __version__
from wings_guard import config as settings
from wings_guard.docker import UUID
from wings_guard.files import Folder, scan_descriptor
from wings_guard.findings import CATEGORIES, judge
from wings_guard.jobs import Job
from wings_guard.notify import make_event
from wings_guard.rules import RuleError, Rules
from wings_guard.store import Store
from wings_guard.web import WebError
from wings_guard.wings import WingsError

WORDS = {'stop': 'BREAKS THE RULES', 'alert': 'suspicious', None: 'ok'}


def as_json(value):
    print(json.dumps(value, ensure_ascii=False, indent=2))


def show(found):
    for item in found:
        print(f'    {item["category"]}/{item["level"]}: {item["reason"]} [{item["where"]}]')


def command_run(options):
    from wings_guard.guard import run
    run(options.config)
    return 0


def command_setup(options):
    from wings_guard.setup import run_setup
    check_root()
    run_setup(options.config)
    return 0


def command_scan(options):
    rules = Rules(options.rules)
    path = os.path.abspath(options.path)
    if os.path.isdir(path):
        found, _, complete = Folder().scan(rules, path)
    elif os.path.isfile(path):
        with open(path, 'rb') as file:
            found, _ = scan_descriptor(rules, file.fileno(), os.path.getsize(path), os.path.basename(path))
        complete = True
    else:
        print(f'{path} does not exist', file=sys.stderr)
        return 2
    verdict, found = judge(found, lambda category: 'stop')
    if options.json:
        as_json({'path': path, 'verdict': verdict or 'ok', 'complete': complete, 'findings': found})
    else:
        print(f'{path}: {WORDS[verdict]}')
        show(found)
    return 1 if verdict == 'stop' else 0


def check_server(guard, uuid, running):
    from wings_guard.processes import by_namespace
    from wings_guard.server import Server

    server = Server(uuid, guard.config['limits']['flood_packets_per_second'])
    box = guard.docker.inspect(uuid) if uuid in running else None
    if box:
        server.begin(box)
    problems, found = [], []
    works = [('files', guard.checks.files(server, lambda _: False, float('inf')), 3600)]
    if box:
        pids = by_namespace().get(server.namespace, [])
        works.append(('programs', guard.checks.programs(server, pids), 120))
        works.append(('live', guard.checks.live(server, pids), 300))
    for kind, work, seconds in works:
        job = Job(work, seconds)
        answer = job.result()
        if answer is None:
            problems.append(f'{kind}: {job.error}')
        else:
            guard.store.accounts.update(answer['learned'])
            found += answer['found']
    verdict, found = judge(found, guard.action_of(uuid))
    return bool(box), verdict, found, problems


def command_check(options):
    from wings_guard.guard import Guard

    guard = Guard(settings.load(options.config))
    owners = guard.read_owners()
    running = guard.docker.running()
    here = {uuid for uuid in owners if uuid in running or os.path.isdir(os.path.join(guard.wings.volumes, uuid))}
    wanted = sorted(uuid for uuid in here if not options.server or any(uuid.startswith(s) for s in options.server))
    if options.server and not wanted:
        print('No server on this node starts with that UUID', file=sys.stderr)
        return 2
    results = []
    for uuid in wanted:
        owner = owners[uuid]
        if guard.is_immune(uuid, owner) and not options.all:
            results.append({'uuid': uuid, 'name': owner['name'], 'verdict': 'immune'})
            if not options.json:
                print(f'{uuid[:8]}  {owner["name"]:<24.24}  immune')
            continue
        begin = time.monotonic()
        is_running, verdict, found, problems = check_server(guard, uuid, running)
        results.append({
            'uuid': uuid, 'name': owner['name'], 'running': is_running, 'verdict': verdict or 'ok', 'findings': found,
            'problems': problems,
        })
        if not options.json:
            state = 'running' if is_running else 'offline'
            seconds = time.monotonic() - begin
            print(f'{uuid[:8]}  {owner["name"]:<24.24}  {state}  {WORDS[verdict]}  ({seconds:.1f} s)', flush=True)
            show(found)
            for problem in problems:
                print(f'    not finished, {problem}')
    if options.json:
        as_json(results)
    return 1 if any(result['verdict'] == 'stop' for result in results) else 0


def open_store(options):
    return Store(settings.load(options.config)['paths']['state'])


def read_categories(names):
    if names == ['all']:
        return list(CATEGORIES)
    wrong = [name for name in names if name not in CATEGORIES]
    if wrong:
        raise settings.ConfigError(f'Unknown category: {", ".join(wrong)}. Known: all, {", ".join(CATEGORIES)}')
    return names


def read_uuid(text):
    if not UUID.fullmatch(text):
        raise settings.ConfigError('Give the full UUID of the server')
    return text


def command_allow(options):
    open_store(options).allow(read_uuid(options.server), read_categories(options.category))
    print('Allowed. The guard uses it within a few seconds.')
    return 0


def command_disallow(options):
    open_store(options).disallow(read_uuid(options.server), read_categories(options.category))
    print('No longer allowed. The guard uses it within a few seconds.')
    return 0


def command_allowed(options):
    allowed = open_store(options).allowed()
    if options.json:
        as_json(allowed)
    elif not allowed:
        print('Nothing is allowed.')
    else:
        for uuid, categories in allowed.items():
            print(f'{uuid}  {", ".join(categories)}')
    return 0


def command_history(options):
    events = open_store(options).events(options.number)
    if options.json:
        as_json(events)
        return 0
    if not events:
        print('Nothing happened yet.')
    for event in events:
        moment = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(event['at']))
        print(f'{moment}  {event["server"]["uuid"][:8]}  {event["server"]["name"]:<24.24}  {event["action"]}')
        show(event['findings'])
    return 0


def command_rules(options):
    table = Rules(options.rules).table
    if options.json:
        as_json(table)
        return 0
    for rule in table:
        scope = ','.join(rule['scope'])
        print(f'{rule["category"]:<9} {rule["level"]:<8} {scope:<22} {rule["rule"]}: {rule["reason"]}')
    print(f'{len(table)} rules')
    return 0


def check_root():
    if os.geteuid() != 0:
        raise PermissionError('run it as root')
    return 'yes'


def command_doctor(options):
    failed = []

    def step(name, work):
        try:
            print(f'ok      {name}: {work()}')
        except Exception as error:
            failed.append(name)
            print(f'FAILED  {name}: {error or type(error).__name__}')

    config = settings.load(options.config)
    print(f'ok      Settings: {options.config}')
    from wings_guard.guard import Guard
    guard = Guard(config)
    print(f'ok      Rules: {len(guard.rules.table)}')
    if config['readable_by_others']:
        failed.append('Settings')
        print(f'FAILED  Settings: other users can read them, run chmod 600 {options.config}')
    step('Root', check_root)
    step('Docker', lambda: f'{len(guard.docker.running())} servers running')
    step('Wings', lambda: f'{len(guard.wings.servers())} servers at {guard.wings.address}')
    step('Volumes', lambda: f'{len(os.listdir(guard.wings.volumes))} folders in {guard.wings.volumes}')
    if guard.panel:
        step('Panel', lambda: f'{len(guard.panel.servers())} servers at {guard.panel.url}')
    else:
        print('-       Panel: not set, so no owner is known and nobody is immune by account')
    if not config['discord']['bot_token']:
        print('-       Discord bot token: not set, so tokens of user accounts are not recognised')
    for target in guard.notifier.targets:
        if options.send:
            owner = {'name': 'Example server', 'owner': None}
            found = [{'category': 'evasion', 'level': 'hint', 'reason': 'Only a test', 'where': 'wings-guard doctor'}]
            event = make_event('test', '00000000-0000-4000-8000-000000000000', owner, found, 0)
            step(f'Message to {target}', lambda name=target: guard.notifier.send(name, event) or 'sent')
        else:
            print(f'-       Message to {target}: set, add --send to try it')
    mode = 'servers that break the rules are stopped' if config['enforce'] else 'only watching, nothing is stopped'
    print(f'-       Mode: {mode}')
    return 1 if failed else 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog='wings-guard', description='Finds and stops abuse on a Pterodactyl Wings node.')
    parser.add_argument('--version', action='version', version=__version__)
    parser.add_argument('--config', default=os.environ.get('WINGS_GUARD_CONFIG', settings.DEFAULT_PATH),
                        help=f'settings file (default: {settings.DEFAULT_PATH})')
    commands = parser.add_subparsers(dest='command', required=True, metavar='command')

    def add(name, work, text, json_output=False):
        command = commands.add_parser(name, help=text, description=text)
        command.set_defaults(work=work)
        if json_output:
            command.add_argument('--json', action='store_true', help='print JSON')
        return command

    add('setup', command_setup, 'Ask for the settings, test them and start the service.')
    add('run', command_run, 'Watch the node. This is what the service does.')
    check = add('check', command_check, 'Look once at the servers of this node and stop nothing.', True)
    check.add_argument('server', nargs='*', help='UUID, or the start of it (default: every server)')
    check.add_argument('--all', action='store_true', help='also look at immune servers')
    scan = add('scan', command_scan, 'Scan a folder or a file. Needs no Wings, Docker or settings.', True)
    scan.add_argument('path')
    scan.add_argument('--rules', help='folder with more rules')
    add('doctor', command_doctor, 'Test the settings, Docker, Wings, the panel and the messages.').add_argument(
        '--send', action='store_true', help='send a test message')
    allow = add('allow', command_allow, 'Accept a category on one server.')
    disallow = add('disallow', command_disallow, 'Take back what was accepted on one server.')
    for command in (allow, disallow):
        command.add_argument('server', help='full UUID')
        command.add_argument('category', nargs='+', help='one or more categories, or all')
    add('allowed', command_allowed, 'Show what is accepted.', True)
    history = add('history', command_history, 'Show the last events.', True)
    history.add_argument('-n', dest='number', type=int, default=20, help='how many (default: 20)')
    rules = add('rules', command_rules, 'Show the rules.', True)
    rules.add_argument('--rules', help='folder with more rules')
    return parser


def main(arguments=None):
    options = build_parser().parse_args(arguments)
    try:
        return options.work(options)
    except (settings.ConfigError, RuleError, WingsError, WebError, PermissionError) as error:
        print(error, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
