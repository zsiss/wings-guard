import signal
import time

from wings_guard import config as settings
from wings_guard.checks import Checks
from wings_guard.docker import Docker
from wings_guard.findings import is_certain, judge
from wings_guard.jobs import Job
from wings_guard.network import packets
from wings_guard.notify import RETRY_SECONDS, Notifier, make_event
from wings_guard.panel import Panel
from wings_guard.processes import by_namespace
from wings_guard.rules import RuleError, Rules
from wings_guard.server import Server
from wings_guard.store import Store
from wings_guard.web import WebError
from wings_guard.wings import Wings, WingsError

TICK = 3
OWNERS_EVERY = 300
OWNERS_AGAIN = 15
JOB_SECONDS = {'files': 400, 'programs': 90, 'live': 300, 'stop': 120}
STOP_AGAIN = 60
TELL_FAILED_EVERY = 3600


def log(*parts):
    print(*parts, flush=True)


def describe(found, most=4):
    return '; '.join(
        f'{item["category"]}/{item["level"]}: {item["reason"]} [{item["where"]}]' for item in found[:most])


class Guard:
    def __init__(self, config):
        self.config = config
        paths = config['paths']
        self.store = Store(paths['state'])
        self.rules = Rules(paths['rules'])
        self.docker = Docker(paths['docker_socket'])
        self.wings = Wings(paths['wings_config'])
        panel = config['panel']
        self.panel = Panel(panel['url'], panel['key']) if panel['url'] else None
        self.notifier = Notifier(config, self.store.outbox)
        self.checks = Checks(
            self.rules, self.wings.volumes, config['discord']['bot_token'], self.store.accounts, config['probe_ports'])
        self.servers = {}
        self.owners = {}
        self.owners_job = None
        self.owners_at = float('-inf')
        self.delivery = None

    def read_owners(self):
        if self.panel:
            return self.panel.servers()
        return {uuid: {'name': item['name'], 'owner': None} for uuid, item in self.wings.servers().items()}

    def is_immune(self, uuid, owner):
        immune = self.config['immune']
        return (
            uuid in immune['servers'] or owner['owner'] in immune['users']
            or bool(immune['admins'] and owner.get('admin'))
        )

    def action_of(self, uuid):
        allowed = self.store.allowed().get(uuid, ())
        actions = self.config['actions']
        return lambda category: 'ignore' if category in allowed else actions[category]

    def enough(self, uuid):
        action = self.action_of(uuid)
        enforce = self.config['enforce']
        return lambda found: enforce and is_certain(item for item in found if action(item['category']) == 'stop')

    def refresh_owners(self, unknown):
        now = time.monotonic()
        if self.owners_job:
            if self.owners_job.is_ready():
                owners = self.owners_job.result()
                if owners is None:
                    source = 'panel' if self.panel else 'Wings'
                    log(f'The {source} gave no list of servers, the last one is used: {self.owners_job.error}')
                else:
                    self.owners = owners
                self.owners_job = None
        elif now - self.owners_at > (OWNERS_AGAIN if unknown else OWNERS_EVERY):
            self.owners_at = now
            self.owners_job = Job(lambda note: self.read_owners(), 60)

    def deliver(self):
        if self.delivery:
            if self.delivery.is_ready():
                problems = self.delivery.result()
                if self.delivery.error or problems:
                    self.notifier.next_try = time.monotonic() + RETRY_SECONDS
                    log('A message could not be sent, it is tried again:', self.delivery.error or '; '.join(problems))
                self.delivery = None
        elif time.monotonic() >= self.notifier.next_try and self.notifier.waiting():
            self.delivery = Job(lambda note: self.notifier.deliver(), 120)

    def tell(self, action, uuid, owner, found, count, problem=''):
        event = make_event(action, uuid, owner, found, count, problem, self.config['panel']['url'].rstrip('/'))
        self.store.remember(event)
        self.notifier.queue(event)
        self.store.save()

    def start_job(self, server, kind, work):
        server.jobs[kind] = Job(work, JOB_SECONDS[kind])

    def collect(self, server):
        for kind in [kind for kind, job in server.jobs.items() if job.is_ready()]:
            job = server.jobs.pop(kind)
            answer = job.result()
            if kind == 'stop':
                self.stop_done(server, *(answer or ('failed', '')))
            elif answer is None:
                self.job_failed(server, kind, job)
            else:
                self.store.accounts.update(answer['learned'])
                if kind == 'files':
                    server.folder.seen = answer['seen']
                    server.from_files = answer['found']
                    if not answer['complete']:
                        server.files_due = time.monotonic()
                else:
                    server.add_running(answer['found'])
                    if kind == 'programs':
                        server.checked_programs = answer['checked']
                    else:
                        server.memory_read.update(answer['read'])

    def job_failed(self, server, kind, job):
        log(f'{server.uuid[:8]} the {kind} check {job.error}' + (f' at {job.last_note!r}' if job.last_note else ''))
        if kind == 'files' and job.last_note:
            server.folder.broken[job.last_note] = 'File that stops the scanner'
            server.files_due = time.monotonic()

    def look(self, server, pids):
        self.collect(server)
        if server.stopped or 'stop' in server.jobs:
            return
        if not server.host_network:
            server.add_running(server.traffic.look(time.monotonic(), *packets(server.box['pid'])))
        if 'programs' not in server.jobs:
            fresh = server.new_programs(pids)
            if fresh:
                self.start_job(server, 'programs', self.checks.programs(server, fresh))
        if server.found:
            self.act(server)

    def act(self, server):
        uuid, owner = server.uuid, server.owner
        verdict, found = judge(server.found, self.action_of(uuid))
        if not verdict:
            return
        if verdict == 'stop' and self.config['enforce']:
            if time.monotonic() >= server.stop_after:
                for kind in ('files', 'programs', 'live'):
                    if kind in server.jobs:
                        server.jobs.pop(kind).end()
                server.verdict = found
                suspend = self.should_suspend(uuid, found)
                self.start_job(server, 'stop', self.stopping(uuid, server.box['id'], owner, suspend))
            return
        action = 'would_stop' if verdict == 'stop' else 'alert'
        categories = ','.join(sorted({item['category'] for item in found if item['level'] != 'hint'}))
        if self.store.should_tell(f'{uuid}:{action}:{categories}'):
            log(f'{uuid[:8]} {"WOULD BE STOPPED" if action == "would_stop" else "suspicious"}: {describe(found)}')
            self.tell(action, uuid, owner, found, self.store.recent_stops(uuid))

    def should_suspend(self, uuid, found):
        if not self.panel:
            return False
        settings, action = self.config['suspend'], self.action_of(uuid)
        if settings['after_stops'] and self.store.recent_stops(uuid) + 1 >= settings['after_stops']:
            return True
        return is_certain(
            item for item in found if item['category'] in settings['at_once'] and action(item['category']) == 'stop')

    def stopping(self, uuid, container, owner, suspend):
        def work(note):
            now = owner
            if self.panel:
                try:
                    now = self.panel.server(uuid) or owner
                except WebError as error:
                    log(f'{uuid[:8]} the panel {error}, the last known owner is used')
            if self.is_immune(uuid, now):
                return 'immune', ''
            if not self.kill(uuid, container):
                return 'failed', ''
            if suspend:
                try:
                    self.panel.suspend(now['panel_id'])
                    return 'suspended', ''
                except WebError as error:
                    log(f'{uuid[:8]} could not be suspended: the panel {error}')
                    return 'stopped', f'It should be suspended too, but the panel {error}.'
            return 'stopped', ''

        return work

    def kill(self, uuid, container):
        for _ in range(3):
            try:
                self.wings.kill(uuid)
            except WebError as error:
                log(f'{uuid[:8]} Wings {error}')
            for _ in range(15):
                time.sleep(0.5)
                if self.docker.running().get(uuid) != container:
                    return True
        return False

    def stop_done(self, server, result, problem=''):
        uuid, owner = server.uuid, server.owner
        if result == 'immune':
            self.owners_at = float('-inf')
            server.stop_after = time.monotonic() + STOP_AGAIN
            log(f'{uuid[:8]} belongs to an immune account now, it stays on')
            return
        if result == 'failed':
            server.stop_after = time.monotonic() + STOP_AGAIN
            log(f'{uuid[:8]} COULD NOT BE STOPPED: {describe(server.verdict)}')
            if self.store.should_tell(f'{uuid}:failed', TELL_FAILED_EVERY):
                self.tell('failed', uuid, owner, server.verdict, self.store.recent_stops(uuid))
            return
        server.stopped = server.stopped_before = True
        log(f'{uuid[:8]} {result}: {describe(server.verdict)}')
        self.tell(result, uuid, owner, server.verdict, self.store.count_stop(uuid), problem)

    def plan(self, processes):
        now, waiting = time.monotonic(), []
        active = [server for server in self.servers.values() if server.box and not server.stopped]
        busy = sum(kind in server.jobs for server in active for kind in ('files', 'live'))
        for server in active:
            if server.jobs.keys() & {'files', 'live', 'stop'}:
                continue
            for due, kind in ((server.files_due, 'files'), (server.live_due[0], 'live')):
                if due <= now:
                    waiting.append((not server.stopped_before, due, server.uuid, kind, server))
        for *_, kind, server in sorted(waiting, key=lambda item: item[:4]):
            if busy >= self.config['limits']['parallel_checks']:
                break
            if server.jobs.keys() & {'files', 'live'}:
                continue
            busy += 1
            if kind == 'files':
                server.files_due = now + self.config['limits']['files_every_seconds']
                self.start_job(server, 'files', self.checks.files(server, self.enough(server.uuid)))
            else:
                later = [due for due in server.live_due if due > now]
                server.live_due = later or [now + self.config['limits']['live_every_seconds']]
                server.live_turn += 1
                self.start_job(server, 'live', self.checks.live(server, processes.get(server.namespace, [])))

    def tick(self):
        running, processes, unknown = self.docker.running(), by_namespace(), False
        for uuid, server in self.servers.items():
            if uuid not in running and server.box:
                if 'stop' in server.jobs:
                    job = server.jobs.pop('stop')
                    self.stop_done(server, *(job.result() or ('failed', '')))
                server.leave()
        for uuid, container in running.items():
            owner = self.owners.get(uuid)
            if not owner:
                unknown = True
                continue
            if self.is_immune(uuid, owner):
                if uuid in self.servers:
                    self.servers.pop(uuid).leave()
                continue
            if uuid not in self.servers:
                self.servers[uuid] = Server(uuid, self.config['limits']['flood_packets_per_second'])
            server = self.servers[uuid]
            server.owner = owner
            try:
                if 'stop' not in server.jobs and not server.is_same(container):
                    box = self.docker.inspect(uuid)
                    if not box:
                        continue
                    server.begin(box)
                    log(f'{uuid[:8]} started, checking')
                self.look(server, processes.get(server.namespace, []))
            except (OSError, ValueError, KeyError) as error:
                log(f'{uuid[:8]} could not be checked now: {type(error).__name__}: {error}')
        for uuid in [uuid for uuid in self.servers if uuid not in running and uuid not in self.owners]:
            self.servers.pop(uuid)
        self.plan(processes)
        self.refresh_owners(unknown)
        self.deliver()

    def end(self):
        for server in self.servers.values():
            server.end_jobs()
        for job in (self.owners_job, self.delivery):
            if job:
                job.end()
        self.store.save()


def run(path):
    guard = Guard(settings.load(path))
    asked = []
    signal.signal(signal.SIGHUP, lambda *_: asked.append('reload'))
    signal.signal(signal.SIGTERM, lambda *_: asked.append('end'))
    signal.signal(signal.SIGINT, lambda *_: asked.append('end'))
    greet(guard)
    while 'end' not in asked:
        begin = time.monotonic()
        if asked:
            asked.clear()
            try:
                fresh = Guard(settings.load(path))
            except (settings.ConfigError, RuleError, WingsError, OSError) as error:
                log(f'The new settings have a mistake, the old ones stay: {error}')
            else:
                guard.end()
                guard = Guard(fresh.config)
                greet(guard)
        try:
            guard.tick()
        except (OSError, ValueError, KeyError) as error:
            log(f'Trouble: {type(error).__name__}: {error}')
        if 'end' not in asked:
            time.sleep(max(TICK - (time.monotonic() - begin), 0.5))
    guard.end()
    log('Stopped.')


def greet(guard):
    enforce = guard.config['enforce']
    mode = 'Servers that break the rules are stopped.' if enforce else 'ONLY WATCHING, nothing is stopped.'
    log(f'Ready with {len(guard.rules.table)} rules. {mode}')
    if guard.config['readable_by_others']:
        log('The configuration file can be read by other users. Run: chmod 600 on it.')
