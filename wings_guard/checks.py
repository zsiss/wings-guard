import os

from wings_guard import network, processes
from wings_guard.accounts import Accounts
from wings_guard.files import Folder
from wings_guard.packages import scan_variables

FILES_SECONDS = 300
PROCESSES_MAX = 16
PORTS_MAX = 8
OWN_VARIABLES = ('P_SERVER', 'PATH=', 'TZ=')
TEMPORARY = ('tmp', 'dev/shm')


class Checks:
    def __init__(self, rules, volumes, bot_token, known_accounts, probe_ports):
        self.rules = rules
        self.volumes = volumes
        self.bot_token = bot_token
        self.known_accounts = known_accounts
        self.probe_ports = probe_ports

    def _accounts(self):
        return Accounts(self.bot_token, self.known_accounts)

    def files(self, server, stop, seconds=FILES_SECONDS):
        folder, environment = server.folder, server.box['env'] if server.box else []

        def work(note):
            people = self._accounts()
            found, accounts, complete = folder.scan(
                self.rules, os.path.join(self.volumes, server.uuid), stop=stop, note=note, seconds=seconds)
            text = '\n'.join(line for line in environment if not line.startswith(OWN_VARIABLES))
            if text:
                more, numbers = self.rules.match_text(text.encode(), 'source', 'server variables')
                found = found + more + scan_variables(text, 'server variables')
                if numbers:
                    accounts['server variables'] = numbers
            return {
                'found': found + people.in_files(accounts),
                'learned': people.learned,
                'seen': folder.seen,
                'complete': complete,
            }

        return work

    def programs(self, server, pids):
        checked = server.checked_programs

        def work(note):
            people, found, accounts = self._accounts(), [], {}
            for pid in pids:
                note(f'process {pid}')
                found += processes.scan_program(self.rules, pid, checked)
                more, numbers = processes.scan_command(self.rules, pid)
                found += more
                for where, some in numbers.items():
                    accounts.setdefault(where, set()).update(some)
            return {'found': found + people.in_files(accounts), 'learned': people.learned, 'checked': checked}

        return work

    def live(self, server, pids):
        box, turn = server.box, server.live_turn
        reading = processes.worth_reading(pids, server.memory_read, PROCESSES_MAX)

        def work(note):
            people, found, accounts = self._accounts(), [], set()
            for folder in TEMPORARY:
                root = f'/proc/{box["pid"]}/root/{folder}'
                found += Folder().scan(self.rules, root, label=f'/{folder}/', note=note, seconds=60)[0]
            for pid in reading:
                note(f'process {pid}')
                more, numbers = processes.scan_memory(self.rules, pid)
                found += more
                accounts |= numbers
            found += people.in_memory(accounts)
            if not server.host_network:
                listening, outgoing = network.connections(box['pid'])
                found += network.scan_connections(outgoing)
                if self.probe_ports and box['ip']:
                    for port in network.ports_to_probe(listening, box['ports'], turn, PORTS_MAX):
                        note(f'port {port}')
                        found += network.probe(box['ip'], port)
            return {'found': found, 'learned': people.learned, 'read': reading}

        return work
