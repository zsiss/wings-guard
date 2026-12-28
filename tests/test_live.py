import ipaddress
import os
import socket
import subprocess
import sys
import threading
import time
import unittest

from tests.samples import fake_token
from tests.web import FakeWeb
from wings_guard import network, processes
from wings_guard.rules import Rules

RULES = Rules()


class Program(unittest.TestCase):
    def start(self, arguments, **options):
        program = subprocess.Popen(arguments, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, **options)
        self.addCleanup(program.stdout.close)
        self.addCleanup(program.wait)
        self.addCleanup(program.kill)
        return program

    def test_deleted_program_with_a_known_name(self):
        path = f'/tmp/{os.getpid()}/xmrig'
        os.makedirs(os.path.dirname(path))
        self.addCleanup(os.rmdir, os.path.dirname(path))
        subprocess.run(['cp', '-L', '/bin/sh', path], check=True)
        program = self.start([path, '-c', 'echo ready; read line'], stdin=subprocess.PIPE)
        self.addCleanup(program.stdin.close)
        self.assertEqual(program.stdout.readline(), b'ready\n')
        os.unlink(path)
        found = processes.scan_program(RULES, program.pid, {})
        self.assertEqual([(item['category'], item['level']) for item in found], [('mining', 'certain')])

    def test_common_word_as_a_name_is_only_a_suspicion(self):
        self.assertEqual(processes.known_program({'clash'}, 'x')[0]['level'], 'strong')
        self.assertEqual(processes.known_program({'node', 'python3.12'}, 'x'), [])

    def test_name_given_by_the_program_itself_is_not_used(self):
        program = self.start(['xmrig', '-c', 'echo ready; read line'], executable='/bin/sh', stdin=subprocess.PIPE)
        self.addCleanup(program.stdin.close)
        self.assertEqual(program.stdout.readline(), b'ready\n')
        self.assertEqual(processes.scan_program(RULES, program.pid, {}), [])

    def test_command_and_variables(self):
        program = self.start(['/bin/sleep', '60'], env={'TOKEN': fake_token(642000000000000000)})
        time.sleep(0.2)
        self.assertEqual(processes.scan_command(RULES, program.pid)[1], {'server variables': {642000000000000000}})

    def test_account_that_is_only_in_memory(self):
        hidden = [ord(c) ^ 90 for c in fake_token(642000000000000000)]
        code = f't = "".join(chr(c ^ 90) for c in {hidden}); print("ready", flush=True); input()'
        program = self.start([sys.executable, '-c', code], stdin=subprocess.PIPE)
        self.addCleanup(program.stdin.close)
        program.stdout.readline()
        self.assertEqual(processes.scan_memory(RULES, program.pid)[1], {642000000000000000})

    def test_rules_see_what_is_only_in_memory(self):
        words = ['--randomx-wrmsr', '--randomx-no-rdmsr', '--randomx-1gb-pages', 'cn-heavy/xhv', 'randomx/wow']
        hidden = [[ord(c) ^ 90 for c in word] for word in words]
        code = f't = ["".join(chr(c ^ 90) for c in w) for w in {hidden}]; print("ready", flush=True); input()'
        program = self.start([sys.executable, '-c', code], stdin=subprocess.PIPE)
        self.addCleanup(program.stdin.close)
        program.stdout.readline()
        before = processes.resident_pages(program.pid)
        found, _ = processes.scan_memory(RULES, program.pid)
        self.assertEqual([item['rule'] for item in found], ['net_miner_xmrig'])
        self.assertEqual(processes.resident_pages(program.pid), before)

    def test_only_real_shells_are_skipped(self):
        code = 'import ctypes; ctypes.CDLL(None).prctl(15, b"bash", 0, 0, 0); print("ready", flush=True); input()'
        program = self.start([sys.executable, '-c', code], stdin=subprocess.PIPE)
        self.addCleanup(program.stdin.close)
        program.stdout.readline()
        self.assertEqual(processes.read_text(f'/proc/{program.pid}/comm'), b'bash\n')
        self.assertEqual(processes.worth_reading([program.pid], set(), 5), [program.pid])

    def test_unread_programs_come_first(self):
        first, second = self.start(['/bin/sleep', '60']), self.start(['/bin/sleep', '60'])
        self.assertEqual(processes.worth_reading([first.pid, second.pid], {first.pid}, 1), [second.pid])


class Connections(unittest.TestCase):
    def test_addresses(self):
        self.assertEqual(network._address('0100007F:1F90'), (ipaddress.ip_address('127.0.0.1'), 8080))
        mapped = '0000000000000000FFFF00000100007F:0050'
        self.assertEqual(network._address(mapped), (ipaddress.ip_address('127.0.0.1'), 80))

    def test_own_connections(self):
        with socket.create_server(('0.0.0.0', 0)) as outside, socket.create_server(('127.0.0.1', 0)) as inside:
            listening, _ = network.connections(os.getpid())
            self.assertIn(outside.getsockname()[1], listening)
            self.assertNotIn(inside.getsockname()[1], listening)

    def test_unanswered_connections(self):
        one = [(network.TRYING, '1.1.1.1', 80)] * 200
        many = [(network.TRYING, f'1.1.1.{number}', 80) for number in range(200)]
        self.assertEqual(network.scan_connections(one)[0]['category'], 'ddos')
        self.assertEqual(network.scan_connections(many)[0]['category'], 'scanner')
        self.assertEqual(network.scan_connections(one[:50]), [])

    def test_many_connections_to_one_address(self):
        found = network.scan_connections([(network.CONNECTED, '1.1.1.1', 443)] * 400)
        self.assertEqual([item['level'] for item in found], ['strong'])

    def test_flood(self):
        traffic, sent, results = network.Traffic(10000), 0, []
        for second in range(0, 15, 3):
            results.append(bool(traffic.look(second, 0, sent)))
            sent += 60000
        self.assertEqual(results, [False, False, False, True, True])

    def test_a_download_is_not_a_flood(self):
        traffic = network.Traffic(10000)
        for second in range(0, 60, 3):
            self.assertEqual(traffic.look(second, second * 20000, second * 20000), [])

    def test_ports_take_turns(self):
        listening = set(range(1000, 1020))
        self.assertEqual(network.ports_to_probe(listening, {1015}, 0, 8)[0], 1015)
        seen = {port for turn in range(3) for port in network.ports_to_probe(listening, {1015}, turn, 8)}
        self.assertEqual(seen, listening)
        self.assertEqual(network.ports_to_probe({5, 6}, {6}, 9, 8), [6, 5])


class Probe(unittest.TestCase):
    def answer_once_per_connection(self, answer):
        server = socket.create_server(('127.0.0.1', 0))
        self.addCleanup(server.close)

        def serve():
            while True:
                try:
                    link, _ = server.accept()
                except OSError:
                    return
                with link:
                    reply = answer(link.recv(1024))
                    if reply:
                        link.sendall(reply)

        threading.Thread(target=serve, daemon=True).start()
        return server.getsockname()[1]

    def test_proxies(self):
        for reason, answer in (
            ('SOCKS5 proxy', lambda data: b'\x05\x00' if data[:1] == b'\x05' else b''),
            ('SOCKS5 proxy', lambda data: b'\x05\xff' if data[:1] == b'\x05' else b''),
            ('SOCKS4 proxy', lambda data: b'\0\x5a' + b'\0' * 6 if data[:1] == b'\x04' else b''),
            ('HTTP proxy', lambda data: b'HTTP/1.1 407 No\r\nProxy-Authenticate: Basic\r\n\r\n'
             if data[:7] == b'CONNECT' else b''),
            ('HTTP proxy', lambda data: b'HTTP/1.1 200 OK\r\n\r\n<title>Example Domain</title>'
             if data[:15] == b'GET http://exam' else b''),
        ):
            with self.subTest(reason):
                port = self.answer_once_per_connection(answer)
                self.assertEqual([item['reason'] for item in network.probe('127.0.0.1', port)], [reason])

    def test_other_servers(self):
        web = FakeWeb(lambda *_: (200, b'hello'))
        self.addCleanup(web.close)
        self.assertEqual(network.probe('127.0.0.1', web.server.server_port), [])
        for answer in (lambda data: data, lambda data: b'HTTP/1.1 200 OK\r\n\r\nhello', lambda data: b''):
            self.assertEqual(network.probe('127.0.0.1', self.answer_once_per_connection(answer)), [])
