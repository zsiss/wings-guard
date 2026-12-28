import ipaddress
import re
import socket
import ssl

from wings_guard.findings import finding
from wings_guard.processes import read_text

LISTENING = '0A'
CONNECTED = '01'
TRYING = '02'
UNANSWERED_MAX = 200
MANY_ADDRESSES = 100
SAME_ADDRESS_MAX = 400
FLOOD_SECONDS = 8
TARGET = 'one.one.one.one'


def _address(text):
    address, port = text.split(':')
    raw = bytes.fromhex(address)
    raw = b''.join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
    address = ipaddress.ip_address(raw)
    return getattr(address, 'ipv4_mapped', None) or address, int(port, 16)


def connections(pid):
    rows = []
    for name in ('tcp', 'tcp6'):
        lines = read_text(f'/proc/{pid}/net/{name}', 8 << 20).decode('ascii', 'replace').splitlines()[1:]
        rows += [line.split()[1:4] for line in lines if len(line.split()) > 3]
    listening, outgoing = {}, []
    for here, _, state in rows:
        if state == LISTENING:
            address, port = _address(here)
            listening[port] = listening.get(port, True) and address.is_loopback
    for here, there, state in rows:
        if state in (CONNECTED, TRYING) and _address(here)[1] not in listening:
            address, port = _address(there)
            if not address.is_loopback:
                outgoing.append((state, address, port))
    return {port for port, inside_only in listening.items() if not inside_only}, outgoing


def scan_connections(outgoing):
    found = []
    trying = [address for state, address, _ in outgoing if state == TRYING]
    if len(trying) >= UNANSWERED_MAX:
        many = len(set(trying)) >= MANY_ADDRESSES
        reason = f'{len(trying)} unanswered connections at the same time' + (' to different addresses' if many else '')
        found.append(finding('scanner' if many else 'ddos', 'certain', reason, 'network', 'unanswered connections'))
    targets = {}
    for _, address, port in outgoing:
        targets[address, port] = targets.get((address, port), 0) + 1
    most = max(targets.values(), default=0)
    if most >= SAME_ADDRESS_MAX:
        found.append(finding('ddos', 'strong', f'{most} connections to one address', 'network', 'one address'))
    return found


def packets(pid):
    received = sent = 0
    for line in read_text(f'/proc/{pid}/net/dev').decode('ascii', 'replace').splitlines():
        name, separator, rest = line.partition(':')
        if separator and name.strip() != 'lo':
            parts = rest.split()
            received += int(parts[1])
            sent += int(parts[9])
    return received, sent


class Traffic:
    def __init__(self, limit):
        self.limit = limit
        self.last = None
        self.seconds = 0

    def look(self, now, received, sent):
        last, self.last = self.last, (now, received, sent)
        if not last or now - last[0] < 1:
            return []
        elapsed = now - last[0]
        out, back = (sent - last[2]) / elapsed, (received - last[1]) / elapsed
        self.seconds = self.seconds + elapsed if out > self.limit and out > back * 4 else 0
        if self.seconds < FLOOD_SECONDS:
            return []
        return [finding('ddos', 'certain', f'Packet flood ({int(out)} packets per second)', 'network', 'packet flood')]


def _ask(ip, port, data, size=512):
    with socket.create_connection((ip, port), timeout=3) as link:
        link.settimeout(3)
        link.sendall(data)
        return link.recv(size)


def _is_socks5(ip, port):
    return _ask(ip, port, b'\x05\x02\x00\x02') in (b'\x05\x00', b'\x05\x02', b'\x05\xff')


def _is_socks4(ip, port):
    answer = _ask(ip, port, b'\x04\x01\x01\xbb\x01\x01\x01\x01\x00')
    return len(answer) == 8 and answer[0] == 0 and 0x5a <= answer[1] <= 0x5d


def _is_connect_proxy(ip, port):
    with socket.create_connection((ip, port), timeout=3) as link:
        link.settimeout(5)
        link.sendall(f'CONNECT {TARGET}:443 HTTP/1.1\r\nHost: {TARGET}:443\r\n\r\n'.encode())
        answer = link.recv(1024)
        if re.match(rb'HTTP/1\.[01] 407', answer) and b'proxy-authenticate' in answer.lower():
            return True
        if not re.match(rb'HTTP/1\.[01] 200', answer):
            return False
        with ssl.create_default_context().wrap_socket(link, server_hostname=TARGET) as tunnel:
            return bool(tunnel.getpeercert())


def _is_plain_proxy(ip, port):
    answer = b''
    with socket.create_connection((ip, port), timeout=3) as link:
        link.settimeout(5)
        link.sendall(b'GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n')
        while len(answer) < 20000:
            part = link.recv(4096)
            if not part:
                break
            answer += part
    return b'<title>Example Domain</title>' in answer


PROBES = (
    ('SOCKS5 proxy', _is_socks5),
    ('SOCKS4 proxy', _is_socks4),
    ('HTTP proxy', _is_connect_proxy),
    ('HTTP proxy', _is_plain_proxy),
)


def probe(ip, port):
    for reason, answers in PROBES:
        try:
            if answers(ip, port):
                return [finding('proxy', 'certain', reason, f'port {port}')]
        except (OSError, ValueError):
            pass
    return []


def ports_to_probe(listening, allocated, turn, most):
    ports = sorted(listening & allocated) + sorted(listening - allocated)
    if len(ports) <= most:
        return ports
    start = turn * most % len(ports)
    return (ports + ports)[start:start + most]
