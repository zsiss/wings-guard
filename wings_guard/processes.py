import array
import mmap
import os
import re

from wings_guard.decode import token_accounts
from wings_guard.files import scan_descriptor
from wings_guard.findings import finding

PROGRAMS = {
    'mining': {
        'ccminer', 'cpuminer', 'ethminer', 'gminer', 'lolminer', 'minerd', 'nanominer', 'nbminer', 'phoenixminer',
        'srbminer-multi', 't-rex', 'xmr-stak', 'xmrig', 'xmrigdaemon',
    },
    'proxy': {
        '3proxy', 'clash', 'danted', 'gost', 'hysteria', 'hysteria2', 'juicity-server', 'microsocks', 'mihomo', 'naive',
        'sing-box', 'sockd', 'squid', 'ss-server', 'ssserver', 'tinyproxy', 'trojan', 'trojan-go', 'tuic-server',
        'v2ray', 'xray',
    },
    'vpn': {
        'boringtun', 'boringtun-cli', 'openvpn', 'tailscaled', 'tor', 'vpnserver', 'wireguard-go', 'wireproxy',
        'zerotier-one',
    },
    'tunnel': {'bore', 'chisel', 'cloudflared', 'frpc', 'frps', 'komari-agent', 'nezha-agent', 'ngrok'},
    'ddos': {'goldeneye', 'hping3', 'slowhttptest', 't50'},
    'scanner': {'hydra', 'masscan', 'medusa', 'nmap', 'zgrab', 'zgrab2', 'zmap'},
    'remote': {'dropbear', 'gotty', 'rustdesk', 'sshx', 'tigervncserver', 'tmate', 'ttyd', 'x11vnc'},
    'vps': {'proot'},
}
COMMON_WORDS = {
    'bore', 'chisel', 'clash', 'gost', 'hydra', 'medusa', 'naive', 'proot', 'squid', 't-rex', 't50', 'tor', 'trojan',
}
TITLES = {
    'mining': 'Miner', 'proxy': 'Proxy program', 'vpn': 'VPN program', 'tunnel': 'Tunnel program',
    'ddos': 'Attack tool', 'scanner': 'Scanner', 'remote': 'Remote access program', 'vps': 'VPS emulation',
}
IMAGE_FOLDERS = ('/usr/', '/bin/', '/sbin/', '/lib/', '/lib64/', '/opt/')
SHELLS = {
    f'{folder}/{name}' for folder in ('/bin', '/usr/bin', '/sbin', '/usr/sbin')
    for name in ('tini', 'sh', 'dash', 'bash', 'busybox')
}
LOADER = re.compile(r'^ld-(?:linux|musl)')
DELETED = ' (deleted)'
PAGE = mmap.PAGESIZE
RUN_OF_PAGES = 2048
PAGES_AT_ONCE = 512
MEMORY_MAX = 600 << 20
MEMORY_AT_ONCE = 128 << 20
GAP = bytes(16)
AREA_MAX = 4 << 30


def read_text(path, limit=1 << 20):
    try:
        with open(path, 'rb') as file:
            return file.read(limit)
    except OSError:
        return b''


def namespace(pid, kind):
    try:
        return os.readlink(f'/proc/{pid}/ns/{kind}')
    except OSError:
        return None


def by_namespace():
    groups = {}
    for name in os.listdir('/proc'):
        if name.isdigit():
            groups.setdefault(namespace(name, 'pid'), []).append(int(name))
    groups.pop(None, None)
    return groups


def executable(pid):
    try:
        return os.readlink(f'/proc/{pid}/exe')
    except OSError:
        return ''


def resident_pages(pid):
    parts = read_text(f'/proc/{pid}/statm').split()
    return int(parts[1]) if len(parts) > 1 else 0


def worth_reading(pids, already_read, most):
    pids = [pid for pid in pids if executable(pid) not in SHELLS]
    return sorted(pids, key=lambda pid: (pid in already_read, -resident_pages(pid)))[:most]


def known_program(names, label):
    found = []
    for name in sorted(names):
        for category, programs in PROGRAMS.items():
            if name in programs:
                level = 'strong' if name in COMMON_WORDS else 'certain'
                found.append(finding(category, level, f'{TITLES[category]} ({name})', label, 'program name'))
    return found


def scan_program(rules, pid, checked):
    path = executable(pid)
    if not path:
        return []
    deleted = path.endswith(DELETED)
    path = path.removesuffix(DELETED)
    base = path.rsplit('/', 1)[-1]
    label = f'running program {base}'
    names = {base.lower()}
    if LOADER.match(base):
        arguments = read_text(f'/proc/{pid}/cmdline', 65536).decode('utf-8', 'replace').split('\0')
        names |= {argument.rsplit('/', 1)[-1].lower() for argument in arguments[1:6]}
    found = known_program(names, label)

    in_memory = path.startswith('/memfd:')
    if in_memory:
        found.append(finding('evasion', 'strong', 'Program that exists only in memory', label))
    if path.startswith(IMAGE_FOLDERS) and not deleted:
        return found
    try:
        descriptor = os.open(f'/proc/{pid}/exe', os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        return found
    try:
        info = os.fstat(descriptor)
        key = info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns
        if key not in checked:
            checked[key] = scan_descriptor(rules, descriptor, info.st_size, label)[0]
        return found + checked[key]
    finally:
        os.close(descriptor)


def scan_command(rules, pid):
    found, accounts = [], {}
    for name, where in (('cmdline', 'start command'), ('environ', 'server variables')):
        data = read_text(f'/proc/{pid}/{name}').replace(b'\0', b'\n')
        if len(data) > 7:
            more, numbers = rules.match_text(data, 'source', where)
            found += more
            if numbers:
                accounts[where] = numbers
    return found, accounts


def _used_runs(pagemap, start, end):
    first = None
    for block in range(start // PAGE, end // PAGE, PAGES_AT_ONCE):
        pagemap.seek(block * 8)
        raw = pagemap.read(min(PAGES_AT_ONCE, end // PAGE - block) * 8)
        pages = array.array('Q', raw[:len(raw) // 8 * 8])
        if not pages:
            break
        if not pages[0] >> 62 and raw == raw[:8] * len(pages):
            if first is not None:
                yield first, block - first
                first = None
            continue
        for number, page in enumerate(pages, block):
            if page >> 62:
                if first is None:
                    first = number
                elif number - first >= RUN_OF_PAGES:
                    yield first, number - first
                    first = number
            elif first is not None:
                yield first, number - first
                first = None
    if first is not None:
        yield first, end // PAGE - first


def _areas(pid):
    written, other = [], []
    with open(f'/proc/{pid}/maps', encoding='utf-8', errors='replace') as maps:
        for line in maps:
            area, rights, _, _, _, *path = line.rstrip('\n').split(maxsplit=5)
            if rights[0] != 'r' or path and path[0].startswith(('[vvar', '[vsyscall')):
                continue
            start, end = (int(edge, 16) for edge in area.split('-'))
            if rights[1] == 'w':
                written.append((start, end))
            elif not path or not path[0].startswith(IMAGE_FOLDERS) or path[0].endswith(DELETED):
                other.append((start, end))
    return written + other


def memory(pid):
    parts, size, total = [GAP], 0, 0
    try:
        areas = _areas(pid)
        with open(f'/proc/{pid}/pagemap', 'rb', 0) as pagemap, open(f'/proc/{pid}/mem', 'rb', 0) as source:
            for start, end in areas:
                for first, count in _used_runs(pagemap, start, min(end, start + AREA_MAX)):
                    try:
                        source.seek(first * PAGE)
                        parts.append(source.read(count * PAGE))
                    except (OSError, OverflowError):
                        continue
                    size += count * PAGE
                    total += count * PAGE
                    if size >= MEMORY_AT_ONCE:
                        yield b''.join(parts)
                        parts, size = [GAP], 0
                    if total >= MEMORY_MAX:
                        return
                parts.append(GAP)
    except (OSError, ValueError):
        pass
    if size:
        yield b''.join(parts)


def scan_memory(rules, pid):
    found, accounts = {}, set()
    name = read_text(f'/proc/{pid}/comm').decode('utf-8', 'replace').strip()
    for data in memory(pid):
        for item in rules.match_data(data, 'memory', f'running process {name}'):
            found.setdefault(item['rule'], item)
        accounts |= token_accounts(data)
    return list(found.values()), accounts
