import contextlib
import os
import re
import signal
import stat
import time
import zipfile
import zlib

from wings_guard.findings import finding
from wings_guard.packages import scan_manifest

TEXT_MAX = 60 << 20
BINARY_MAX = 300 << 20
MANIFEST_MAX = 20 << 20
ARCHIVE_MAX = 200 << 20
ARCHIVE_FILES = 3000
ARCHIVE_FILE_MAX = 2 << 20
ARCHIVE_TOTAL = 32 << 20
FILES_MAX = 250_000
SECONDS_PER_FILE = 90

PACKAGE = re.compile(
    r'(?:^|/)(?:node_modules|site-packages|dist-packages|\.local|\.npm|\.cache|\.yarn|\.pnpm-store|\.venv|venv)(?:/|$)')
CODE = re.compile(r'\.(?:js|cjs|mjs|jsx|ts|tsx|py|pyw|sh|bash|lua|rb|php|go|rs|pl)$', re.I)
SETTINGS = re.compile(r'(?:^|/)(?:\.env[^/]*|[^/]+\.(?:json|jsonc|ya?ml|toml|ini|cfg|conf))$', re.I)
SPEECH = re.compile(r'\.(?:txt|log|html?|csv|tsv|json|jsonl|md|markdown|rst|xml|yara?)$', re.I)
DOCUMENT = re.compile(r'\.(?:md|markdown|rst)$', re.I)
MANIFEST = re.compile(r'(?:^|/)(?:package(?:-lock)?\.json|requirements[^/]*\.txt)$', re.I)
BYTECODE = re.compile(r'\.(?:pyc|pyo|jsc)$', re.I)
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


class OutOfTime(Exception):
    pass


@contextlib.contextmanager
def time_limit(seconds):
    def expired(*_):
        raise OutOfTime

    before = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, before)


def is_settings_or_code(path):
    return bool(CODE.search(path) or SETTINGS.search(path))


def read_all(descriptor, size):
    parts, offset = [], 0
    while offset < size:
        part = os.pread(descriptor, min(1 << 20, size - offset), offset)
        if not part:
            break
        parts.append(part)
        offset += len(part)
    return b''.join(parts)


def scan_descriptor(rules, descriptor, size, path):
    head = os.pread(descriptor, 4096, 0)
    if head[:4] in (b'\x7fELF', b'\0asm'):
        if size > BINARY_MAX:
            return [finding('evasion', 'hint', 'Program too big to check', path)], set()
        return rules.match_descriptor(descriptor, 'binary', path), set()
    if head[:4] == b'PK\x03\x04':
        return scan_archive(rules, descriptor, size, path), set()

    is_utf16 = head[:2] in (b'\xff\xfe', b'\xfe\xff')
    if b'\0' in head and not is_utf16 and not BYTECODE.search(path):
        return [], set()
    if size > TEXT_MAX:
        return ([finding('evasion', 'strong', 'Code file too big to check', path)] if CODE.search(path) else []), set()

    data = read_all(descriptor, size)
    if is_utf16:
        data = data.decode('utf-16', 'replace').encode('utf-8', 'replace')
    return scan_text(rules, data, path)


def scan_text(rules, data, path):
    found, accounts = rules.match_text(data, 'package' if PACKAGE.search(path) else 'source', path)
    if SPEECH.search(path) and not MANIFEST.search(path):
        level = 'hint' if DOCUMENT.search(path) else 'strong'
        for item in found:
            if item['category'] != 'phishing' and item['level'] != 'hint':
                item.update(level=level, rule='text file')
    if len(data) <= MANIFEST_MAX:
        known = {item['reason'] for item in found}
        found += [item for item in scan_manifest(path, data) if item['reason'] not in known]
    return found, accounts


def scan_archive(rules, descriptor, size, path):
    if size > ARCHIVE_MAX:
        return []
    found, total = [], 0
    try:
        with os.fdopen(os.dup(descriptor), 'rb') as file, zipfile.ZipFile(file) as archive:
            members = [
                member for member in archive.infolist()
                if 8 <= member.file_size <= ARCHIVE_FILE_MAX and not member.flag_bits & 1
                and is_settings_or_code(member.filename) and not PACKAGE.search(member.filename)
            ]
            for member in members[:ARCHIVE_FILES]:
                total += member.file_size
                if total > ARCHIVE_TOTAL:
                    break
                with archive.open(member) as content:
                    data = content.read(ARCHIVE_FILE_MAX)
                found += scan_text(rules, data, f'{path}/{member.filename}')[0]
    except (OSError, ValueError, EOFError, RuntimeError, NotImplementedError, zipfile.BadZipFile, zlib.error):
        pass
    return [
        {**item, 'level': 'strong', 'rule': 'inside an archive'} if item['level'] != 'hint' else item for item in found
    ]


class Folder:
    def __init__(self):
        self.seen = {}
        self.broken = {}

    def scan(self, rules, root, label='', stop=lambda found: False, note=lambda text: None, seconds=float('inf')):
        found, accounts, current, count = [], {}, {}, 0
        deadline = time.monotonic() + seconds

        def result(complete):
            if not complete:
                current.update({key: value for key, value in self.seen.items() if key not in current})
            self.seen = current
            return found, accounts, complete

        for where, folders, names, descriptor in os.fwalk(root, follow_symlinks=False):
            folders.sort(key=lambda name: (bool(PACKAGE.search(name)), name))
            inside = os.path.relpath(where, root)
            for name in names:
                path = label + (name if inside == '.' else f'{inside}/{name}')
                count += 1
                if count > FILES_MAX:
                    found.append(finding(
                        'evasion', 'strong', f'More than {FILES_MAX} files, the rest was not checked', '-'))
                    return result(True)
                if time.monotonic() > deadline:
                    return result(False)
                try:
                    info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
                except OSError:
                    continue
                if not stat.S_ISREG(info.st_mode) or info.st_size < 8:
                    continue
                key = hash((path, info.st_ino, info.st_size, info.st_ctime_ns, info.st_mtime_ns))
                answer = self.seen.get(key)
                if answer is None:
                    if path in self.broken:
                        answer = ([finding('evasion', 'strong', self.broken[path], path, 'cannot be checked')], set())
                    else:
                        note(path)
                        answer = self._scan_file(rules, descriptor, name, path)
                current[key] = answer
                if answer:
                    found += answer[0]
                    if answer[1]:
                        accounts[path] = answer[1]
                    if stop(found):
                        return result(False)
        return result(True)

    @staticmethod
    def _scan_file(rules, folder, name, path):
        try:
            descriptor = os.open(name, FILE_FLAGS, dir_fd=folder)
        except OSError:
            return ()
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                return ()
            with time_limit(SECONDS_PER_FILE):
                found, accounts = scan_descriptor(rules, descriptor, info.st_size, path)
            return (found, accounts) if found or accounts else ()
        except OutOfTime:
            return [finding('evasion', 'strong', 'File takes too long to check', path, 'cannot be checked')], set()
        except (OSError, MemoryError):
            return ()
        finally:
            os.close(descriptor)
