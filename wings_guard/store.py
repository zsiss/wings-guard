import json
import os
import time

DAY = 86400
ACCOUNTS_MAX = 5000
HISTORY_MAX = 5 << 20


def read_json(path, default):
    try:
        with open(path, encoding='utf-8') as file:
            return json.load(file)
    except (OSError, ValueError):
        return default


def write_json(path, value):
    temporary = f'{path}.tmp'
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as file:
        json.dump(value, file, ensure_ascii=False, indent=2)
        file.flush()
        os.fsync(file.fileno())
    os.replace(temporary, path)


class Store:
    def __init__(self, folder):
        self.folder = folder
        self.outbox = os.path.join(folder, 'outbox')
        self.history = os.path.join(folder, 'history.jsonl')
        self._state_path = os.path.join(folder, 'state.json')
        self._allowed_path = os.path.join(folder, 'allowed.json')
        os.makedirs(self.outbox, mode=0o700, exist_ok=True)
        state = read_json(self._state_path, {})
        self.stops = state.get('stops', {})
        self.told = state.get('told', {})
        self.accounts = state.get('accounts', {})
        self._allowed = {}
        self._allowed_stamp = None

    def save(self):
        now = time.time()
        self.stops = {
            uuid: recent for uuid, times in self.stops.items()
            if (recent := [moment for moment in times if moment > now - DAY])
        }
        self.told = {key: moment for key, moment in self.told.items() if moment > now - DAY}
        if len(self.accounts) > ACCOUNTS_MAX:
            for key in list(self.accounts)[:-ACCOUNTS_MAX]:
                del self.accounts[key]
        write_json(self._state_path, {'stops': self.stops, 'told': self.told, 'accounts': self.accounts})

    def count_stop(self, uuid):
        now = time.time()
        times = [moment for moment in self.stops.get(uuid, []) if moment > now - DAY]
        self.stops[uuid] = [*times, now]
        return len(times) + 1

    def recent_stops(self, uuid):
        return sum(moment > time.time() - DAY for moment in self.stops.get(uuid, []))

    def should_tell(self, key, every=DAY):
        now = time.time()
        if self.told.get(key, 0) > now - every:
            return False
        self.told[key] = now
        return True

    def allowed(self):
        try:
            info = os.stat(self._allowed_path)
            stamp = info.st_mtime_ns, info.st_ino
        except OSError:
            self._allowed, self._allowed_stamp = {}, None
            return self._allowed
        if stamp != self._allowed_stamp:
            self._allowed = read_json(self._allowed_path, self._allowed)
            self._allowed_stamp = stamp
        return self._allowed

    def allow(self, uuid, categories):
        allowed = dict(self.allowed())
        allowed[uuid] = sorted({*allowed.get(uuid, []), *categories})
        write_json(self._allowed_path, allowed)

    def disallow(self, uuid, categories):
        allowed = dict(self.allowed())
        left = sorted(set(allowed.pop(uuid, [])) - set(categories))
        if left:
            allowed[uuid] = left
        write_json(self._allowed_path, allowed)

    def remember(self, event):
        try:
            if os.path.getsize(self.history) > HISTORY_MAX:
                os.replace(self.history, f'{self.history}.1')
        except OSError:
            pass
        descriptor = os.open(self.history, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(descriptor, 'w', encoding='utf-8') as file:
            file.write(json.dumps(event, ensure_ascii=False) + '\n')

    def events(self, most):
        lines = []
        for path in (f'{self.history}.1', self.history):
            try:
                with open(path, encoding='utf-8') as file:
                    lines += file.read().splitlines()
            except OSError:
                pass
        events = []
        for line in lines[-most:]:
            try:
                events.append(json.loads(line))
            except ValueError:
                pass
        return events
