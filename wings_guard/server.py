import time

from wings_guard.files import Folder
from wings_guard.network import Traffic
from wings_guard.processes import executable, namespace

FIRST_LOOKS = (6, 25, 80)
QUICK_LOOKS = (3, 7, 12)
FINDINGS_MAX = 500


class Server:
    def __init__(self, uuid, flood_limit):
        self.uuid = uuid
        self.folder = Folder()
        self.jobs = {}
        self.box = None
        self.owner = None
        self.verdict = []
        self.stopped_before = False
        self._flood_limit = flood_limit
        self._reset()

    def _reset(self):
        self.started = time.monotonic()
        self.files_due = self.started
        looks = (*QUICK_LOOKS, *FIRST_LOOKS) if self.stopped_before else FIRST_LOOKS
        self.live_due = [self.started + seconds for seconds in looks]
        self.stop_after = 0
        self.stopped = False
        self.known_programs = set()
        self.checked_programs = {}
        self.memory_read = set()
        self.live_turn = 0
        self.traffic = Traffic(self._flood_limit)
        self.from_files = []
        self.from_running = []
        self._running_keys = set()

    def begin(self, box):
        self.end_jobs()
        self._reset()
        self.box = box
        self.folder.broken.clear()
        self.namespace = namespace(box['pid'], 'pid')
        self.host_network = namespace(box['pid'], 'net') == namespace('self', 'net')

    def is_same(self, container):
        return bool(
            self.box and self.box['id'] == container and self.namespace
            and namespace(self.box['pid'], 'pid') == self.namespace
        )

    def leave(self):
        self.end_jobs()
        self.box = None

    def end_jobs(self):
        for job in self.jobs.values():
            job.end()
        self.jobs = {}

    def new_programs(self, pids):
        programs = {(pid, executable(pid)) for pid in pids}
        fresh = sorted(pid for pid, _ in programs - self.known_programs)
        self.known_programs = programs
        return fresh

    def add_running(self, found):
        for item in found:
            key = item['category'], item['level'], item['rule'], item['where']
            if key not in self._running_keys and len(self._running_keys) < FINDINGS_MAX:
                self._running_keys.add(key)
                self.from_running.append(item)

    @property
    def found(self):
        return self.from_files + self.from_running
