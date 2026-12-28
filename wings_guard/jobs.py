import mmap
import multiprocessing
import os
import signal
import time

NOTE_SIZE = 4096


class Job:
    def __init__(self, work, seconds):
        self._pipe, there = multiprocessing.Pipe(duplex=False)
        self._note = mmap.mmap(-1, NOTE_SIZE)
        self._until = time.monotonic() + seconds
        self.error = None
        self.last_note = ''

        def child():
            for name in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
                signal.signal(name, signal.SIG_DFL)
            os.nice(5)
            try:
                with open('/proc/self/oom_score_adj', 'w', encoding='ascii') as file:
                    file.write('900')
            except OSError:
                pass
            try:
                answer = None, work(self.note)
            except Exception as error:
                answer = f'{type(error).__name__}: {error}', None
            there.send(answer)

        self._task = multiprocessing.get_context('fork').Process(target=child, daemon=True)
        self._task.start()
        there.close()

    def note(self, text):
        raw = text.encode('utf-8', 'surrogateescape')[:NOTE_SIZE - 1]
        self._note[:len(raw) + 1] = raw + b'\0'

    def noted(self):
        return self._note[:].split(b'\0', 1)[0].decode('utf-8', 'surrogateescape')

    def is_ready(self):
        return self._pipe.poll() or time.monotonic() > self._until

    def result(self):
        try:
            if self._pipe.poll(max(self._until - time.monotonic(), 0)):
                self.error, value = self._pipe.recv()
                return value
            self.error = 'took too long'
        except (EOFError, OSError):
            self.error = 'stopped by a crash'
        finally:
            self.last_note = self.noted()
            self.end()
        return None

    def end(self):
        self._task.kill()
        self._task.join()
        self._pipe.close()
