import os
import signal
import time
import unittest

from wings_guard.jobs import Job


class Jobs(unittest.TestCase):
    def test_answer(self):
        self.assertEqual(Job(lambda note: {'a': 'x' * 500_000}, 10).result(), {'a': 'x' * 500_000})

    def test_exception(self):
        job = Job(lambda note: 1 / 0, 10)
        self.assertIsNone(job.result())
        self.assertIn('ZeroDivisionError', job.error)

    def test_crash_tells_where(self):
        def work(note):
            note('some/file.js')
            os.kill(os.getpid(), signal.SIGSEGV)

        job = Job(work, 10)
        self.assertIsNone(job.result())
        self.assertEqual((job.error, job.last_note), ('stopped by a crash', 'some/file.js'))

    def test_time_is_limited(self):
        def work(note):
            note('slow.js')
            time.sleep(30)

        begin = time.monotonic()
        job = Job(work, 0.3)
        self.assertFalse(job.is_ready())
        self.assertIsNone(job.result())
        self.assertEqual((job.error, job.last_note), ('took too long', 'slow.js'))
        self.assertLess(time.monotonic() - begin, 5)
