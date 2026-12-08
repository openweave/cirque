# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Unit tests for cirque.common.taskrunner."""

import threading
import time
import unittest

from cirque.common.taskrunner import Task, _TaskRunner


class _FatalBaseException(BaseException):
  """Custom BaseException subclass (not inheriting from Exception)."""


class TestTaskRunner(unittest.TestCase):
  """Tests concurrency, lock release, wakeup, and exception contracts."""

  def setUp(self):
    super().setUp()
    self.runner = _TaskRunner()
    self.addCleanup(self.runner.stop)

  def test_post_task_and_stop_do_not_block_while_task_running(self):
    """Verifies queue_cv is released before invoking task.run()."""
    task1_started = threading.Event()
    release_task1 = threading.Event()

    def slow_task():
      task1_started.set()
      release_task1.wait(timeout=5.0)
      return 'first'

    t1 = self.runner.post_task(slow_task)
    self.assertTrue(task1_started.wait(timeout=2.0))

    # Posting a second task while task1 is running must return immediately.
    start = time.monotonic()
    t2 = self.runner.post_task(lambda: 'second')
    post_elapsed = time.monotonic() - start
    self.assertLess(post_elapsed, 0.5)

    # Acquiring queue_cv while task1 is running must also succeed immediately.
    acquired = self.runner.queue_cv.acquire(blocking=False)
    self.assertTrue(acquired)
    self.runner.queue_cv.release()

    release_task1.set()
    self.assertEqual(t1.wait(), 'first')
    self.assertEqual(t2.wait(), 'second')

  def test_multiple_queued_tasks_all_complete_without_lost_wakeup(self):
    """Verifies queuing 2+ tasks while busy never deadlocks on unconditional wait."""
    gate = threading.Event()
    started = threading.Event()

    def blocker():
      started.set()
      gate.wait(timeout=5.0)
      return 0

    tasks = [self.runner.post_task(blocker)]
    self.assertTrue(started.wait(timeout=2.0))

    # Enqueue many tasks while the worker is busy inside blocker().
    for idx in range(1, 25):
      tasks.append(self.runner.post_task(lambda i=idx: i))

    gate.set()

    # Wait for all tasks with a bounded helper thread so any deadlock fails fast.
    results = []
    done = threading.Event()

    def collect():
      for t in tasks:
        results.append(t.wait())
      done.set()

    collector = threading.Thread(target=collect, daemon=True)
    collector.start()
    self.assertTrue(done.wait(timeout=5.0), 'Lost-wakeup deadlock in TaskRunner')
    self.assertEqual(results, list(range(25)))

  def test_concurrent_post_task_auto_starts_single_worker_thread(self):
    """Verifies concurrent post_task calls never spawn duplicate worker threads."""
    barrier = threading.Barrier(8)
    worker_ids = set()
    worker_lock = threading.Lock()
    tasks = []
    tasks_lock = threading.Lock()

    def submitter(idx):
      barrier.wait()
      task = self.runner.post_task(lambda i=idx: _record_worker(i))
      with tasks_lock:
        tasks.append(task)

    def _record_worker(val):
      with worker_lock:
        worker_ids.add(threading.get_ident())
      return val

    threads = [
        threading.Thread(target=submitter, args=(i,)) for i in range(8)
    ]
    for th in threads:
      th.start()
    for th in threads:
      th.join(timeout=5.0)

    values = sorted(t.wait() for t in tasks)
    self.assertEqual(values, list(range(8)))
    self.assertEqual(len(worker_ids), 1)

  def test_task_propagates_exception_and_base_exception_without_hanging(self):
    """Verifies Task.run() signals completion in finally for BaseException too."""
    t_exc = self.runner.post_task(lambda: (_ for _ in ()).throw(ValueError('boom')))
    with self.assertRaisesRegex(ValueError, 'boom'):
      t_exc.wait()

    def raise_base():
      raise _FatalBaseException('fatal_signal')

    t_base = self.runner.post_task(raise_base)
    done = threading.Event()
    caught = []

    def waiter():
      try:
        t_base.wait()
      except BaseException as ex:  # pylint: disable=broad-exception-caught
        caught.append(ex)
      finally:
        done.set()

    w = threading.Thread(target=waiter, daemon=True)
    w.start()
    self.assertTrue(done.wait(timeout=3.0), 'Task.wait() hung on BaseException')
    self.assertEqual(len(caught), 1)
    self.assertIsInstance(caught[0], _FatalBaseException)

    # Worker must still be healthy and execute subsequent tasks.
    t_after = self.runner.post_task(lambda: 'recovered')
    self.assertEqual(t_after.wait(), 'recovered')

  def test_stop_and_restart_runner(self):
    """Verifies stop() joins cleanly and subsequent post_task() restarts."""
    self.assertEqual(self.runner.post_task(lambda: 42).wait(), 42)
    first_thread = self.runner.th
    self.runner.stop()
    self.assertFalse(first_thread.is_alive())

    self.assertEqual(self.runner.post_task(lambda: 99).wait(), 99)
    self.assertIsNot(self.runner.th, first_thread)
    self.assertTrue(self.runner.th.is_alive())

  def test_task_wait_notifies_all_waiters(self):
    """Verifies multiple threads waiting on the same Task all wake up."""
    gate = threading.Event()
    task = self.runner.post_task(lambda: (gate.wait(timeout=5.0), 'shared')[1])

    outputs = []
    out_lock = threading.Lock()

    def wait_worker():
      val = task.wait()
      with out_lock:
        outputs.append(val)

    waiters = [threading.Thread(target=wait_worker) for _ in range(4)]
    for w in waiters:
      w.start()
    gate.set()
    for w in waiters:
      w.join(timeout=3.0)
      self.assertFalse(w.is_alive())
    self.assertEqual(outputs, ['shared'] * 4)

  def test_direct_task_run_base_exception_sets_completed(self):
    """Verifies Task.run() sets completed=True directly even on BaseException."""
    task = Task(lambda: (_ for _ in ()).throw(_FatalBaseException('direct')))
    task.run()
    self.assertTrue(task.completed)
    with self.assertRaises(_FatalBaseException):
      task.wait()


if __name__ == '__main__':
  unittest.main()
