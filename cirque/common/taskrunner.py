# Copyright 2023 Google LLC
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

import queue
import threading
import time

from cirque.common.cirquelog import CirqueLog

class Task:
    def __init__(self, fn):
        self.fn = fn
        self.result = None
        self.completed = False
        self.exception = None
        self.cv = threading.Condition()

    def run(self):
        try:
            self.result = self.fn()
        except BaseException as ex:
            self.exception = ex
        finally:
            with self.cv:
                self.completed = True
                self.cv.notify_all()

    def wait(self):
        with self.cv:
            while not self.completed:
                self.cv.wait()
        if self.exception is not None:
            raise self.exception
        return self.result

class _TaskRunner:
    def __init__(self):
        self.logger = CirqueLog.get_cirque_logger(self.__class__.__name__)
        self.queue_cv = threading.Condition()
        self.queue = queue.Queue()
        self.running = False
        self.th = None

    def _ensure_started_locked(self, daemon: bool = False):
        if self.running and self.th is not None and self.th.is_alive():
            return
        self.running = True
        self.logger.info("Starting task runner.")
        self.th = threading.Thread(target=self._run, daemon=daemon)
        self.th.start()
        self.logger.info("Task runner started.")

    def post_task(self, fn) -> Task:
        task = Task(fn)
        with self.queue_cv:
            self._ensure_started_locked(daemon=True)
            self.queue.put(task)
            self.queue_cv.notify()
            self.logger.info("Task sent to runner thread.")
        return task

    def start(self, daemon: bool = False):
        with self.queue_cv:
            self._ensure_started_locked(daemon=daemon)

    def stop(self):
        self.logger.info("Stopping runner thread.")
        with self.queue_cv:
            self.running = False
            self.queue_cv.notify_all()
            th = self.th
        if th is not None and th.is_alive() and th is not threading.current_thread():
            th.join()

    def _run(self):
        current = threading.current_thread()
        self.logger.info("Task runner running.")
        while True:
            with self.queue_cv:
                while self.running and self.th is current and self.queue.empty():
                    self.logger.info("No task")
                    self.queue_cv.wait()
                if not self.running or self.th is not current:
                    break
                try:
                    task = self.queue.get_nowait()
                except queue.Empty:
                    continue
            self.logger.info("Handled task.")
            task_start = time.time()
            task.run()
            self.logger.info(
                "Task handling duration: %ss", time.time() - task_start
            )
        self.logger.info("Task runner stopped.")

TaskRunner = _TaskRunner()
