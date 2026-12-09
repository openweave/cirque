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
"""ThreadRadioSniffer.start() releases its socket and pcap when it fails."""

import os
import shutil
import tempfile
import threading
import unittest
from unittest import mock

from cirque.capabilities import pcapcapability
from cirque.capabilities.pcapcapability import ThreadRadioSniffer


class ThreadRadioSnifferStartRollbackTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    self.tmp = tempfile.mkdtemp(prefix='cirque_sniffer_rollback_')
    self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
    self.sock = mock.MagicMock(name='socket')
    p = mock.patch.object(
        pcapcapability.socket, 'socket', return_value=self.sock
    )
    p.start()
    self.addCleanup(p.stop)
    self.sniffer = ThreadRadioSniffer(os.path.join(self.tmp, 't.pcap'), 9000)

  def test_pcap_writer_failure_closes_socket(self):
    with mock.patch.object(
        pcapcapability, 'PcapWriter', side_effect=OSError('disk full')
    ):
      with self.assertRaises(OSError):
        self.sniffer.start()
    self.sock.close.assert_called_once_with()
    self.assertIsNone(self.sniffer._sock)
    self.assertIsNone(self.sniffer._writer)
    self.assertIsNone(self.sniffer._thread)

  def test_thread_start_failure_closes_socket_and_writer(self):
    writer = mock.MagicMock(name='PcapWriter()')

    class _UnstartableThread(threading.Thread):

      def start(self):
        raise RuntimeError("can't start new thread")

    with mock.patch.object(
        pcapcapability, 'PcapWriter', return_value=writer
    ), mock.patch.object(
        pcapcapability.threading, 'Thread', _UnstartableThread
    ):
      with self.assertRaises(RuntimeError):
        self.sniffer.start()
    self.sock.close.assert_called_once_with()
    writer.close.assert_called_once_with()
    self.assertIsNone(self.sniffer._sock)
    self.assertIsNone(self.sniffer._writer)
    self.assertIsNone(self.sniffer._thread)


if __name__ == '__main__':
  unittest.main()
