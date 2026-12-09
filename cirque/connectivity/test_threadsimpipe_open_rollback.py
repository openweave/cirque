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
"""ThreadSimPipe.open() releases everything it acquired when it fails."""

import errno
import os
import pty
import shutil
import socket
import subprocess
import tempfile
import unittest
from unittest import mock

from cirque.connectivity import threadsimpipe
from cirque.connectivity.threadsimpipe import ThreadSimPipe


class ThreadSimPipeOpenRollbackTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    self.fds = []
    self.work_dirs = []
    self.socks = []
    self.pcap_dir = tempfile.mkdtemp(prefix='cirque_tsp_rollback_')
    self.addCleanup(shutil.rmtree, self.pcap_dir, ignore_errors=True)

    real_openpty = pty.openpty
    real_tempdir = tempfile.TemporaryDirectory
    real_socketpair = socket.socketpair

    def openpty():
      fds = real_openpty()
      self.fds.extend(fds)
      return fds

    def temp_dir(*args, **kwargs):
      work_dir = real_tempdir(*args, **kwargs)
      self.work_dirs.append(work_dir.name)
      return work_dir

    def socketpair(*args, **kwargs):
      pair = real_socketpair(*args, **kwargs)
      self.socks.extend(pair)
      return pair

    patches = [
        mock.patch.object(threadsimpipe.pty, 'openpty', openpty),
        mock.patch.object(
            threadsimpipe.tempfile, 'TemporaryDirectory', temp_dir
        ),
        mock.patch.object(threadsimpipe.socket, 'socketpair', socketpair),
        mock.patch.object(
            threadsimpipe.PcapCapability,
            'get_active_pcap_dir',
            return_value=self.pcap_dir,
        ),
    ]
    for p in patches:
      p.start()
      self.addCleanup(p.stop)
    self.sniffer_cls = mock.MagicMock(name='ThreadRadioSniffer')
    p = mock.patch.object(threadsimpipe, 'ThreadRadioSniffer', self.sniffer_cls)
    p.start()
    self.addCleanup(p.stop)
    self.petition_id = 9000 + ThreadSimPipe.get_next_petition()
    self.addCleanup(
        ThreadSimPipe._sniffers.pop, self.petition_id, None
    )

  def _assert_released(self, pipe):
    self.assertEqual(len(self.fds), 2)
    for fd in self.fds:
      with self.assertRaises(OSError) as ctx:
        os.fstat(fd)
      self.assertEqual(ctx.exception.errno, errno.EBADF)
    for path in self.work_dirs:
      self.assertFalse(os.path.exists(path), path)
    for sock in self.socks:
      self.assertEqual(sock.fileno(), -1)
    self.assertIsNone(pipe.radio_fd)
    self.assertIsNone(pipe._user_slave_fd)
    self.assertIsNone(pipe.pipe_path_for_user)
    self.assertIsNone(pipe.radio_process)
    self.assertIsNone(pipe._work_dir)
    self.assertNotIn(self.petition_id, ThreadSimPipe._sniffers)
    self.sniffer_cls.return_value.stop.assert_called_once_with()

  def test_ncp_popen_failure_releases_pty_tempdir_and_sniffer(self):
    pipe = ThreadSimPipe(1, petition_id=self.petition_id, rcp=False)
    with mock.patch.object(
        threadsimpipe.subprocess, 'Popen', side_effect=FileNotFoundError
    ):
      with self.assertRaises(FileNotFoundError):
        pipe.open()
    self.assertEqual(len(self.work_dirs), 1)
    self._assert_released(pipe)

  def test_rcp_popen_failure_releases_sockets(self):
    pipe = ThreadSimPipe(2, petition_id=self.petition_id, rcp=True)
    with mock.patch.object(
        threadsimpipe.subprocess, 'Popen', side_effect=FileNotFoundError
    ):
      with self.assertRaises(FileNotFoundError):
        pipe.open()
    self.assertEqual(len(self.socks), 2)
    self.assertIsNone(pipe._proxy_sock)
    self._assert_released(pipe)

  def test_rcp_proxy_start_failure_reaps_radio_process(self):
    pipe = ThreadSimPipe(3, petition_id=self.petition_id, rcp=True)
    proc = mock.MagicMock(name='Popen()')
    with mock.patch.object(
        threadsimpipe.subprocess, 'Popen', return_value=proc
    ), mock.patch.object(
        threadsimpipe.SpinelHdlcRfProxy,
        'start',
        side_effect=RuntimeError('proxy'),
    ), mock.patch.object(
        threadsimpipe.SpinelHdlcRfProxy, 'stop'
    ) as proxy_stop:
      with self.assertRaises(RuntimeError):
        pipe.open()
    proc.terminate.assert_called_once_with()
    proc.wait.assert_called_once_with(timeout=2.0)
    proxy_stop.assert_called_once_with()
    self.assertIsNone(pipe._spinel_proxy)
    self._assert_released(pipe)

  def test_ttyname_failure_closes_both_pty_ends(self):
    pipe = ThreadSimPipe(4, petition_id=self.petition_id)
    with mock.patch.object(
        threadsimpipe.os, 'ttyname', side_effect=OSError(errno.ENOTTY, 'tty')
    ):
      with self.assertRaises(OSError):
        pipe.open()
    self.assertEqual(self.work_dirs, [])
    self.sniffer_cls.assert_not_called()
    for fd in self.fds:
      with self.assertRaises(OSError):
        os.fstat(fd)
    self.assertIsNone(pipe.radio_fd)

  def test_close_tolerates_already_reaped_process(self):
    pipe = ThreadSimPipe(5, petition_id=self.petition_id)
    proc = mock.MagicMock(name='Popen()')
    proc.terminate.side_effect = ProcessLookupError
    with mock.patch.object(
        threadsimpipe.subprocess, 'Popen', return_value=proc
    ):
      pipe.open()
    self.assertIsNotNone(pipe.pipe_path_for_user)
    pipe.close()
    self._assert_released(pipe)
    pipe.close()  # Idempotent.

  def test_close_kills_process_that_ignores_terminate(self):
    pipe = ThreadSimPipe(6, petition_id=self.petition_id)
    proc = mock.MagicMock(name='Popen()')
    proc.wait.side_effect = [subprocess.TimeoutExpired('ot', 2.0), 0]
    with mock.patch.object(
        threadsimpipe.subprocess, 'Popen', return_value=proc
    ):
      pipe.open()
    pipe.close()
    proc.kill.assert_called_once_with()
    self._assert_released(pipe)


if __name__ == '__main__':
  unittest.main()
