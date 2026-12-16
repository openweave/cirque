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
"""Unit tests verifying pty_bridge.c defect 3 fixes.

Verifies:
1. Compilation with gcc -Wall -Wextra -Werror -fsyntax-only passes without warnings.
2. Inner write loops check g_running and bound EIO retries with MAX_EIO_RETRIES.
3. A test harness exercising the EIO write loop terminates in bounded iterations.
"""

import os
import signal
import socket
import stat
import subprocess
import tempfile
import threading
import time
import unittest


class TestPtyBridgeBounds(unittest.TestCase):
  """Tests for defect 3: pty_bridge inner write loops g_running and EIO bounds."""

  def setUp(self):
    super().setUp()
    self.repo_root = os.path.abspath(
        os.path.join(os.path.dirname(__file__), '..', '..')
    )
    self.c_file = os.path.join(
        self.repo_root, 'cirque', 'virtual_bt', 'android', 'pty_bridge.c'
    )

  def test_gcc_syntax_and_warnings(self):
    """Verifies pty_bridge.c compiles cleanly with -Wall -Wextra -Werror."""
    ret = subprocess.run(
        ['gcc', '-Wall', '-Wextra', '-Werror', '-fsyntax-only', self.c_file],
        capture_output=True,
        text=True,
        check=False,
    )
    self.assertEqual(
        ret.returncode,
        0,
        f'gcc compilation failed:\nstdout: {ret.stdout}\nstderr: {ret.stderr}',
    )

  def test_source_contains_running_checks_and_eio_bounds(self):
    """Verifies static presence of g_running in write loops and MAX_EIO_RETRIES."""
    with open(self.c_file, 'r', encoding='utf-8') as f:
      content = f.read()

    self.assertIn('#define MAX_EIO_RETRIES', content)
    self.assertIn('while (g_running && sent < n)', content)
    self.assertIn('++eio_retries > MAX_EIO_RETRIES', content)

  def test_bounded_eio_loop_execution(self):
    """Compiles and executes a micro-harness verifying EIO loop breaks and g_running works."""
    harness_src = """
#include <stdio.h>
#include <errno.h>
#include <unistd.h>

#define MAX_EIO_RETRIES 10

static volatile int g_running = 1;
static int mock_write_calls = 0;

ssize_t mock_eio_write(int fd, const void *buf, size_t count) {
    (void)fd; (void)buf; (void)count;
    mock_write_calls++;
    errno = EIO;
    return -1;
}

int main(void) {
    // Test 1: Bounded EIO retry terminates after MAX_EIO_RETRIES + 1 calls
    int master_fd = 99;
    char buf[16] = "hello";
    ssize_t n = 5;
    ssize_t sent = 0;
    int eio_retries = 0;
    while (g_running && sent < n) {
        ssize_t s = mock_eio_write(master_fd, buf + sent, n - sent);
        if (s <= 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            if (errno == EIO) {
                if (++eio_retries > MAX_EIO_RETRIES) {
                    break;
                }
                continue;
            }
            break;
        }
        sent += s;
    }

    if (eio_retries != MAX_EIO_RETRIES + 1) {
        fprintf(stderr, "Expected %d EIO retries, got %d\\n", MAX_EIO_RETRIES + 1, eio_retries);
        return 1;
    }

    // Test 2: g_running == 0 aborts loop immediately
    g_running = 0;
    sent = 0;
    while (g_running && sent < n) {
        mock_eio_write(master_fd, buf + sent, n - sent);
    }
    if (g_running != 0) {
        return 2;
    }

    return 0;
}
"""
    with tempfile.TemporaryDirectory() as tmpdir:
      src_path = os.path.join(tmpdir, 'test_harness.c')
      bin_path = os.path.join(tmpdir, 'test_harness')
      with open(src_path, 'w', encoding='utf-8') as f:
        f.write(harness_src)

      comp = subprocess.run(
          ['gcc', '-O2', '-Wall', '-Werror', src_path, '-o', bin_path],
          capture_output=True,
          text=True,
          check=False,
      )
      self.assertEqual(comp.returncode, 0, f'Compilation failed: {comp.stderr}')

      run_ret = subprocess.run(
          [bin_path],
          capture_output=True,
          text=True,
          timeout=5.0,
          check=False,
      )
      self.assertEqual(run_ret.returncode, 0, f'Execution failed: {run_ret.stderr}')

  def test_port_and_bind_id_validation_and_truncation(self):
    """Compiled binary rejects invalid ports, newlines, and oversized bind_id."""
    with tempfile.TemporaryDirectory() as tmpdir:
      bin_path = os.path.join(tmpdir, 'pty_bridge')
      comp = subprocess.run(
          ['gcc', '-O2', '-Wall', '-Wextra', '-Werror', self.c_file, '-o', bin_path],
          capture_output=True,
          text=True,
          check=False,
      )
      self.assertEqual(comp.returncode, 0, f'Compilation failed: {comp.stderr}')

      link_path = os.path.join(tmpdir, 'bt0')
      for bad_port in ('0', '-1', '65536', '123abc', '', ' 80', '+80', '99999999999'):
        ret = subprocess.run(
            [bin_path, link_path, '127.0.0.1', bad_port, 'hci0'],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        self.assertEqual(
            ret.returncode,
            1,
            f'Expected exit 1 for bad port {bad_port!r}, got {ret.returncode}',
        )

      for bad_bind in ('', 'bad\nid', 'bad\rid', 'a' * 123, 'a' * 200):
        ret = subprocess.run(
            [bin_path, link_path, '127.0.0.1', '23458', bad_bind],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        self.assertEqual(
            ret.returncode,
            1,
            f'Expected exit 1 for bad bind_id {bad_bind!r}, got {ret.returncode}',
        )

  def test_e2e_bind_handshake_chmod_and_clean_unlink(self):
    """Compiled pty_bridge sends full BIND line, sets 0666, and unlinks on exit."""
    with tempfile.TemporaryDirectory() as tmpdir:
      bin_path = os.path.join(tmpdir, 'pty_bridge')
      comp = subprocess.run(
          ['gcc', '-O2', '-Wall', '-Wextra', '-Werror', self.c_file, '-o', bin_path],
          capture_output=True,
          text=True,
          check=False,
      )
      self.assertEqual(comp.returncode, 0, f'Compilation failed: {comp.stderr}')

      srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
      srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
      srv.bind(('127.0.0.1', 0))
      port = srv.getsockname()[1]
      srv.listen(1)

      received = []
      conn_holder = []

      def accept_once():
        srv.settimeout(5.0)
        try:
          conn, _ = srv.accept()
          conn_holder.append(conn)
          conn.settimeout(5.0)
          data = b''
          while b'\n' not in data:
            chunk = conn.recv(256)
            if not chunk:
              break
            data += chunk
          received.append(data)
        except OSError:
          pass

      t = threading.Thread(target=accept_once, daemon=True)
      t.start()

      link_path = os.path.join(tmpdir, 'bt_link')
      proc = subprocess.Popen(
          [bin_path, link_path, '127.0.0.1', str(port), 'test_hci0'],
          stdout=subprocess.PIPE,
          stderr=subprocess.PIPE,
          text=True,
      )
      try:
        deadline = time.time() + 5.0
        while time.time() < deadline and not os.path.islink(link_path):
          time.sleep(0.05)
        self.assertTrue(os.path.islink(link_path), 'Expected symlink to be created')
        slave_target = os.readlink(link_path)
        self.assertIn('/dev/pts/', slave_target)
        mode = stat.S_IMODE(os.stat(slave_target).st_mode)
        self.assertEqual(mode & 0o666, 0o666)

        t.join(timeout=5.0)
        self.assertEqual(received, [b'BIND test_hci0\n'])

        proc.send_signal(signal.SIGTERM)
        stdout, stderr = proc.communicate(timeout=5.0)
        self.assertEqual(
            proc.returncode,
            0,
            f'Expected clean exit 0, got {proc.returncode}: {stdout} {stderr}',
        )
        self.assertFalse(
            os.path.lexists(link_path),
            'Expected symlink_path to be unlinked on clean exit',
        )
      finally:
        if proc.poll() is None:
          proc.kill()
          proc.wait(timeout=5.0)
        for c in conn_holder:
          c.close()
        srv.close()

  def test_stale_bridge_exit_keeps_replacement_symlink(self):
    """A bridge exiting after its link was repointed must not delete it."""
    with tempfile.TemporaryDirectory() as tmpdir:
      bin_path = os.path.join(tmpdir, 'pty_bridge')
      comp = subprocess.run(
          ['gcc', '-O2', '-Wall', '-Wextra', '-Werror', self.c_file, '-o', bin_path],
          capture_output=True,
          text=True,
          check=False,
      )
      self.assertEqual(comp.returncode, 0, f'Compilation failed: {comp.stderr}')

      srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
      srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
      srv.bind(('127.0.0.1', 0))
      srv.listen(1)
      srv.settimeout(5.0)
      port = srv.getsockname()[1]

      link_path = os.path.join(tmpdir, 'bt_link')
      replacement_target = os.path.join(tmpdir, 'replacement_pts')
      proc = subprocess.Popen(
          [bin_path, link_path, '127.0.0.1', str(port), 'stale_hci0'],
          stdout=subprocess.PIPE,
          stderr=subprocess.PIPE,
          text=True,
      )
      conn = None
      try:
        conn, _ = srv.accept()
        deadline = time.time() + 5.0
        while time.time() < deadline and not os.path.islink(link_path):
          time.sleep(0.05)
        self.assertTrue(os.path.islink(link_path), 'Expected symlink')
        own_target = os.readlink(link_path)
        self.assertNotEqual(own_target, replacement_target)

        # Simulate a replacement bridge repointing the shared path.
        os.unlink(link_path)
        os.symlink(replacement_target, link_path)

        proc.send_signal(signal.SIGTERM)
        stdout, stderr = proc.communicate(timeout=5.0)
        self.assertEqual(proc.returncode, 0, f'{stdout} {stderr}')
        self.assertTrue(
            os.path.islink(link_path),
            'Stale bridge deleted the replacement symlink',
        )
        self.assertEqual(os.readlink(link_path), replacement_target)
        self.assertIn('leaving it', stdout)
      finally:
        if proc.poll() is None:
          proc.kill()
          proc.wait(timeout=5.0)
        if conn is not None:
          conn.close()
        srv.close()

  def test_source_safety_invariants_and_eintr_zero_write_harness(self):
    """Verifies chmod-before-symlink, F_GETFL preservation, EINTR, and s == 0."""
    with open(self.c_file, 'r', encoding='utf-8') as f:
      content = f.read()

    chmod_idx = content.index('chmod(slave_name, 0666)')
    symlink_idx = content.index('symlink(slave_name, symlink_path)')
    self.assertLess(
        chmod_idx,
        symlink_idx,
        'chmod(slave_name, 0666) must run before symlink()',
    )
    self.assertIn('fcntl(fd, F_GETFL, 0)', content)
    self.assertIn('flags | O_NONBLOCK', content)
    self.assertIn('errno == EINTR', content)
    self.assertIn('if (s == 0)', content)
    self.assertIn(
        'unlink_symlink_if_owned(symlink_path, slave_name);',
        content[symlink_idx:],
    )

    harness_src = """
#include <errno.h>
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>

static volatile int g_running = 1;
static int call_idx = 0;

static ssize_t mock_write(int fd, const void *buf, size_t count) {
    (void)fd; (void)buf;
    call_idx++;
    if (call_idx == 1) { errno = EINTR; return -1; }
    if (call_idx == 2) { return 2; }
    if (call_idx == 3) { errno = EINTR; return -1; }
    if (call_idx == 4) { return (ssize_t)count; }
    return 0;
}

int main(void) {
    const uint8_t data[5] = {'a', 'b', 'c', 'd', 'e'};
    ssize_t n = 5;
    ssize_t sent = 0;
    while (g_running && sent < n) {
        ssize_t s = mock_write(1, data + sent, (size_t)(n - sent));
        if (s > 0) { sent += s; continue; }
        if (s == 0) { g_running = 0; break; }
        if (errno == EINTR) { continue; }
        g_running = 0;
        break;
    }
    if (sent != 5 || !g_running) return 1;

    // Now test s == 0 breaks cleanly
    sent = 0;
    while (g_running && sent < n) {
        ssize_t s = mock_write(1, data + sent, (size_t)(n - sent));
        if (s > 0) { sent += s; continue; }
        if (s == 0) { g_running = 0; break; }
        if (errno == EINTR) { continue; }
        break;
    }
    if (g_running != 0) return 2;
    return 0;
}
"""
    with tempfile.TemporaryDirectory() as tmpdir:
      src_path = os.path.join(tmpdir, 'eintr_harness.c')
      bin_path = os.path.join(tmpdir, 'eintr_harness')
      with open(src_path, 'w', encoding='utf-8') as f:
        f.write(harness_src)
      comp = subprocess.run(
          ['gcc', '-O2', '-Wall', '-Wextra', '-Werror', src_path, '-o', bin_path],
          capture_output=True,
          text=True,
          check=False,
      )
      self.assertEqual(comp.returncode, 0, comp.stderr)
      run_ret = subprocess.run(
          [bin_path], capture_output=True, text=True, timeout=5.0, check=False
      )
      self.assertEqual(run_ret.returncode, 0, run_ret.stderr)

  def test_build_pty_bridge_missing_ndk_prints_error(self):
    """build_pty_bridge.sh reports missing NDK even under set -o pipefail."""
    script_path = os.path.join(
        self.repo_root, 'cirque', 'virtual_bt', 'android', 'build_pty_bridge.sh'
    )
    with tempfile.TemporaryDirectory() as tmpdir:
      env = dict(os.environ)
      env['ANDROID_HOME'] = os.path.join(tmpdir, 'no_sdk')
      env['ANDROID_SDK_ROOT'] = env['ANDROID_HOME']
      env['ANDROID_NDK_HOME'] = ''
      env['ANDROID_NDK_ROOT'] = ''
      ret = subprocess.run(
          ['bash', script_path],
          capture_output=True,
          text=True,
          env=env,
          timeout=10.0,
          check=False,
      )
      self.assertEqual(ret.returncode, 1)
      self.assertIn('Error: Android NDK not found', ret.stderr)


if __name__ == '__main__':
  unittest.main()
