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
"""Unit tests for cirque.common.docker_transport."""

import base64
import contextlib
import io
import os
import shutil
import socket
import stat
import tarfile
import tempfile
import threading
import time
from typing import Callable
import unittest
from unittest import mock

from cirque.common import docker_transport

_LOOPBACK = '127.0.0.1'
# Upper bound on every blocking test-side socket call, so a regression fails
# the test instead of hanging it.
_CLIENT_TIMEOUT_S = 3.0


def _recv_until_eof(sock: socket.socket) -> bytes:
  """Reads from `sock` until the peer closes the connection."""
  chunks = []
  while True:
    chunk = sock.recv(4096)
    if not chunk:
      return b''.join(chunks)
    chunks.append(chunk)


def _recv_exactly(sock: socket.socket, num_bytes: int) -> bytes:
  """Reads exactly `num_bytes` from `sock`."""
  buf = bytearray()
  while len(buf) < num_bytes:
    chunk = sock.recv(num_bytes - len(buf))
    if not chunk:
      raise ConnectionError(f'EOF after {len(buf)} of {num_bytes} bytes')
    buf.extend(chunk)
  return bytes(buf)


def _thread_alive(name: str) -> bool:
  return any(thread.name == name for thread in threading.enumerate())


def _wait_for_threads_to_exit(name: str, timeout_s: float = 2.0) -> bool:
  """Returns whether every thread called `name` exits within `timeout_s`."""
  deadline = time.monotonic() + timeout_s
  while _thread_alive(name):
    if time.monotonic() >= deadline:
      return False
    time.sleep(0.02)
  return True


def _reply_once(conn: socket.socket) -> None:
  """Answers a single request with `b'reply:' + request`."""
  request = conn.recv(4096)
  conn.sendall(b'reply:' + request)


def _echo_until_eof(conn: socket.socket) -> None:
  while True:
    data = conn.recv(4096)
    if not data:
      return
    conn.sendall(data)


class _LoopbackTcpServer:
  """TCP server on 127.0.0.1 that runs `handler(conn)` for each client."""

  def __init__(self, handler: Callable[[socket.socket], None]) -> None:
    self._handler = handler
    self._listener = socket.create_server((_LOOPBACK, 0))
    self.port = self._listener.getsockname()[1]
    self._thread = threading.Thread(target=self._accept_loop, daemon=True)
    self._thread.start()

  def _accept_loop(self) -> None:
    while True:
      try:
        conn, _ = self._listener.accept()
      except OSError:
        return  # close() shut the listener down.
      threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

  def _serve(self, conn: socket.socket) -> None:
    # The proxy may drop the connection at any point; that ends the session.
    with conn, contextlib.suppress(OSError):
      conn.settimeout(_CLIENT_TIMEOUT_S)
      self._handler(conn)

  def close(self) -> None:
    # shutdown() wakes the blocked accept(); some platforms reject it.
    with contextlib.suppress(OSError):
      self._listener.shutdown(socket.SHUT_RDWR)
    self._listener.close()
    self._thread.join(timeout=2.0)


class TestDockerTransport(unittest.TestCase):
  """Tests the docker_transport helper functions."""

  def setUp(self):
    super().setUp()
    self.temp_dir = tempfile.mkdtemp(prefix='cirque_transport_test_')
    self.addCleanup(shutil.rmtree, self.temp_dir, ignore_errors=True)

  def test_prepare_container_dbus_dir_creates_dir_and_clears_stale_files(self):
    """Verifies the directory is world-writable and stale files are gone."""
    dbus_dir = os.path.join(self.temp_dir, 'containers', 'node_alpha', 'dbus')
    self.assertEqual(
        docker_transport.prepare_container_dbus_dir(dbus_dir), dbus_dir
    )
    self.assertTrue(os.path.isdir(dbus_dir))
    self.assertEqual(stat.S_IMODE(os.stat(dbus_dir).st_mode), 0o1777)

    pid_file = os.path.join(dbus_dir, 'pid')
    with open(pid_file, 'w', encoding='utf-8') as f:
      f.write('1234')
    # os.path.exists() is False for a dangling symlink; it must still go.
    bus_socket = os.path.join(dbus_dir, 'system_bus_socket')
    os.symlink(os.path.join(self.temp_dir, 'gone'), bus_socket)

    self.assertEqual(
        docker_transport.prepare_container_dbus_dir(dbus_dir), dbus_dir
    )
    self.assertFalse(os.path.lexists(pid_file))
    self.assertFalse(os.path.lexists(bus_socket))

  def test_prepare_container_dbus_dir_tolerates_undeletable_entries(self):
    """Verifies one entry that cannot be unlinked does not stop the rest."""
    dbus_dir = os.path.join(self.temp_dir, 'dbus')
    stale_pid_dir = os.path.join(dbus_dir, 'pid')  # unlink() fails on a dir.
    os.makedirs(stale_pid_dir)
    bus_socket = os.path.join(dbus_dir, 'system_bus_socket')
    with open(bus_socket, 'w', encoding='utf-8') as f:
      f.write('stale')

    self.assertEqual(
        docker_transport.prepare_container_dbus_dir(dbus_dir), dbus_dir
    )
    self.assertTrue(os.path.isdir(stale_pid_dir))
    self.assertFalse(os.path.lexists(bus_socket))

  def test_write_executable_script(self):
    """Verifies the script content, parent directory, and exec bits."""
    script_path = os.path.join(self.temp_dir, 'bin', 'test_script.sh')
    content = '#!/bin/sh\necho "hello cirque"\n'
    ret = docker_transport.write_executable_script(script_path, content)
    self.assertEqual(ret, script_path)
    self.assertTrue(os.path.exists(script_path))
    with open(script_path, 'r', encoding='utf-8') as f:
      self.assertEqual(f.read(), content)
    mode = os.stat(script_path).st_mode
    self.assertTrue(bool(mode & 0o111))

  def test_wait_for_socket_file(self):
    """Verifies the poll times out for a missing path and finds a new one."""
    fake_sock = os.path.join(self.temp_dir, 'test.sock')
    self.assertFalse(
        docker_transport.wait_for_socket_file(
            fake_sock, timeout_s=0.1, poll_interval_s=0.02
        )
    )
    with open(fake_sock, 'w', encoding='utf-8') as f:
      f.write('')
    self.assertTrue(
        docker_transport.wait_for_socket_file(
            fake_sock, timeout_s=0.2, poll_interval_s=0.02
        )
    )

  def test_bind_unix_listener(self):
    """Verifies the listener accepts clients and is world-writable."""
    sock_path = os.path.join(self.temp_dir, 'sock_dir', 'unix_test.sock')
    with docker_transport.bind_unix_listener(sock_path, backlog=4) as srv:
      self.assertEqual(stat.S_IMODE(os.stat(sock_path).st_mode), 0o666)
      with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.connect(sock_path)
        conn, _ = srv.accept()
        with conn:
          client.sendall(b'ping')
          self.assertEqual(conn.recv(4), b'ping')

  def test_bind_unix_listener_replaces_dangling_symlink(self):
    """Verifies a dangling symlink at sock_path is unlinked before bind()."""
    sock_path = os.path.join(self.temp_dir, 'dangling.sock')
    os.symlink(os.path.join(self.temp_dir, 'missing_target'), sock_path)
    self.assertTrue(os.path.lexists(sock_path))
    self.assertFalse(os.path.exists(sock_path))
    with docker_transport.bind_unix_listener(sock_path, backlog=4) as srv:
      with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.connect(sock_path)
        conn, _ = srv.accept()
        with conn:
          client.sendall(b'ok')
          self.assertEqual(conn.recv(2), b'ok')

  def test_bind_unix_listener_closes_socket_on_bind_failure(self):
    """Verifies bind() failure closes the socket without leaking an fd."""
    import gc

    too_long_path = os.path.join(self.temp_dir, 'x' * 120 + '.sock')
    fds_before = len(os.listdir('/proc/self/fd'))
    with self.assertRaises(OSError):
      docker_transport.bind_unix_listener(too_long_path)
    gc.collect()
    fds_after = len(os.listdir('/proc/self/fd'))
    self.assertEqual(fds_before, fds_after)

  def test_managers_clean_up_control_proxy_on_partial_init_failure(self):
    """Verifies Wi-Fi and BT managers stop _control_proxy if init fails."""
    from cirque.virtual_bt.docker_hci_bridge import DockerVirtualBtManager
    from cirque.virtual_wifi.docker_wifi_bridge import DockerVirtualWiFiManager
    from cirque.virtual_wifi.server import VirtualWiFiServer

    wifi_rt = os.path.join(self.temp_dir, 'wifi_rt')
    os.makedirs(os.path.join(wifi_rt, 'data.sock'))
    server = VirtualWiFiServer(host=_LOOPBACK)
    server.start()
    self.addCleanup(server.stop)
    with self.assertRaises(OSError):
      DockerVirtualWiFiManager(server, runtime_dir=wifi_rt)
    self.assertFalse(os.path.exists(os.path.join(wifi_rt, 'control.sock')))
    self.assertTrue(_wait_for_threads_to_exit('vwifi-unix-ctrl'))

    bt_rt = os.path.join(self.temp_dir, 'bt_rt')
    os.makedirs(os.path.join(bt_rt, 'bin', 'hciconfig'))
    with self.assertRaises(OSError):
      DockerVirtualBtManager(_LOOPBACK, 1, 2, 3, runtime_dir=bt_rt)
    self.assertFalse(os.path.exists(os.path.join(bt_rt, 'control.sock')))
    self.assertTrue(_wait_for_threads_to_exit('virtual-bt-unix-proxy'))

  def test_prepare_container_dbus_socket(self):
    """Verifies the UID, wpa_supplicant, and chmod commands are issued."""

    class FakeContainer:

      def __init__(self, container_id='c1', started_at='t0'):
        self.id = container_id
        self.attrs = {'State': {'StartedAt': started_at}}
        self.commands = []
        self.exit_code = 0

      def exec_run(self, cmd):
        self.commands.append(cmd)
        return (self.exit_code, b'')

    def _script_of(cmd):
      return cmd[2] if isinstance(cmd, (list, tuple)) else cmd

    fake_container = FakeContainer()
    sock_path = os.path.join(self.temp_dir, 'test_dbus.sock')
    with open(sock_path, 'w', encoding='utf-8') as f:
      f.write('')

    docker_transport.prepare_container_dbus_socket(
        fake_container, sock_path, stop_wpa=True, timeout_s=0.2
    )
    self.assertEqual(len(fake_container.commands), 1)
    batched = _script_of(fake_container.commands[0])
    self.assertIn('/etc/passwd', batched)
    self.assertIn('killall -9 wpa_supplicant', batched)
    self.assertIn('chmod 0777 /run/dbus/system_bus_socket', batched)

    # Second call on same container (e.g. BT + Wi-Fi sharing a node) is skipped.
    docker_transport.prepare_container_dbus_socket(
        fake_container, sock_path, stop_wpa=False, timeout_s=0.2
    )
    self.assertEqual(len(fake_container.commands), 1)

    # Across container restarts (StartedAt changes), setup runs again.
    fake_container.attrs = {'State': {'StartedAt': 't1'}}
    docker_transport.prepare_container_dbus_socket(
        fake_container, sock_path, stop_wpa=False, timeout_s=0.2
    )
    self.assertEqual(len(fake_container.commands), 2)

    # Non-zero exit_code does not mark container prepared; next call retries.
    failing_container = FakeContainer(container_id='c2', started_at='t0')
    failing_container.exit_code = 1
    docker_transport.prepare_container_dbus_socket(
        failing_container, sock_path, stop_wpa=False, timeout_s=0.2
    )
    self.assertEqual(len(failing_container.commands), 1)
    failing_container.exit_code = 0
    docker_transport.prepare_container_dbus_socket(
        failing_container, sock_path, stop_wpa=False, timeout_s=0.2
    )
    self.assertEqual(len(failing_container.commands), 2)
    docker_transport.prepare_container_dbus_socket(
        failing_container, sock_path, stop_wpa=False, timeout_s=0.2
    )
    self.assertEqual(len(failing_container.commands), 2)

    # If BT ran first (stop_wpa=False), Wi-Fi (stop_wpa=True) only stops wpa.
    bt_first_container = FakeContainer(container_id='c3')
    docker_transport.prepare_container_dbus_socket(
        bt_first_container, sock_path, stop_wpa=False, timeout_s=0.2
    )
    self.assertEqual(len(bt_first_container.commands), 1)
    self.assertNotIn(
        'killall -9 wpa_supplicant', _script_of(bt_first_container.commands[0])
    )
    docker_transport.prepare_container_dbus_socket(
        bt_first_container, sock_path, stop_wpa=True, timeout_s=0.2
    )
    self.assertEqual(len(bt_first_container.commands), 2)
    self.assertIn(
        'killall -9 wpa_supplicant', _script_of(bt_first_container.commands[1])
    )
    self.assertNotIn('chmod 0777', _script_of(bt_first_container.commands[1]))

    # Verify stop_wpa=False does not invoke killall.
    fake_no_wpa = FakeContainer(container_id='c4')
    docker_transport.prepare_container_dbus_socket(
        fake_no_wpa, sock_path, stop_wpa=False, timeout_s=0.2
    )
    self.assertNotIn(
        'killall -9 wpa_supplicant', _script_of(fake_no_wpa.commands[0])
    )

    # Verify None container handles cleanly without error
    docker_transport.prepare_container_dbus_socket(None, sock_path)

  def test_prepare_container_wpa_dir_sets_sticky_bit_and_clears_stale(self):
    """Verifies wpa_dir uses sticky 0o1777 mode and unlinks stale entries."""
    wpa_dir = os.path.join(self.temp_dir, 'wpa')
    self.assertEqual(
        docker_transport.prepare_container_wpa_dir(wpa_dir), wpa_dir
    )
    self.assertEqual(stat.S_IMODE(os.stat(wpa_dir).st_mode), 0o1777)
    stale = os.path.join(wpa_dir, 'wlan0')
    with open(stale, 'w', encoding='utf-8') as f:
      f.write('stale')
    docker_transport.prepare_container_wpa_dir(wpa_dir)
    self.assertFalse(os.path.lexists(stale))

  def test_bind_unix_listener_unlinks_socket_on_listen_failure(self):
    """Verifies listen() failure closes the socket and unlinks sock_path."""
    sock_path = os.path.join(self.temp_dir, 'listen_fail.sock')
    real_socket = socket.socket

    class _FailingListenSocket:

      def __init__(self, *args, **kwargs):
        self._sock = real_socket(*args, **kwargs)
        self.closed = False

      def bind(self, addr):
        return self._sock.bind(addr)

      def listen(self, backlog):
        del backlog
        raise OSError('listen failed')

      def close(self):
        self.closed = True
        self._sock.close()

    created = []

    def _make_sock(*args, **kwargs):
      s = _FailingListenSocket(*args, **kwargs)
      created.append(s)
      return s

    with mock.patch.object(docker_transport.socket, 'socket', _make_sock):
      with self.assertRaises(OSError):
        docker_transport.bind_unix_listener(sock_path)
    self.assertEqual(len(created), 1)
    self.assertTrue(created[0].closed)
    self.assertFalse(os.path.lexists(sock_path))

  def test_bind_unix_dgram_listener_unlinks_socket_on_setblocking_failure(self):
    """Verifies setblocking() failure closes the socket and unlinks path."""
    sock_path = os.path.join(self.temp_dir, 'dgram_fail.sock')
    real_socket = socket.socket

    class _FailingSetblockingSocket:

      def __init__(self, *args, **kwargs):
        self._sock = real_socket(*args, **kwargs)
        self.closed = False

      def bind(self, addr):
        return self._sock.bind(addr)

      def setblocking(self, flag):
        del flag
        raise OSError('setblocking failed')

      def close(self):
        self.closed = True
        self._sock.close()

    created = []

    def _make_sock(*args, **kwargs):
      s = _FailingSetblockingSocket(*args, **kwargs)
      created.append(s)
      return s

    with mock.patch.object(docker_transport.socket, 'socket', _make_sock):
      with self.assertRaises(OSError):
        docker_transport.bind_unix_dgram_listener(sock_path)
    self.assertEqual(len(created), 1)
    self.assertTrue(created[0].closed)
    self.assertFalse(os.path.lexists(sock_path))

  def test_read_container_archive_file_extracts_and_enforces_cap(self):
    """Verifies bounded tar archive extraction and oversized rejection."""

    def _make_tar_bytes(payload: bytes) -> bytes:
      buf = io.BytesIO()
      with tarfile.open(fileobj=buf, mode='w') as tf:
        info = tarfile.TarInfo(name='capture.bin')
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
      return buf.getvalue()

    class _FakeContainer:

      def __init__(self, chunks):
        self._chunks = chunks

      def get_archive(self, path):
        del path
        return self._chunks, {}

    small = b'hello-world'
    container = _FakeContainer([_make_tar_bytes(small)])
    self.assertEqual(
        docker_transport.read_container_archive_file(
            container, '/tmp/capture.bin', max_bytes=32
        ),
        small,
    )

    # Oversized tar member rejected cleanly.
    big = b'x' * 64
    container_big = _FakeContainer([_make_tar_bytes(big)])
    with self.assertRaises(ValueError):
      docker_transport.read_container_archive_file(
          container_big, '/tmp/capture.bin', max_bytes=32
      )

    # Oversized raw archive stream aborts early without reading all chunks.
    consumed = []

    def _huge_stream():
      for i in range(100):
        consumed.append(i)
        yield b'a' * 32768

    stream = _huge_stream()
    container_stream = _FakeContainer(stream)
    with self.assertRaises(ValueError):
      docker_transport.read_container_archive_file(
          container_stream, '/tmp/huge.bin', max_bytes=1024
      )
    self.assertLess(len(consumed), 10)

  def test_decode_bounded_base64_enforces_cap(self):
    """Verifies bounded base64 decoding rejects oversized payloads."""
    raw = b'0123456789'
    encoded = base64.b64encode(raw).decode('ascii')
    self.assertEqual(
        docker_transport.decode_bounded_base64(encoded, max_bytes=10), raw
    )
    with self.assertRaises(ValueError):
      docker_transport.decode_bounded_base64(encoded, max_bytes=5)

  def test_prepare_container_dbus_socket_ignores_exec_failures(self):
    """Verifies a container that cannot run commands does not raise."""

    class BrokenContainer:

      def exec_run(self, cmd):
        raise RuntimeError(f'exec failed: {cmd}')

    docker_transport.prepare_container_dbus_socket(
        BrokenContainer(), os.path.join(self.temp_dir, 'none.sock')
    )


class TestUnixToTcpProxy(unittest.TestCase):
  """Tests UnixToTcpProxy over real Unix and loopback TCP sockets."""

  def setUp(self):
    super().setUp()
    self.temp_dir = tempfile.mkdtemp(prefix='cirque_proxy_test_')
    self.addCleanup(shutil.rmtree, self.temp_dir, ignore_errors=True)
    # Unique per test so thread checks never see another test's threads.
    self.proxy_name = f'proxy-{self._testMethodName}'

  def _start_tcp_server(
      self, handler: Callable[[socket.socket], None]
  ) -> _LoopbackTcpServer:
    server = _LoopbackTcpServer(handler)
    self.addCleanup(server.close)
    return server

  def _new_proxy(
      self, port: int, **kwargs: object
  ) -> docker_transport.UnixToTcpProxy:
    return docker_transport.UnixToTcpProxy(
        os.path.join(self.temp_dir, 'proxy.sock'),
        _LOOPBACK,
        port,
        name=self.proxy_name,
        **kwargs,
    )

  def _start_proxy(
      self, port: int, **kwargs: object
  ) -> docker_transport.UnixToTcpProxy:
    proxy = self._new_proxy(port, **kwargs)
    proxy.start()
    self.addCleanup(proxy.stop)
    return proxy

  def _connect(self, proxy: docker_transport.UnixToTcpProxy) -> socket.socket:
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    self.addCleanup(client.close)
    client.settimeout(_CLIENT_TIMEOUT_S)
    client.connect(proxy.sock_path)
    return client

  def test_single_rpc_round_trip(self):
    """Verifies one request and one response are relayed, then EOF."""
    server = self._start_tcp_server(_reply_once)
    proxy = self._start_proxy(server.port)
    self.assertEqual(stat.S_IMODE(os.stat(proxy.sock_path).st_mode), 0o666)

    client = self._connect(proxy)
    client.sendall(b'{"cmd": "list_aps"}\n')
    self.assertEqual(_recv_until_eof(client), b'reply:{"cmd": "list_aps"}\n')

  def test_single_rpc_reassembles_multi_chunk_large_request_and_response(self):
    """Verifies single-RPC reassembles >64 KiB multi-chunk lines both ways."""
    payload_body = b'A' * (150 * 1024)
    request_line = b'{"req":"' + payload_body + b'"}\n'
    response_line = b'{"rsp":"' + payload_body + b'"}\n'

    def chunked_handler(conn: socket.socket) -> None:
      rx = bytearray()
      while b'\n' not in rx:
        chunk = conn.recv(65535)
        if not chunk:
          break
        rx.extend(chunk)
      if bytes(rx) == request_line:
        step = 50000
        for offset in range(0, len(response_line), step):
          conn.sendall(response_line[offset : offset + step])
          time.sleep(0.01)

    server = self._start_tcp_server(chunked_handler)
    proxy = self._start_proxy(server.port)
    client = self._connect(proxy)
    step = 50000
    for offset in range(0, len(request_line), step):
      client.sendall(request_line[offset : offset + step])
      time.sleep(0.01)
    received = _recv_until_eof(client)
    self.assertEqual(len(received), len(response_line))
    self.assertEqual(received, response_line)

  def test_start_twice_raises_runtime_error_and_restart_after_stop_works(self):
    """Verifies calling start() twice raises while first listener stays live."""
    server = self._start_tcp_server(_reply_once)
    proxy = self._start_proxy(server.port)
    with self.assertRaises(RuntimeError):
      proxy.start()

    client1 = self._connect(proxy)
    client1.sendall(b'first\n')
    self.assertEqual(_recv_until_eof(client1), b'reply:first\n')

    proxy.stop()
    proxy.start()
    client2 = self._connect(proxy)
    client2.sendall(b'second\n')
    self.assertEqual(_recv_until_eof(client2), b'reply:second\n')

  def test_thread_start_failure_closes_listener_and_allows_restart(self):
    """Verifies a failed accept-thread start releases the bound listener."""
    server = self._start_tcp_server(_reply_once)
    proxy = self._new_proxy(server.port)
    with mock.patch.object(
        threading.Thread, 'start', side_effect=RuntimeError('no threads')
    ):
      with self.assertRaises(RuntimeError):
        proxy.start()
    self.assertIsNone(proxy._listener)  # pylint: disable=protected-access
    self.assertIsNone(proxy._accept_thread)  # pylint: disable=protected-access
    self.assertFalse(os.path.exists(proxy.sock_path))

    proxy.start()
    self.addCleanup(proxy.stop)
    client = self._connect(proxy)
    client.sendall(b'retry\n')
    self.assertEqual(_recv_until_eof(client), b'reply:retry\n')

  def test_bidirectional_stream_relays_messages_both_ways(self):
    """Verifies a persistent stream relays several messages each way."""
    server = self._start_tcp_server(_echo_until_eof)
    proxy = self._start_proxy(server.port, bidirectional=True)

    client = self._connect(proxy)
    for message in (b'frame-1', b'frame-2' * 1000, b'frame-3'):
      client.sendall(message)
      self.assertEqual(_recv_exactly(client, len(message)), message)

  def test_stop_removes_socket_and_joins_accept_thread(self):
    """Verifies stop() is idempotent and leaves nothing behind."""
    proxy = self._new_proxy(port=1)
    proxy.stop()  # Stopping a proxy that never started is a no-op.
    proxy.start()
    self.assertTrue(os.path.exists(proxy.sock_path))
    self.assertTrue(_thread_alive(self.proxy_name))

    proxy.stop()
    self.assertFalse(os.path.exists(proxy.sock_path))
    self.assertFalse(_thread_alive(self.proxy_name))
    proxy.stop()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
      with self.assertRaises(OSError):
        client.connect(proxy.sock_path)

  def test_silent_tcp_server_times_out_without_leaking_threads(self):
    """Verifies an endpoint that never answers ends after io_timeout_s."""
    silent = socket.create_server((_LOOPBACK, 0))  # Never calls accept().
    self.addCleanup(silent.close)
    proxy = self._start_proxy(silent.getsockname()[1], io_timeout_s=0.5)

    client = self._connect(proxy)
    started = time.monotonic()
    client.sendall(b'request\n')
    self.assertEqual(_recv_until_eof(client), b'')
    elapsed = time.monotonic() - started
    self.assertGreaterEqual(elapsed, 0.4)
    self.assertLess(elapsed, 2.5)
    self.assertTrue(_wait_for_threads_to_exit(f'{self.proxy_name}-client'))

  def test_unreachable_endpoint_closes_client(self):
    """Verifies a refused TCP connection closes the Unix client."""
    with socket.create_server((_LOOPBACK, 0)) as probe:
      closed_port = probe.getsockname()[1]
    proxy = self._start_proxy(closed_port)

    client = self._connect(proxy)
    client.sendall(b'request\n')
    self.assertEqual(_recv_until_eof(client), b'')

  def test_client_that_sends_nothing_gets_eof(self):
    """Verifies an empty request is closed without a TCP round trip."""
    server = self._start_tcp_server(_reply_once)
    proxy = self._start_proxy(server.port)

    client = self._connect(proxy)
    client.shutdown(socket.SHUT_WR)
    self.assertEqual(_recv_until_eof(client), b'')

  def test_stop_ends_open_bidirectional_stream(self):
    """Verifies stop() closes a live stream within the pump poll interval."""
    server = self._start_tcp_server(_echo_until_eof)
    proxy = self._start_proxy(server.port, bidirectional=True)
    client = self._connect(proxy)
    client.sendall(b'hello')
    self.assertEqual(_recv_exactly(client, 5), b'hello')

    started = time.monotonic()
    proxy.stop()
    self.assertEqual(_recv_until_eof(client), b'')
    self.assertLess(time.monotonic() - started, 2.5)

  def test_bind_tcp_listener_success_and_failure(self):
    """Verifies bind_tcp_listener binds cleanly and closes on failure."""
    listener = docker_transport.bind_tcp_listener(_LOOPBACK, 0, backlog=16)
    try:
      port = listener.getsockname()[1]
      self.assertGreater(port, 0)
      self.assertEqual(listener.getsockname()[0], _LOOPBACK)
    finally:
      listener.close()

    # Invalid port raises OSError or OverflowError and closes socket
    # without ResourceWarning.
    with self.assertRaises((OSError, OverflowError)):
      docker_transport.bind_tcp_listener(_LOOPBACK, -1)


  def test_chmod_failure_paths_tolerated(self):
    """Verifies chmod OSError is tolerated across docker_transport utilities."""
    from unittest import mock

    dbus_dir = os.path.join(self.temp_dir, 'chmod_dbus')
    script_path = os.path.join(self.temp_dir, 'chmod_script.sh')
    sock_path = os.path.join(self.temp_dir, 'chmod_sock.sock')

    with mock.patch('os.chmod', side_effect=OSError('Permission denied')):
      # 1. prepare_container_dbus_dir lines 63-64
      self.assertEqual(
          docker_transport.prepare_container_dbus_dir(dbus_dir), dbus_dir
      )

      # 2. write_executable_script lines 170-171
      self.assertEqual(
          docker_transport.write_executable_script(script_path, '#!/bin/sh\n'),
          script_path,
      )

      # 3. bind_unix_listener lines 204-205
      with docker_transport.bind_unix_listener(
          sock_path, chmod_mode=0o666
      ) as srv:
        self.assertIsNotNone(srv)

  def test_proxy_allowed_rpc_cmds_and_bound_handshake_id(self):
    """UnixToTcpProxy enforces allowed_rpc_cmds and bound_handshake_id."""
    import json
    import struct

    # Start a simple TCP echo server for RPC & stream tests.
    tcp_srv = docker_transport.bind_tcp_listener('127.0.0.1', 0)
    self.addCleanup(tcp_srv.close)
    tcp_port = tcp_srv.getsockname()[1]
    stop_evt = threading.Event()
    received = []

    def _accept_echo():
      tcp_srv.settimeout(0.2)
      while not stop_evt.is_set():
        try:
          conn, _ = tcp_srv.accept()
        except OSError:
          continue
        with conn:
          conn.settimeout(1.0)
          data = conn.recv(4096)
          if data:
            received.append(data)
            conn.sendall(data)

    t = threading.Thread(target=_accept_echo, daemon=True)
    t.start()
    self.addCleanup(stop_evt.set)

    with tempfile.TemporaryDirectory(prefix='dt_sec_') as tmp:
      # 1. Single-RPC allowlist: rejects bad JSON, non-dict, disallowed cmd;
      #    forwards allowed cmd.
      ctrl_sock = os.path.join(tmp, 'ctrl.sock')
      ctrl_proxy = docker_transport.UnixToTcpProxy(
          ctrl_sock,
          '127.0.0.1',
          tcp_port,
          allowed_rpc_cmds=frozenset({'list_aps'}),
          name='test-ctrl-allowlist',
      )
      ctrl_proxy.start()
      self.addCleanup(ctrl_proxy.stop)

      def _send_rpc(raw_bytes):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
          s.settimeout(3.0)
          s.connect(ctrl_sock)
          s.sendall(raw_bytes)
          return json.loads(s.makefile('r', encoding='utf-8').readline())

      self.assertEqual(_send_rpc(b'not-json\n')['error'], 'invalid_request')
      self.assertEqual(_send_rpc(b'[1, 2]\n')['error'], 'invalid_request')
      self.assertEqual(
          _send_rpc(b'{"cmd": "register_ap"}\n')['error'],
          'command_not_allowed',
      )
      self.assertEqual(received, [])
      ok_resp = _send_rpc(b'{"cmd": "list_aps"}\n')
      self.assertEqual(ok_resp, {'cmd': 'list_aps'})
      self.assertEqual(len(received), 1)

      # 2. Bidirectional bound_handshake_id: rejects mismatch, zero/oversized
      #    len, truncated EOF; forwards valid bound ID + payload.
      data_sock = os.path.join(tmp, 'data.sock')
      data_proxy = docker_transport.UnixToTcpProxy(
          data_sock,
          '127.0.0.1',
          tcp_port,
          bidirectional=True,
          io_timeout_s=2.0,
          bound_handshake_id='wifi0',
          name='test-data-bound',
      )
      data_proxy.start()
      self.addCleanup(data_proxy.stop)

      for bad_payload in (
          b'',  # immediate EOF
          struct.pack('!H', 0),  # zero length
          struct.pack('!H', 300),  # oversized
          struct.pack('!H', 5) + b'wi',  # truncated ID
          struct.pack('!H', 5) + b'wifi1',  # mismatched ID
      ):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
          s.settimeout(2.0)
          s.connect(data_sock)
          if bad_payload:
            s.sendall(bad_payload)
          s.shutdown(socket.SHUT_WR)
          self.assertEqual(s.recv(64), b'')

      # Valid matching handshake forwards bound ID to upstream TCP server.
      with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(2.0)
        s.connect(data_sock)
        s.sendall(struct.pack('!H', 5) + b'wifi0')
        echoed = s.recv(64)
        self.assertEqual(echoed, struct.pack('!H', 5) + b'wifi0')

  def test_dbus_system_local_conf_allows_anonymous_and_external(self):
    xml = docker_transport.build_dbus_system_local_conf_xml()
    self.assertIn('<auth>EXTERNAL</auth>', xml)
    self.assertIn('<auth>ANONYMOUS</auth>', xml)
    self.assertIn('<allow_anonymous/>', xml)

    conf_path = docker_transport.ensure_dbus_system_local_conf(self.temp_dir)
    self.assertEqual(
        conf_path, os.path.join(self.temp_dir, 'dbus_system_local.conf')
    )
    with open(conf_path, 'r', encoding='utf-8') as f:
      self.assertEqual(f.read(), xml)
    self.assertEqual(os.stat(conf_path).st_mode & 0o777, 0o644)

    parent_dir = os.path.join(self.temp_dir, 'container_hci0')
    dbus_dir = os.path.join(parent_dir, 'dbus')
    docker_transport.prepare_container_dbus_dir(dbus_dir, restrict_parent=True)
    self.assertEqual(os.stat(parent_dir).st_mode & 0o777, 0o700)

  def test_ensure_dbus_system_local_conf_atomic_write_and_skip_unchanged(self):
    rt_dir = os.path.join(self.temp_dir, 'atomic_dbus')
    conf_path = docker_transport.ensure_dbus_system_local_conf(rt_dir)
    first_stat = os.stat(conf_path)
    self.assertEqual(first_stat.st_mode & 0o777, 0o644)
    self.assertEqual(os.listdir(rt_dir), ['dbus_system_local.conf'])

    # Second call with identical content skips rewrite (same inode).
    with mock.patch('os.replace', side_effect=AssertionError('rewrote file')):
      conf_path_again = docker_transport.ensure_dbus_system_local_conf(rt_dir)
    self.assertEqual(conf_path_again, conf_path)
    self.assertEqual(os.stat(conf_path).st_ino, first_stat.st_ino)

    # Stale content is atomically replaced with mode 0o644 and no leftover tmp.
    with open(conf_path, 'w', encoding='utf-8') as f:
      f.write('<stale/>')
    os.chmod(conf_path, 0o600)
    docker_transport.ensure_dbus_system_local_conf(rt_dir)
    self.assertEqual(os.stat(conf_path).st_mode & 0o777, 0o644)
    with open(conf_path, 'r', encoding='utf-8') as f:
      self.assertEqual(
          f.read(), docker_transport.build_dbus_system_local_conf_xml()
      )
    self.assertEqual(os.listdir(rt_dir), ['dbus_system_local.conf'])

    # Failure during replace unlinks the temporary file cleanly.
    with open(conf_path, 'w', encoding='utf-8') as f:
      f.write('<stale2/>')
    with mock.patch('os.replace', side_effect=OSError('replace failed')):
      with self.assertRaises(OSError):
        docker_transport.ensure_dbus_system_local_conf(rt_dir)
    self.assertEqual(os.listdir(rt_dir), ['dbus_system_local.conf'])


if __name__ == '__main__':
  unittest.main()

