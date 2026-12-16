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
"""Virtual AP bridge connecting virtual_ap br0 or an L2 stream to VirtualWiFi.

Bridges Ethernet L2 frames between a `virtual_ap` container's `br0` bridge (via
a container-local `/dev/net/tun` TAP interface `vwifi_tap0`) or an in-process
TCP L2 stream and `VirtualWiFiServer`'s `data_port` under a bridge station ID
(`virtual_ap_br0`, `is_ap_bridge=True`).

EAPOL (Ethertype 0x888E) frames are strictly filtered out before TAP injection
and never leaked across the AP bridge.
"""

import argparse
import collections
import contextlib
from dataclasses import dataclass
import json
import logging
import os
import posixpath
import queue
import re
import shlex
import signal
import socket
import struct
import subprocess
import sys
import textwrap
import threading
from typing import Any, Callable, Dict, List, Optional, Sequence

from cirque.common.container_runtime import detect_runtime

logger = logging.getLogger('VirtualApL2Bridge')

DEFAULT_AP_BRIDGE_STATION_ID = 'virtual_ap_br0'
DEFAULT_AP_TAP_IFACE = 'vwifi_tap0'
DEFAULT_AP_BRIDGE_IFACE = 'br0'
# The relay agent runs as root inside the AP container. Its script, log, and
# lock live in a root-owned 0700 directory instead of world-writable /tmp so
# another container user cannot pre-create or swap them.
DEFAULT_AP_AGENT_RUNTIME_DIR = '/run/cirque_ap_bridge'
DEFAULT_AP_AGENT_SCRIPT_PATH = (
    f'{DEFAULT_AP_AGENT_RUNTIME_DIR}/vwifi_ap_br0_agent.py'
)
DEFAULT_AP_AGENT_LOG_PATH = (
    f'{DEFAULT_AP_AGENT_RUNTIME_DIR}/vwifi_ap_br0_agent.log'
)
# Shared or world-writable directories that must never host the agent files
# (and must never be chmod'ed to 0700 by the setup step).
_SHARED_AGENT_DIRS = frozenset(
    {'/', '/tmp', '/var/tmp', '/dev', '/dev/shm', '/run', '/var/run'}
)

# pkill only sends a signal; the old agent may still hold the flock and run
# its TAP detach after a new agent starts. Wait this long for it to exit
# after SIGTERM before escalating to SIGKILL.
AGENT_STOP_GRACE_SECONDS = 3.0
AGENT_KILL_WAIT_SECONDS = 2.0
_AGENT_POLL_INTERVAL_SECONDS = 0.1
# How long a newly launched agent retries the per-TAP flock before failing.
AGENT_LOCK_TIMEOUT_SECONDS = 10.0

ETHERTYPE_EAPOL_BYTES = b'\x88\x8e'
ETHERTYPE_VLAN_BYTES = b'\x81\x00'
ETHERTYPE_VLAN_8021AD_BYTES = b'\x88\xa8'
MAX_VLAN_TAGS = 4

_IFACE_NAME_RE = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$')
_STATION_ID_RE = re.compile(r'^[a-zA-Z0-9_.-]{1,64}$')
_CONTAINER_NAME_RE = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$')
_CONTAINER_CLI_RE = re.compile(r'^[a-zA-Z0-9._/-]{1,128}$')

MAX_RECEIVED_FRAMES = 1024
MAX_RX_QUEUE_SIZE = 1024


@dataclass(frozen=True)
class BridgeStationRegistration:
  """Typed result returned by `VirtualApL2Bridge.register_bridge_station()`."""

  station_id: str
  mac_addr: str = ''
  state: str = ''
  is_ap_bridge: bool = True
  ap_id: str = ''


def is_eapol_frame(frame: bytes) -> bool:
  """Returns True when `frame` carries an 802.1X EAPOL (0x888E) Ethertype."""
  offset = 12
  for _ in range(MAX_VLAN_TAGS):
    if len(frame) < offset + 2:
      return False
    ethertype = frame[offset : offset + 2]
    if ethertype in (ETHERTYPE_VLAN_BYTES, ETHERTYPE_VLAN_8021AD_BYTES):
      offset += 4
      continue
    return ethertype == ETHERTYPE_EAPOL_BYTES
  return (
      len(frame) >= offset + 2
      and frame[offset : offset + 2] == ETHERTYPE_EAPOL_BYTES
  )


def _validate_iface(iface: str, field_name: str = 'iface') -> str:
  cleaned = str(iface).strip()
  if not _IFACE_NAME_RE.match(cleaned):
    raise ValueError(f'Invalid {field_name}: {iface!r}')
  return cleaned


def _validate_station_id(station_id: str) -> str:
  cleaned = str(station_id).strip()
  if not _STATION_ID_RE.match(cleaned):
    raise ValueError(f'Invalid station_id: {station_id!r}')
  return cleaned


def _validate_container_name(container_name: str) -> str:
  cleaned = str(container_name).strip()
  if not _CONTAINER_NAME_RE.match(cleaned):
    raise ValueError(f'Invalid container_name: {container_name!r}')
  return cleaned


def _resolve_container_cli(container_cli: Optional[str] = None) -> str:
  raw = (
      str(container_cli).strip()
      if container_cli is not None
      else os.environ.get('CONTAINER_CLI', '').strip()
  )
  if not raw:
    raw = detect_runtime().cli
  if not _CONTAINER_CLI_RE.match(raw) or raw.startswith('-'):
    raise ValueError(f'Invalid container_cli: {raw!r}')
  return raw


def _validate_abs_path(path: str, field_name: str) -> str:
  cleaned = str(path).strip()
  if (
      not cleaned.startswith('/')
      or any(ch.isspace() for ch in cleaned)
      or '\x00' in cleaned
  ):
    raise ValueError(
        f'{field_name} must be an absolute path without whitespace: {path!r}'
    )
  return cleaned


def _recv_exact(sock: socket.socket, num_bytes: int) -> Optional[bytes]:
  """Reads `num_bytes` from `sock`, returning None on EOF."""
  buf = bytearray()
  while len(buf) < num_bytes:
    chunk = sock.recv(num_bytes - len(buf))
    if not chunk:
      return None
    buf.extend(chunk)
  return bytes(buf)


def _default_run(
    cmd: Sequence[str],
    *,
    input_bytes: Optional[bytes] = None,
    timeout: float = 15.0,
) -> subprocess.CompletedProcess[str]:
  return subprocess.run(
      list(cmd),
      input=input_bytes.decode('utf-8') if input_bytes is not None else None,
      capture_output=True,
      text=True,
      check=False,
      timeout=timeout,
  )


def _pkill_exact_script_pattern(script_path: str) -> str:
  """Returns a pkill -f regex that never matches its own shell command."""
  if script_path.startswith('/'):
    return f'[/]{re.escape(script_path[1:])}'
  return f'[{re.escape(script_path[0])}]{re.escape(script_path[1:])}'


def _agent_runtime_dir(script_path: str, log_path: str) -> str:
  """Returns the private directory shared by the agent script and log.

  Raises:
    ValueError: If the paths live in different directories or in a shared,
      world-writable directory such as /tmp.
  """
  script_dir = posixpath.dirname(posixpath.normpath(script_path))
  log_dir = posixpath.dirname(posixpath.normpath(log_path))
  if script_dir != log_dir:
    raise ValueError(
        'agent_script_path and agent_log_path must share one directory: '
        f'{script_path!r} vs {log_path!r}'
    )
  if script_dir in _SHARED_AGENT_DIRS:
    raise ValueError(
        f'agent files must not live in shared directory {script_dir!r}; '
        f'use a private directory such as {DEFAULT_AP_AGENT_RUNTIME_DIR!r}'
    )
  return script_dir


def _kill_agent_and_wait_shell(
    pkill_pattern: str,
    *,
    grace_seconds: float = AGENT_STOP_GRACE_SECONDS,
    kill_wait_seconds: float = AGENT_KILL_WAIT_SECONDS,
) -> str:
  """Returns sh code that stops matching agents and waits until they exit.

  Sends SIGTERM, polls `pgrep` for up to `grace_seconds`, escalates to
  SIGKILL, polls for up to `kill_wait_seconds` more, and finally exits the
  snippet with status 1 if a matching process is still alive.

  Args:
    pkill_pattern: Shell-quoted `pkill -f` regex (see
      `_pkill_exact_script_pattern`).
    grace_seconds: Time to wait after SIGTERM before sending SIGKILL.
    kill_wait_seconds: Time to wait after SIGKILL before giving up.
  """
  interval = _AGENT_POLL_INTERVAL_SECONDS
  grace_iters = max(1, int(round(grace_seconds / interval)))
  kill_iters = max(1, int(round(kill_wait_seconds / interval)))
  return (
      f'(pkill -f {pkill_pattern} >/dev/null 2>&1 || true); '
      '_cq_i=0; '
      f'while pgrep -f {pkill_pattern} >/dev/null 2>&1'
      f' && [ "$_cq_i" -lt {grace_iters} ]; do'
      f' sleep {interval}; _cq_i=$((_cq_i + 1)); done; '
      f'if pgrep -f {pkill_pattern} >/dev/null 2>&1; then'
      f' (pkill -9 -f {pkill_pattern} >/dev/null 2>&1 || true); _cq_i=0;'
      f' while pgrep -f {pkill_pattern} >/dev/null 2>&1'
      f' && [ "$_cq_i" -lt {kill_iters} ]; do'
      f' sleep {interval}; _cq_i=$((_cq_i + 1)); done; '
      'fi; '
      f'! pgrep -f {pkill_pattern} >/dev/null 2>&1'
  )


def _build_container_br0_tap_agent_script(
    *,
    vwifi_host: str,
    data_port: int,
    station_id: str = DEFAULT_AP_BRIDGE_STATION_ID,
    tap_iface: str = DEFAULT_AP_TAP_IFACE,
    bridge_iface: str = DEFAULT_AP_BRIDGE_IFACE,
    lock_dir: str = DEFAULT_AP_AGENT_RUNTIME_DIR,
    lock_timeout: float = AGENT_LOCK_TIMEOUT_SECONDS,
) -> str:
  """Builds the in-container Python 3 TAP<->TCP relay for virtual_ap br0."""
  valid_lock_dir = _validate_abs_path(lock_dir, 'lock_dir')
  lock_timeout_s = float(lock_timeout)
  if not 0 < lock_timeout_s <= 600:
    raise ValueError(f'lock_timeout must be in (0, 600], got {lock_timeout}')
  valid_station = _validate_station_id(station_id)
  valid_tap = _validate_iface(tap_iface, 'tap_iface')
  valid_bridge = _validate_iface(bridge_iface, 'bridge_iface')
  valid_host = str(vwifi_host).strip()
  if not valid_host or any(ch.isspace() for ch in valid_host):
    raise ValueError(f'Invalid vwifi_host: {vwifi_host!r}')
  port_num = int(data_port)
  if port_num < 1 or port_num > 65535:
    raise ValueError(f'data_port must be in [1, 65535], got {data_port}')

  return textwrap.dedent(f"""\
      #!/usr/bin/env python3
      import contextlib
      import fcntl
      import os
      import select
      import signal
      import socket
      import struct
      import subprocess
      import sys
      import time

      VWIFI_HOST = {valid_host!r}
      DATA_PORT = {port_num}
      STATION_ID = {valid_station!r}
      TAP_IFACE = {valid_tap!r}
      BRIDGE_IFACE = {valid_bridge!r}
      TUNSETIFF = 0x400454CA
      IFF_TAP = 0x0002
      IFF_NO_PI = 0x1000
      LOCK_DIR = {valid_lock_dir!r}
      LOCK_PATH = os.path.join(LOCK_DIR, f'vwifi_ap_bridge_{{TAP_IFACE}}.lock')
      LOCK_TIMEOUT_S = {lock_timeout_s!r}
      LOCK_RETRY_S = 0.1

      _stop_requested = False


      def _handle_sig(_signum, _frame):
          global _stop_requested
          _stop_requested = True


      def _is_eapol(frame):
          offset = 12
          for _ in range(4):
              if len(frame) < offset + 2:
                  return False
              ethertype = frame[offset:offset + 2]
              if ethertype in (b'\\x81\\x00', b'\\x88\\xa8'):
                  offset += 4
                  continue
              return ethertype == b'\\x88\\x8e'
          return (
              len(frame) >= offset + 2
              and frame[offset:offset + 2] == b'\\x88\\x8e'
          )


      def _run_shell(cmd):
          subprocess.run(['sh', '-c', cmd], check=False)


      def _attach_tap_to_bridge():
          _run_shell(
              f'ip link set dev {{BRIDGE_IFACE}} type bridge forward_delay 0'
              f' 2>/dev/null || brctl setfd {{BRIDGE_IFACE}} 0 2>/dev/null'
              f' || true'
          )
          _run_shell(
              f'ip link set dev {{TAP_IFACE}} promisc on up 2>/dev/null ||'
              f' ifconfig {{TAP_IFACE}} 0.0.0.0 promisc up 2>/dev/null || true'
          )
          _run_shell(
              f'ip link set dev {{TAP_IFACE}} mtu 1500 2>/dev/null ||'
              f' ifconfig {{TAP_IFACE}} mtu 1500 2>/dev/null || true'
          )
          _run_shell(
              f'sysctl -w net.ipv6.conf.{{TAP_IFACE}}.accept_ra=0'
              f' net.ipv6.conf.{{TAP_IFACE}}.autoconf=0'
              f' net.ipv6.conf.{{TAP_IFACE}}.router_solicitations=0'
              f' >/dev/null 2>&1 || true'
          )
          _run_shell(
              f'ethtool -K {{TAP_IFACE}} tx off rx off >/dev/null 2>&1 || true'
          )
          _run_shell(
              f'ip link set dev {{TAP_IFACE}} master {{BRIDGE_IFACE}}'
              f' 2>/dev/null || brctl addif {{BRIDGE_IFACE}} {{TAP_IFACE}}'
          )


      def _detach_tap_from_bridge():
          _run_shell(
              f'ip link set dev {{TAP_IFACE}} nomaster 2>/dev/null ||'
              f' brctl delif {{BRIDGE_IFACE}} {{TAP_IFACE}} 2>/dev/null || true'
          )
          _run_shell(f'ip link set dev {{TAP_IFACE}} down 2>/dev/null || true')


      def _recv_exact(sock, n):
          buf = bytearray()
          while len(buf) < n:
              if _stop_requested:
                  return None
              try:
                  chunk = sock.recv(n - len(buf))
              except socket.timeout:
                  if _stop_requested:
                      return None
                  continue
              if not chunk:
                  return None
              buf.extend(chunk)
          return bytes(buf)


      def _forward_tun_to_tcp(tun_fd, tcp_sock):
          try:
              frame = os.read(tun_fd, 65535)
          except BlockingIOError:
              return
          if len(frame) < 14 or len(frame) > 65535 or _is_eapol(frame):
              return
          tcp_sock.sendall(struct.pack('!H', len(frame)) + frame)


      def _forward_tcp_to_tun(tun_fd, tcp_sock):
          hdr = _recv_exact(tcp_sock, 2)
          if not hdr:
              raise ConnectionError('EOF')
          flen = struct.unpack('!H', hdr)[0]
          if flen == 0:
              return
          frame = _recv_exact(tcp_sock, flen)
          if not frame:
              raise ConnectionError('EOF')
          if len(frame) < 14 or _is_eapol(frame):
              return
          try:
              os.write(tun_fd, frame)
          except BlockingIOError:
              return


      def _run_bridge_session(tun_fd, hello):
          with socket.create_connection(
              (VWIFI_HOST, DATA_PORT), timeout=3.0
          ) as tcp_sock:
              tcp_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
              tcp_sock.sendall(hello)
              tcp_sock.settimeout(1.0)
              while not _stop_requested:
                  rlist, _, _ = select.select([tun_fd, tcp_sock], [], [], 0.5)
                  if tun_fd in rlist:
                      _forward_tun_to_tcp(tun_fd, tcp_sock)
                  if tcp_sock in rlist:
                      _forward_tcp_to_tun(tun_fd, tcp_sock)


      def _acquire_lock(lock_fd, timeout_s=LOCK_TIMEOUT_S):
          # A previous agent may still be shutting down (pkill is async) and
          # holding the lock; retry instead of silently giving up.
          deadline = time.monotonic() + timeout_s
          while True:
              try:
                  fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                  return True
              except OSError:
                  if _stop_requested or time.monotonic() >= deadline:
                      return False
                  time.sleep(LOCK_RETRY_S)


      def main():
          signal.signal(signal.SIGTERM, _handle_sig)
          signal.signal(signal.SIGINT, _handle_sig)
          os.umask(0o077)
          lock_fd = os.open(
              LOCK_PATH, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600
          )
          with os.fdopen(lock_fd, 'w', encoding='utf-8') as lock_fh:
              if not _acquire_lock(lock_fh):
                  sys.stderr.write(
                      f'vwifi_ap_bridge[{{STATION_ID}}] could not acquire'
                      f' {{LOCK_PATH}} within {{LOCK_TIMEOUT_S}}s\\n'
                  )
                  sys.stderr.flush()
                  return 1

              tun_fd = os.open('/dev/net/tun', os.O_RDWR | os.O_NONBLOCK)
              try:
                  ifr = struct.pack(
                      '16sH', TAP_IFACE.encode('ascii'), IFF_TAP | IFF_NO_PI
                  )
                  fcntl.ioctl(tun_fd, TUNSETIFF, ifr)
                  _attach_tap_to_bridge()
                  sid_bytes = STATION_ID.encode('utf-8')
                  hello = struct.pack('!H', len(sid_bytes)) + sid_bytes
                  while not _stop_requested:
                      try:
                          _run_bridge_session(tun_fd, hello)
                      except Exception as exc:
                          if _stop_requested:
                              break
                          sys.stderr.write(
                              f'vwifi_ap_bridge[{{STATION_ID}}] error:'
                              f' {{exc}}\\n'
                          )
                          sys.stderr.flush()
                          time.sleep(0.5)
              finally:
                  _detach_tap_from_bridge()
                  with contextlib.suppress(OSError):
                      os.close(tun_fd)
          return 0


      if __name__ == '__main__':
          sys.exit(main())
      """)


class VirtualApL2Bridge:
  """Bridges virtual_ap br0 (or an L2 stream) to VirtualWiFiServer data_port.

  Attributes:
    vwifi_host: Hostname or IP where VirtualWiFiServer listens.
    control_port: VirtualWiFiServer JSON control port (0 skips control RPC).
    data_port: VirtualWiFiServer L2 data port.
    station_id: Station identifier registered with `is_ap_bridge=True`.
    ap_id: Optional AP identifier bound via `register_station(..., ap_id=...)`.
    mac_addr: Optional explicit MAC address for the bridge station.
    ap_container: Docker container name for `virtual_ap`, or None for stream
      mode.
    tap_iface: TAP interface created inside `ap_container` and added to
      `bridge_iface`.
    bridge_iface: Linux bridge interface inside `ap_container` (`br0`).
    docker_host: Host IP reachable from inside `ap_container` (defaults to
      `vwifi_host`).
    agent_script_path: In-container path for the generated Python relay script.
      Must share a private (non-/tmp) directory with `agent_log_path`; that
      directory is created root-owned with mode 0700 and also holds the lock.
    agent_log_path: In-container path for the relay script stdout/stderr log.
    agent_runtime_dir: Private in-container directory derived from the paths.
    received_frames: Frames received from `data_port` in stream mode (excluding
      EAPOL).
  """

  def __init__(
      self,
      *,
      vwifi_host: str = '127.0.0.1',
      control_port: int = 0,
      data_port: int = 0,
      station_id: str = DEFAULT_AP_BRIDGE_STATION_ID,
      ap_id: Optional[str] = None,
      mac_addr: Optional[str] = None,
      ap_container: Optional[str] = None,
      tap_iface: str = DEFAULT_AP_TAP_IFACE,
      bridge_iface: str = DEFAULT_AP_BRIDGE_IFACE,
      docker_host: Optional[str] = None,
      container_cli: Optional[str] = None,
      agent_script_path: str = DEFAULT_AP_AGENT_SCRIPT_PATH,
      agent_log_path: str = DEFAULT_AP_AGENT_LOG_PATH,
      run_fn: Optional[Callable[..., subprocess.CompletedProcess[str]]] = None,
      on_frame: Optional[Callable[[bytes], None]] = None,
  ):
    self.vwifi_host = str(vwifi_host).strip() or '127.0.0.1'
    self.control_port = int(control_port)
    self.data_port = int(data_port)
    self.station_id = _validate_station_id(station_id)
    cleaned_ap_id = str(ap_id).strip() if ap_id is not None else ''
    self.ap_id: Optional[str] = cleaned_ap_id or None
    self.mac_addr = str(mac_addr).strip() if mac_addr else None
    self.ap_container = (
        _validate_container_name(ap_container) if ap_container else None
    )
    self.tap_iface = _validate_iface(tap_iface, 'tap_iface')
    self.bridge_iface = _validate_iface(bridge_iface, 'bridge_iface')
    self.docker_host = (
        str(docker_host).strip() if docker_host else self.vwifi_host
    )
    self.container_cli = _resolve_container_cli(container_cli)
    self.agent_script_path = _validate_abs_path(
        agent_script_path, 'agent_script_path'
    )
    self.agent_log_path = _validate_abs_path(agent_log_path, 'agent_log_path')
    self.agent_runtime_dir = _agent_runtime_dir(
        self.agent_script_path, self.agent_log_path
    )
    self._run_fn = run_fn or _default_run
    self._on_frame = on_frame

    self._lock = threading.RLock()
    self._tx_lock = threading.Lock()
    self._running = False
    self._data_sock: Optional[socket.socket] = None
    self._rx_thread: Optional[threading.Thread] = None
    self._rx_queue: 'queue.Queue[bytes]' = queue.Queue(
        maxsize=MAX_RX_QUEUE_SIZE
    )
    self.received_frames: 'collections.deque[bytes]' = collections.deque(
        maxlen=MAX_RECEIVED_FRAMES
    )

  def _control_rpc(self, payload: Dict[str, Any]) -> Dict[str, Any]:
    rpc_host = '127.0.0.1' if self.vwifi_host == '0.0.0.0' else self.vwifi_host
    with socket.create_connection(
        (rpc_host, self.control_port), timeout=3.0
    ) as sock:
      sock.sendall((json.dumps(payload) + '\n').encode('utf-8'))
      with sock.makefile('r', encoding='utf-8') as reader:
        resp_line = reader.readline()
      if not resp_line:
        raise RuntimeError('VirtualWiFiServer control socket returned EOF.')
      return json.loads(resp_line)

  def register_bridge_station(self) -> BridgeStationRegistration:
    """Registers `self.station_id` with `is_ap_bridge=True` via control RPC."""
    req: Dict[str, Any] = {
        'cmd': 'register_station',
        'station_id': self.station_id,
        'is_ap_bridge': True,
    }
    if self.mac_addr:
      req['mac_addr'] = self.mac_addr
    if self.ap_id:
      req['ap_id'] = self.ap_id
    resp = self._control_rpc(req)
    if not resp.get('ok'):
      raise RuntimeError(
          f'Failed to register AP bridge station {self.station_id!r}: {resp!r}'
      )
    station_info = resp.get('station') or {}
    return BridgeStationRegistration(
        station_id=str(station_info.get('station_id', self.station_id)),
        mac_addr=str(station_info.get('mac_addr', self.mac_addr or '')),
        state=str(station_info.get('state', '')),
        is_ap_bridge=bool(station_info.get('is_ap_bridge', True)),
        ap_id=str(station_info.get('associated_ap_id', self.ap_id or '')),
    )

  def _docker_exec(
      self,
      shell_cmd: str,
      *,
      input_bytes: Optional[bytes] = None,
      detach: bool = False,
  ) -> subprocess.CompletedProcess[str]:
    assert self.ap_container is not None
    cmd: List[str] = [self.container_cli, 'exec']
    if detach:
      cmd.append('-d')
    elif input_bytes is not None:
      cmd.append('-i')
    cmd.extend([self.ap_container, 'sh', '-c', shell_cmd])
    if input_bytes is None:
      return self._run_fn(cmd, timeout=15.0)
    return self._run_fn(cmd, input_bytes=input_bytes, timeout=15.0)

  def _start_container_tap_agent(self) -> None:
    script = _build_container_br0_tap_agent_script(
        vwifi_host=self.docker_host,
        data_port=self.data_port,
        station_id=self.station_id,
        tap_iface=self.tap_iface,
        bridge_iface=self.bridge_iface,
        lock_dir=self.agent_runtime_dir,
    )
    quoted_script = shlex.quote(self.agent_script_path)
    quoted_tmp_script = shlex.quote(self.agent_script_path + '.tmp')
    quoted_log = shlex.quote(self.agent_log_path)
    quoted_dir = shlex.quote(self.agent_runtime_dir)
    pkill_pattern = shlex.quote(
        _pkill_exact_script_pattern(self.agent_script_path)
    )
    prep_res = self._docker_exec(
        '([ -c /dev/net/tun ] || (mkdir -p /dev/net &&'
        ' mknod /dev/net/tun c 10 200)) && '
        '([ -r /dev/net/tun ] && [ -w /dev/net/tun ] ||'
        ' chmod 666 /dev/net/tun) && '
        'umask 077 && '
        f'(install -d -m 0700 {quoted_dir} 2>/dev/null ||'
        f' mkdir -p {quoted_dir}) && '
        f'[ -d {quoted_dir} ] && [ ! -L {quoted_dir} ] && '
        f'chmod 0700 {quoted_dir} && '
        f'{{ {_kill_agent_and_wait_shell(pkill_pattern)}; }}'
    )
    if prep_res.returncode != 0:
      raise RuntimeError(
          f'Failed preparing /dev/net/tun, {self.agent_runtime_dir}, or '
          f'stopping the previous AP bridge agent in {self.ap_container}: '
          f'{prep_res.stderr or prep_res.stdout}'
      )
    # Write to a temp file in the private directory and rename it into place
    # so the agent never runs a partially written or swapped script.
    write_res = self._docker_exec(
        f'umask 077 && cat > {quoted_tmp_script} && '
        f'chmod 0600 {quoted_tmp_script} && '
        f'mv -f {quoted_tmp_script} {quoted_script} || '
        f'{{ rm -f {quoted_tmp_script}; exit 1; }}',
        input_bytes=script.encode('utf-8'),
    )
    if write_res.returncode != 0:
      raise RuntimeError(
          f'Failed writing {self.agent_script_path} in {self.ap_container}: '
          f'{write_res.stderr or write_res.stdout}'
      )
    launch_res = self._docker_exec(
        f'umask 077 && exec python3 {quoted_script} > {quoted_log} 2>&1',
        detach=True,
    )
    if launch_res.returncode != 0:
      raise RuntimeError(
          f'Failed launching AP bridge agent in {self.ap_container}: '
          f'{launch_res.stderr or launch_res.stdout}'
      )

  def _stream_reader_loop(self, sock: socket.socket) -> None:
    try:
      while self._running:
        hdr = _recv_exact(sock, 2)
        if not hdr:
          break
        flen = struct.unpack('!H', hdr)[0]
        if flen == 0:
          continue
        frame = _recv_exact(sock, flen)
        if not frame:
          break
        if len(frame) < 14 or is_eapol_frame(frame):
          continue
        with self._lock:
          self.received_frames.append(frame)
        try:
          self._rx_queue.put_nowait(frame)
        except queue.Full:
          with contextlib.suppress(queue.Empty):
            self._rx_queue.get_nowait()
          with contextlib.suppress(queue.Full):
            self._rx_queue.put_nowait(frame)
        if self._on_frame is not None:
          try:
            self._on_frame(frame)
          except Exception as exc:  # pylint: disable=broad-exception-caught
            logger.debug('AP bridge on_frame callback failed: %s', exc)
    except OSError as exc:
      logger.debug('AP bridge stream reader ended: %s', exc)

  def start(self) -> None:
    """Registers the AP bridge station and starts TAP or stream forwarding."""
    with self._lock:
      if self._running:
        return
      if self.data_port < 1 or self.data_port > 65535:
        raise ValueError(
            f'data_port must be in [1, 65535], got {self.data_port}'
        )
      if self.control_port > 0:
        self.register_bridge_station()
      self._running = True
      try:
        if self.ap_container is not None:
          self._start_container_tap_agent()
        else:
          conn_host = (
              '127.0.0.1' if self.vwifi_host == '0.0.0.0' else self.vwifi_host
          )
          sock = socket.create_connection(
              (conn_host, self.data_port), timeout=3.0
          )
          self._data_sock = sock
          sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
          sid_bytes = self.station_id.encode('utf-8')
          sock.sendall(struct.pack('!H', len(sid_bytes)) + sid_bytes)
          sock.settimeout(None)
          self._rx_thread = threading.Thread(
              target=self._stream_reader_loop,
              args=(sock,),
              name=f'vwifi-ap-bridge-{self.station_id}',
              daemon=True,
          )
          self._rx_thread.start()
      except BaseException:
        self._running = False
        self._rx_thread = None
        if self._data_sock is not None:
          with contextlib.suppress(OSError):
            self._data_sock.close()
          self._data_sock = None
        raise

  def send_raw_frame(self, frame: bytes) -> bool:
    """Sends a raw L2 Ethernet frame from the AP bridge stream to data_port."""
    if len(frame) < 14 or len(frame) > 65535:
      return False
    with self._lock:
      sock = self._data_sock
    if sock is None:
      raise RuntimeError('VirtualApL2Bridge stream socket is not connected.')
    with self._tx_lock:
      sock.sendall(struct.pack('!H', len(frame)) + frame)
    return True

  def send_frame(self, frame: bytes) -> bool:
    """Sends a non-EAPOL L2 Ethernet frame from the AP bridge stream."""
    if is_eapol_frame(frame):
      return False
    return self.send_raw_frame(frame)

  def recv_frame(self, timeout: float = 1.0) -> Optional[bytes]:
    """Waits up to `timeout` seconds for the next non-EAPOL frame."""
    try:
      return self._rx_queue.get(timeout=timeout)
    except queue.Empty:
      return None

  def stop(self) -> None:
    """Stops the AP bridge and cleanly detaches/removes container vwifi_tap0."""
    with self._lock:
      was_running = self._running
      self._running = False
      sock = self._data_sock
      self._data_sock = None
      rx_thread = self._rx_thread
      self._rx_thread = None

    if sock is not None:
      with contextlib.suppress(OSError):
        sock.shutdown(socket.SHUT_RDWR)
      with contextlib.suppress(OSError):
        sock.close()
    if (
        rx_thread is not None
        and rx_thread.ident is not None
        and rx_thread is not threading.current_thread()
    ):
      rx_thread.join(timeout=1.5)

    if was_running and self.ap_container is not None:
      pkill_pattern = shlex.quote(
          _pkill_exact_script_pattern(self.agent_script_path)
      )
      quoted_tap = shlex.quote(self.tap_iface)
      quoted_br = shlex.quote(self.bridge_iface)
      # Wait for the agent to exit (it detaches the TAP itself) before the
      # fallback detach below so the two never interleave.
      cleanup_cmd = (
          f'{{ {_kill_agent_and_wait_shell(pkill_pattern)}; }} || true; '
          f'ip link set dev {quoted_tap} nomaster 2>/dev/null || '
          f'brctl delif {quoted_br} {quoted_tap} 2>/dev/null || true; '
          f'ip link set dev {quoted_tap} down 2>/dev/null || true; '
          f'ip tuntap del dev {quoted_tap} mode tap 2>/dev/null || true'
      )
      try:
        self._docker_exec(cleanup_cmd)
      except Exception as exc:  # pylint: disable=broad-exception-caught
        logger.debug('AP bridge container cleanup failed: %s', exc)


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
  """Parses CLI arguments for standalone VirtualApL2Bridge execution."""
  parser = argparse.ArgumentParser(
      description=(
          'Bridge a virtual_ap br0 TAP interface to VirtualWiFiServer'
          ' data_port.'
      )
  )
  parser.add_argument('--vwifi-host', default='127.0.0.1')
  parser.add_argument('--control-port', type=int, default=0)
  parser.add_argument('--data-port', type=int, required=True)
  parser.add_argument('--station-id', default=DEFAULT_AP_BRIDGE_STATION_ID)
  parser.add_argument('--ap-id', default='')
  parser.add_argument('--ap-container', default='')
  parser.add_argument('--docker-host', default='')
  parser.add_argument('--container-cli', default='')
  parser.add_argument('--tap-iface', default=DEFAULT_AP_TAP_IFACE)
  parser.add_argument('--bridge-iface', default=DEFAULT_AP_BRIDGE_IFACE)
  return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
  """Standalone entrypoint for `python3 -m cirque.virtual_wifi.ap_bridge`."""
  args = parse_args(argv)
  bridge = VirtualApL2Bridge(
      vwifi_host=args.vwifi_host,
      control_port=args.control_port,
      data_port=args.data_port,
      station_id=args.station_id,
      ap_id=args.ap_id.strip() or None,
      ap_container=args.ap_container.strip() or None,
      docker_host=args.docker_host.strip() or None,
      container_cli=args.container_cli.strip() or None,
      tap_iface=args.tap_iface,
      bridge_iface=args.bridge_iface,
  )
  stop_event = threading.Event()

  def _handle_signal(_signum, _frame):
    stop_event.set()

  prev_sigint = signal.getsignal(signal.SIGINT)
  prev_sigterm = signal.getsignal(signal.SIGTERM)
  signal.signal(signal.SIGINT, _handle_signal)
  signal.signal(signal.SIGTERM, _handle_signal)
  try:
    bridge.start()
    while not stop_event.is_set():
      stop_event.wait(0.25)
    return 0
  finally:
    signal.signal(signal.SIGINT, prev_sigint)
    signal.signal(signal.SIGTERM, prev_sigterm)
    bridge.stop()


if __name__ == '__main__':
  sys.exit(main())
