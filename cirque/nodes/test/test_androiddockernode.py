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
"""Unit tests for AndroidDockerNode and Android emulator data plane."""

import logging
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from cirque.capabilities.pcapcapability import DLT_EN10MB, PcapWriter
from cirque.common.isolated_runtime_dirs import isolate_virtual_runtime_dirs
from cirque.home.virtual_home_topology import (
    VirtualHomeApSpec,
    VirtualHomeNodeSpec,
    VirtualHomeTopology,
)
from cirque.nodes.androiddockernode import (
    ADB_QUICK_TIMEOUT_SEC,
    AndroidDockerNode,
    BT_TCP_RELAY_LAUNCHES,
)
from cirque.pcap.summarize_pcap import summarize_pcap

_REPO_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), '..', '..', '..')
)
_VALIDATE_SCRIPT = os.path.join(
    _REPO_ROOT, 'examples', 'validate_virtual_android_home.sh'
)


def setUpModule():
  unittest.addModuleCleanup(isolate_virtual_runtime_dirs())


class TestAndroidDockerNode(unittest.TestCase):
  """Unit tests for AndroidDockerNode."""

  def set_up(self):
    self.mock_client = MagicMock()
    self.mock_container = MagicMock()
    self.mock_container.exec_run.return_value = SimpleNamespace(
        exit_code=0, output=b'ok\n'
    )
    self.mock_client.containers.run.return_value = self.mock_container

  setUp = set_up

  def test_init_defaults_and_runtime_mode(self):
    with patch('os.path.exists', return_value=True):
      node = AndroidDockerNode(self.mock_client)
      self.assertEqual(node.runtime_mode, 'kvm_emulator')
      self.assertEqual(node.image_name, 'cirque-device-base:latest')
      self.assertEqual(node.tap_interface, 'cirque_tap0')
      self.assertTrue(node.is_tap_station)
      self.assertEqual(
          node.radio_feature_flags,
          '-feature -BluetoothEmulation -feature -WiFiPacketStream',
      )
      self.assertEqual(
          node.get_bluetooth_hci_socket_path(),
          '/dev/virtual_bt/hci_bridge.sock',
      )
      self.assertIn('/dev/kvm:/dev/kvm:rwm', node.devices)
      self.assertIn('/dev/net/tun:/dev/net/tun:rwm', node.devices)

  def test_run_with_emulator_volume_mounts(self):
    with (
        patch('os.path.exists', return_value=True),
        patch('os.path.isdir', return_value=True),
    ):
      node = AndroidDockerNode(
          self.mock_client,
          sdk_path='/fake/sdk',
          avd_path='/fake/avd',
          preferred_mode='kvm_emulator',
      )
      node.run()
      self.mock_client.containers.run.assert_called_once()
      call_kwargs = self.mock_client.containers.run.call_args[1]
      self.assertFalse(call_kwargs.get('privileged', False))
      self.assertIn('NET_ADMIN', call_kwargs.get('cap_add', []))
      self.assertIn('NET_RAW', call_kwargs.get('cap_add', []))
      self.assertNotIn('SYS_TIME', call_kwargs.get('cap_add', []))
      volumes = call_kwargs.get('volumes', [])
      self.assertIn('/fake/sdk:/opt/android/sdk:ro', volumes)
      self.assertIn('/fake/avd:/opt/android/avd_template:ro', volumes)
      self.assertNotIn('/fake/avd:/root/.android/avd:rw', volumes)
      self.assertNotIn('/fake/avd:/fake/avd:rw', volumes)

  def test_prepare_local_avd_materializes_isolated_avd(self):
    with tempfile.TemporaryDirectory() as tmpdir:
      template_dir = os.path.join(tmpdir, 'template')
      local_dir = os.path.join(tmpdir, 'local')
      avd_name = "Pixel 6'API_34"
      src_avd = os.path.join(template_dir, f'{avd_name}.avd')
      os.makedirs(src_avd)

      for fname, content in (
          ('system.img', b'sys'),
          ('userdata-qemu.img.qcow2', b'qcow2'),
          ('config.ini', b'avd.ini.displayname=Pixel\n'),
          ('hardware-qemu.ini.lock', b'stale'),
          ('multiinstance.lock', b'stale'),
          ('extra.lock123', b'stale'),
      ):
        with open(os.path.join(src_avd, fname), 'wb') as fp:
          fp.write(content)

      snapshots_dir = os.path.join(src_avd, 'snapshots', 'default_boot')
      os.makedirs(snapshots_dir)
      with open(os.path.join(snapshots_dir, 'ram.bin'), 'wb') as fp:
        fp.write(b'snapshot-ram')

      src_ini = os.path.join(template_dir, f'{avd_name}.ini')
      with open(src_ini, 'w', encoding='utf-8') as fp:
        fp.write(
            'avd.ini.encoding=UTF-8\n'
            f'path=/host/home/.android/avd/{avd_name}.avd\n'
            f'path.rel=avd/{avd_name}.avd\n'
            'target=android-34\n'
        )

      node = AndroidDockerNode(self.mock_client, avd_name=avd_name)
      node.container = self.mock_container

      captured = []

      def record_cmd(cmd, **kwargs):
        del kwargs
        captured.append(cmd)
        return SimpleNamespace(exit_code=0, output=b'')

      self.mock_container.exec_run = record_cmd
      node._prepare_local_avd(template_dir=template_dir, local_dir=local_dir)
      node.container = None

      self.assertEqual(len(captured), 1)
      proc = subprocess.run(
          shlex.split(captured[0]), capture_output=True, check=False
      )
      self.assertEqual(
          proc.returncode, 0, proc.stderr.decode('utf-8', 'replace')
      )
      dst_avd = os.path.join(local_dir, f'{avd_name}.avd')
      dst_ini = os.path.join(local_dir, f'{avd_name}.ini')

      for img in ('system.img', 'userdata-qemu.img.qcow2'):
        dst_img = os.path.join(dst_avd, img)
        self.assertTrue(os.path.islink(dst_img), f'{img} should be symlinked')
        self.assertEqual(os.readlink(dst_img), os.path.join(src_avd, img))

      dst_cfg = os.path.join(dst_avd, 'config.ini')
      self.assertTrue(os.path.isfile(dst_cfg))
      self.assertFalse(os.path.islink(dst_cfg))
      with open(dst_cfg, 'rb') as fp:
        self.assertEqual(fp.read(), b'avd.ini.displayname=Pixel\n')

      for skipped in (
          'hardware-qemu.ini.lock',
          'multiinstance.lock',
          'extra.lock123',
          'snapshots',
      ):
        self.assertFalse(
            os.path.exists(os.path.join(dst_avd, skipped)),
            f'Entry {skipped} must not be copied',
        )

      with open(dst_ini, 'r', encoding='utf-8') as fp:
        ini_text = fp.read()
      self.assertIn(f'path={dst_avd}\n', ini_text)
      self.assertIn(f'path.rel=avd/{avd_name}.avd\n', ini_text)
      self.assertIn('target=android-34\n', ini_text)
      self.assertNotIn('/host/home/.android/avd', ini_text)

  def test_prepare_local_avd_logs_warning_on_nonzero_exit_code(self):
    node = AndroidDockerNode(self.mock_client, avd_name='Pixel_API_34')
    node.container = self.mock_container
    node.logger = MagicMock()
    self.mock_container.exec_run = MagicMock(
        return_value=SimpleNamespace(exit_code=1, output=b'cp: No space left')
    )

    node._prepare_local_avd(
        template_dir='/opt/android/avd_template',
        local_dir='/root/.android/avd',
    )
    node.container = None

    self.mock_container.exec_run.assert_called_once()
    cmd = self.mock_container.exec_run.call_args[0][0]
    self.assertIn('set -e;', cmd)
    node.logger.warning.assert_called_once()
    warn_args = node.logger.warning.call_args[0]
    self.assertIn('Pixel_API_34', warn_args)
    self.assertIn(1, warn_args)
    self.assertIn('cp: No space left', warn_args)

  def test_start_emulator_prepares_local_avd_before_cleaning_locks(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    call_order = []

    node.setup_tap_device = MagicMock(
        side_effect=lambda *a, **kw: call_order.append('setup_tap_device')
    )
    node._prepare_local_avd = MagicMock(
        side_effect=lambda *a, **kw: call_order.append('_prepare_local_avd')
    )
    node._clean_avd_locks_and_runtime = MagicMock(
        side_effect=lambda *a, **kw: call_order.append(
            '_clean_avd_locks_and_runtime'
        )
    )
    node._launch_emulator_process = MagicMock(
        side_effect=lambda *a, **kw: call_order.append(
            '_launch_emulator_process'
        )
    )
    node.wait_for_boot = MagicMock(return_value=True)

    self.assertTrue(node.start_emulator(timeout_sec=1.0))
    self.assertEqual(
        call_order,
        [
            'setup_tap_device',
            '_prepare_local_avd',
            '_clean_avd_locks_and_runtime',
            '_launch_emulator_process',
        ],
    )

  def test_setup_tap_device(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    node.setup_tap_device('cirque_tap0')
    self.mock_container.exec_run.assert_called()
    called_cmd = self.mock_container.exec_run.call_args[0][0]
    self.assertIn('ip tuntap add dev cirque_tap0 mode tap', called_cmd)
    self.assertIn('accept_ra=0', called_cmd)
    self.assertIn('autoconf=0', called_cmd)
    self.assertIn('router_solicitations=0', called_cmd)
    self.assertNotIn('disable_ipv6=1', called_cmd)
    self.assertNotIn('addr flush', called_cmd)

  def test_start_emulator_command_flags(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    executed_cmds = []

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      executed_cmds.append(cmd_str)
      if 'sys.boot_completed' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'1\n')
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    started = node.start_emulator(timeout_sec=1.0)
    self.assertTrue(started)

    emu_launch_cmd = next(c for c in executed_cmds if 'emulator -avd' in c)
    self.assertIn('-feature -BluetoothEmulation', emu_launch_cmd)
    self.assertIn('-feature -WiFiPacketStream', emu_launch_cmd)
    self.assertNotIn('-packet-streamer-endpoint', emu_launch_cmd)
    self.assertIn('-wifi-tap cirque_tap0', emu_launch_cmd)
    self.assertIn('-read-only', emu_launch_cmd)

  # Process line as printed by `ps -ef` inside a live emulator container.
  _EMULATOR_PS_LINE = (
      'root          74       1 99 06:32 ?        00:01:50 '
      '/opt/android/sdk/emulator/qemu/linux-x86_64/qemu-system-x86_64-headless'
      ' -avd Pixel_6_API_34 -no-window -no-audio -no-boot-anim'
      ' -gpu swiftshader_indirect -read-only -no-snapshot'
      ' -feature -BluetoothEmulation -feature -WiFiPacketStream'
      ' -wifi-tap cirque_tap0\n'
  )

  def _node_with_ps_output(self, ps_output: str) -> AndroidDockerNode:
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    def fake_exec(cmd, **kwargs):
      if 'ps -ef' in str(cmd):
        return SimpleNamespace(exit_code=0, output=ps_output.encode())
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    return node

  def test_describe_radio_path_from_running_emulator(self):
    ps_output = (
        'UID          PID    PPID  C STIME TTY          TIME CMD\n'
        'root           1       0  0 06:31 ?        00:00:00 /sbin/init\n'
        + self._EMULATOR_PS_LINE
    )
    node = self._node_with_ps_output(ps_output)
    path = node.describe_radio_path()
    self.assertTrue(path['emulator_running'])
    self.assertTrue(path['bt_builtin_emulation_disabled'])
    self.assertTrue(path['wifi_packet_stream_disabled'])
    self.assertTrue(path['wifi_tap_attached'])
    self.assertEqual(
        path['radio_feature_flags'],
        '-feature -BluetoothEmulation -feature -WiFiPacketStream',
    )
    self.assertEqual(path['wifi_tap'], 'cirque_tap0')

  def test_describe_radio_path_without_emulator(self):
    node = self._node_with_ps_output(
        'UID          PID    PPID  C STIME TTY          TIME CMD\n'
        'root           1       0  0 06:31 ?        00:00:00 /sbin/init\n'
    )
    path = node.describe_radio_path()
    self.assertFalse(path['emulator_running'])
    self.assertFalse(path['bt_builtin_emulation_disabled'])
    self.assertFalse(path['wifi_packet_stream_disabled'])
    self.assertFalse(path['wifi_tap_attached'])

  def test_describe_radio_path_rejects_unpinned_bluetooth_hal(self):
    unpinned = self._EMULATOR_PS_LINE.replace(
        ' -feature -BluetoothEmulation', ''
    )
    node = self._node_with_ps_output(unpinned)
    path = node.describe_radio_path()
    self.assertTrue(path['emulator_running'])
    self.assertFalse(path['bt_builtin_emulation_disabled'])
    self.assertTrue(path['wifi_tap_attached'])

  def test_describe_radio_path_without_container(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = None
    self.assertEqual(node.get_emulator_cmdline(), '')
    self.assertFalse(node.describe_radio_path()['emulator_running'])

  def test_topology_android_radio_path_reports_hci_delta(self):
    class _Controller:

      def __init__(self, tx: int, rx: int):
        self._tx = tx
        self._rx = rx

      def to_dict(self):
        return {'tx_packets': self._tx, 'rx_packets': self._rx}

    class _BtServer:

      def __init__(self, ctrl):
        self._ctrl = ctrl

      def get_controller(self, bind_id):
        return self._ctrl if bind_id == 'android_hci0' else None

    node = self._node_with_ps_output(self._EMULATOR_PS_LINE)
    server = _BtServer(_Controller(tx=10, rx=5))
    before = VirtualHomeTopology._android_hci_frame_count(
        server, 'android_hci0'
    )
    self.assertEqual(before, 15)
    server._ctrl = _Controller(tx=300, rx=250)
    path = VirtualHomeTopology._android_radio_path(node, server, before)
    self.assertTrue(path['bt_controller_bound'])
    self.assertEqual(path['android_hci_frames'], 535)
    self.assertTrue(path['bt_builtin_emulation_disabled'])
    self.assertTrue(path['wifi_tap_attached'])

    unbound = VirtualHomeTopology._android_radio_path(node, _BtServer(None), 0)
    self.assertFalse(unbound['bt_controller_bound'])
    self.assertEqual(unbound['android_hci_frames'], 0)

  def test_install_chiptool(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    with patch('os.path.exists', return_value=True):
      self.mock_container.exec_run.return_value = SimpleNamespace(
          exit_code=0, output=b'Success\n'
      )
      self.assertTrue(node.install_chiptool('/fake/CHIPTool.apk'))

  def test_start_pty_bridge_and_bluetooth_hal_restart(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    executed_cmds = []

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      executed_cmds.append(cmd_str)
      if 'readlink' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'/dev/pts/0\n')
      if 'pidof pty_bridge' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'123\n')
      if 'dumpsys bluetooth_manager' in cmd_str:
        return SimpleNamespace(
            exit_code=0,
            output=b'Bluetooth Status\n  enabled: true\n  state: ON\n',
        )
      if 'ps -ef' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'root 123 1 pty_bridge\n')
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    bt_patch_target = (
        'cirque.capabilities.bluetoothcapability.'
        'BlueToothCapability.get_or_start_virtual_server'
    )
    with patch(bt_patch_target) as mock_get_server:
      mock_server = mock_get_server.return_value
      mock_server.get_controller.return_value = MagicMock()
      self.assertTrue(node.start_pty_bridge(bt_port=23458, host_ip='10.0.2.2'))

    bridge_run = next(c for c in executed_cmds if '/dev/bluetooth0' in c)
    self.assertIn('/dev/bluetooth0 10.0.2.2 23458 android_hci0', bridge_run)

    restart_run = next(
        c for c in executed_cmds if 'android.hardware.bluetooth-service' in c
    )
    self.assertIn('killall bt_vhci_forwarder', restart_run)
    self.assertIn('cmd bluetooth_manager disable', restart_run)
    self.assertIn('cmd bluetooth_manager enable', restart_run)
    self.assertIn('svc bluetooth enable', restart_run)

    chmod_chcon = next(
        c for c in executed_cmds if 'chcon u:object_r:hci_attach_dev:s0' in c
    )
    self.assertIn('/dev/bluetooth0 /dev/pts/*', chmod_chcon)

  def test_start_pty_bridge_relaunches_when_first_launch_is_lost(self):
    """First launch is swallowed by the adbd restart; second one works."""
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    launches = []
    readlink_calls = []

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      if '/dev/bluetooth0 ' in cmd_str and 'pty_bridge.log 2>&1 &' in cmd_str:
        launches.append(cmd_str)
        return SimpleNamespace(exit_code=0, output=b'')
      if 'readlink' in cmd_str:
        readlink_calls.append(len(launches))
        if len(launches) >= 2:
          return SimpleNamespace(exit_code=0, output=b'/dev/pts/3\n')
        return SimpleNamespace(exit_code=0, output=b'/dev/vport7p2\n')
      if 'pidof pty_bridge' in cmd_str:
        if len(launches) >= 2:
          return SimpleNamespace(exit_code=0, output=b'2468\n')
        return SimpleNamespace(exit_code=1, output=b'')
      if 'dumpsys bluetooth_manager' in cmd_str:
        return SimpleNamespace(
            exit_code=0,
            output=b'Bluetooth Status\n  enabled: true\n  state: ON\n',
        )
      if 'pty_bridge.log' in cmd_str and 'cat ' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'')
      if 'adb shell id' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'uid=0(root)\n')
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    bt_patch_target = (
        'cirque.capabilities.bluetoothcapability.'
        'BlueToothCapability.get_or_start_virtual_server'
    )
    with (
        patch(bt_patch_target) as mock_get_server,
        patch('cirque.nodes.androiddockernode.time.sleep'),
    ):
      mock_get_server.return_value.get_controller.return_value = MagicMock()
      self.assertTrue(node.start_pty_bridge(bt_port=23458))

    self.assertEqual(len(launches), 2)
    # Attempt 1 polled the full window (20 readlinks) with no PTY; attempt
    # 2 saw the PTY on its first poll and re-verified liveness after HAL/BT.
    self.assertEqual(readlink_calls.count(1), 20)
    self.assertGreaterEqual(readlink_calls.count(2), 1)

  def test_start_pty_bridge_waits_for_root_before_launch(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    id_calls = []
    order = []

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      if 'adb shell id' in cmd_str:
        id_calls.append(cmd_str)
        order.append('id')
        uid = b'uid=2000(shell)\n' if len(id_calls) < 3 else b'uid=0(root)\n'
        return SimpleNamespace(exit_code=0, output=uid)
      if '/dev/bluetooth0 ' in cmd_str and 'pty_bridge.log 2>&1 &' in cmd_str:
        order.append('launch')
        return SimpleNamespace(exit_code=0, output=b'')
      if 'readlink' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'/dev/pts/0\n')
      if 'pidof pty_bridge' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'3141\n')
      if 'dumpsys bluetooth_manager' in cmd_str:
        return SimpleNamespace(
            exit_code=0,
            output=b'Bluetooth Status\n  enabled: true\n  state: ON\n',
        )
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    bt_patch_target = (
        'cirque.capabilities.bluetoothcapability.'
        'BlueToothCapability.get_or_start_virtual_server'
    )
    with (
        patch(bt_patch_target) as mock_get_server,
        patch('cirque.nodes.androiddockernode.time.sleep'),
    ):
      mock_get_server.return_value.get_controller.return_value = MagicMock()
      self.assertTrue(node.start_pty_bridge(bt_port=23458))

    self.assertEqual(len(id_calls), 3)
    self.assertEqual(order[:4], ['id', 'id', 'id', 'launch'])

  def test_start_pty_bridge_fails_after_three_lost_launches(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    launches = []

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      if '/dev/bluetooth0 ' in cmd_str and 'pty_bridge.log 2>&1 &' in cmd_str:
        launches.append(cmd_str)
        return SimpleNamespace(exit_code=0, output=b'')
      if 'readlink' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'/dev/vport7p2\n')
      if 'pidof pty_bridge' in cmd_str:
        if len(launches) >= 2:
          return SimpleNamespace(exit_code=0, output=b'2468\n')
        return SimpleNamespace(exit_code=1, output=b'')
      if 'dumpsys bluetooth_manager' in cmd_str:
        return SimpleNamespace(
            exit_code=0,
            output=b'Bluetooth Status\n  enabled: true\n  state: ON\n',
        )
      if 'pty_bridge.log' in cmd_str and 'cat ' in cmd_str:
        return SimpleNamespace(
            exit_code=0, output=b'connect: Connection refused\n'
        )
      if 'adb shell id' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'uid=0(root)\n')
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    with (
        patch('cirque.nodes.androiddockernode.time.sleep'),
        self.assertLogs(level='WARNING') as logs,
    ):
      self.assertFalse(node.start_pty_bridge(bt_port=23458))

    self.assertEqual(len(launches), 3)
    joined = '\n'.join(logs.output)
    self.assertIn('Connection refused', joined)
    self.assertIn('does not point to a PTY', joined)

  def _pty_bridge_bind_fixture(self, bound_after_launch: int):
    """Wires a node whose server binds android_hci0 only after N launches.

    Returns `(node, launches, hal_restarts, server)`. The fake server's
    get_controller() answers None until pty_bridge has been launched
    `bound_after_launch` times, which models a BIND line that was lost on
    the earlier connections.
    """
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    launches = []
    hal_restarts = []

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      if '/dev/bluetooth0 ' in cmd_str and 'pty_bridge.log 2>&1 &' in cmd_str:
        launches.append(cmd_str)
        return SimpleNamespace(exit_code=0, output=b'')
      if 'killall bt_vhci_forwarder' in cmd_str:
        hal_restarts.append(cmd_str)
        return SimpleNamespace(exit_code=0, output=b'')
      if 'readlink' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'/dev/pts/1\n')
      if 'pidof pty_bridge' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'4127\n')
      if 'dumpsys bluetooth_manager' in cmd_str:
        return SimpleNamespace(
            exit_code=0,
            output=b'Bluetooth Status\n  enabled: true\n  state: ON\n',
        )
      if 'pty_bridge.log' in cmd_str and 'cat ' in cmd_str:
        return SimpleNamespace(
            exit_code=0,
            output=(
                b'[pty_bridge] Connected to Cirque! '
                b'Sent: BIND android_hci0\n'
            ),
        )
      if cmd_str == 'ps -ef':
        return SimpleNamespace(
            exit_code=0,
            output=(
                b'root 1 0 0 22:04 ? 00:00:00 /sbin/init\n'
                b'root 806 0 0 22:04 ? 00:00:00 python3 '
                b'/dev/virtual_bt/bin/bt_tcp_to_unix_relay.py 23458 '
                b'/dev/virtual_bt/shared_hci.sock\n'
            ),
        )
      if cmd_str == 'ss -ltnp':
        return SimpleNamespace(
            exit_code=0,
            output=(
                b'LISTEN 0 16 127.0.0.1:23458 0.0.0.0:* '
                b'users:(("python3",pid=806,fd=3))\n'
            ),
        )
      if 'adb shell id' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'uid=0(root)\n')
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec

    class FakeServer:

      def get_controller(self, bind_id):
        if bind_id == 'android_hci0' and len(launches) >= bound_after_launch:
          return object()
        return None

      def list_controllers(self):
        ids = ['hci0', 'hci1', 'hci2']
        if len(launches) >= bound_after_launch:
          ids.append('android_hci0')
        return [{'controller_id': cid} for cid in ids]

    return node, launches, hal_restarts, FakeServer()

  def test_start_pty_bridge_relaunches_bridge_when_bind_is_missed(self):
    """A lost BIND line costs one bridge relaunch, not the whole test."""
    node, launches, hal_restarts, server = self._pty_bridge_bind_fixture(
        bound_after_launch=2
    )
    bt_patch_target = (
        'cirque.capabilities.bluetoothcapability.'
        'BlueToothCapability.get_or_start_virtual_server'
    )
    with (
        patch(bt_patch_target, return_value=server),
        patch('cirque.nodes.androiddockernode.time.sleep') as mock_sleep,
        self.assertLogs(level='WARNING') as logs,
    ):
      self.assertTrue(node.start_pty_bridge(bt_port=23458))

    self.assertEqual(len(launches), 2)
    self.assertEqual(len(hal_restarts), 2)
    joined = '\n'.join(logs.output)
    self.assertIn(
        'does not have controller android_hci0 bound (pty_bridge round 1 of '
        '2, relaunching the bridge)',
        joined,
    )
    # The diagnostics name both ends of the HCI path.
    self.assertIn("bound controllers: ['hci0', 'hci1', 'hci2']", joined)
    self.assertIn('pty_bridge target: 10.0.2.2:23458', joined)
    self.assertIn('Sent: BIND android_hci0', joined)
    self.assertIn('bt_tcp_to_unix_relay.py 23458', joined)
    self.assertIn('127.0.0.1:23458', joined)
    self.assertNotIn('ERROR', joined)
    # Round 1 polled the full bind window before giving up on it.
    bind_polls = [
        c for c in mock_sleep.call_args_list if c.args == (0.5,)
    ]
    self.assertGreaterEqual(len(bind_polls), 19)

  def test_start_pty_bridge_fails_when_controller_never_binds(self):
    node, launches, hal_restarts, server = self._pty_bridge_bind_fixture(
        bound_after_launch=99
    )
    bt_patch_target = (
        'cirque.capabilities.bluetoothcapability.'
        'BlueToothCapability.get_or_start_virtual_server'
    )
    with (
        patch(bt_patch_target, return_value=server),
        patch('cirque.nodes.androiddockernode.time.sleep'),
        self.assertLogs(level='WARNING') as logs,
    ):
      self.assertFalse(node.start_pty_bridge(bt_port=23458))

    self.assertEqual(len(launches), 2)
    self.assertEqual(len(hal_restarts), 2)
    errors = [line for line in logs.output if line.startswith('ERROR')]
    self.assertEqual(len(errors), 1)
    self.assertIn(
        'does not have controller android_hci0 bound (pty_bridge round 2 of '
        '2)',
        errors[0],
    )
    self.assertIn('guest pidof pty_bridge: 4127', errors[0])
    self.assertIn('guest /dev/bluetooth0 -> /dev/pts/1', errors[0])

  def test_start_pty_bridge_relaunches_when_bridge_exits_after_hal_restart(
      self,
  ):
    """If pty_bridge dies during HAL restart, start_pty_bridge relaunches it."""
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    launches = []

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      if '/dev/bluetooth0 ' in cmd_str and 'pty_bridge.log 2>&1 &' in cmd_str:
        launches.append(cmd_str)
        return SimpleNamespace(exit_code=0, output=b'')
      if 'readlink' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'/dev/pts/2\n')
      if 'pidof pty_bridge' in cmd_str:
        # Round 1 dies after HAL restart; round 2 stays alive.
        if len(launches) >= 2:
          return SimpleNamespace(exit_code=0, output=b'5150\n')
        return SimpleNamespace(exit_code=1, output=b'')
      if 'dumpsys bluetooth_manager' in cmd_str:
        return SimpleNamespace(
            exit_code=0,
            output=b'Bluetooth Status\n  enabled: true\n  state: ON\n',
        )
      if 'adb shell id' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'uid=0(root)\n')
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    bt_patch_target = (
        'cirque.capabilities.bluetoothcapability.'
        'BlueToothCapability.get_or_start_virtual_server'
    )
    with (
        patch(bt_patch_target) as mock_get_server,
        patch('cirque.nodes.androiddockernode.time.sleep'),
        self.assertLogs(level='WARNING') as logs,
    ):
      mock_get_server.return_value.get_controller.return_value = MagicMock()
      self.assertTrue(node.start_pty_bridge(bt_port=23458))

    self.assertEqual(len(launches), 2)
    self.assertIn(
        'pty_bridge exited during Bluetooth HAL restart',
        '\n'.join(logs.output),
    )

  def test_start_pty_bridge_verifies_bluetooth_state_on_and_archives_on_fail(
      self,
  ):
    """Bluetooth never reaching STATE_ON fails and archives diagnostics."""
    import tempfile

    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    launches = []
    cmds = []

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      cmds.append(cmd_str)
      if '/dev/bluetooth0 ' in cmd_str and 'pty_bridge.log 2>&1 &' in cmd_str:
        launches.append(cmd_str)
        return SimpleNamespace(exit_code=0, output=b'')
      if 'readlink' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'/dev/pts/4\n')
      if 'pidof pty_bridge' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'6262\n')
      if 'dumpsys bluetooth_manager' in cmd_str:
        return SimpleNamespace(
            exit_code=0,
            output=b'Bluetooth Status\n  enabled: false\n  state: OFF\n',
        )
      if 'pty_bridge.log' in cmd_str and 'cat ' in cmd_str:
        return SimpleNamespace(
            exit_code=0, output=b'[pty_bridge] Forwarding loop\n'
        )
      if 'adb shell id' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'uid=0(root)\n')
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    bt_patch_target = (
        'cirque.capabilities.bluetoothcapability.'
        'BlueToothCapability.get_or_start_virtual_server'
    )
    with tempfile.TemporaryDirectory() as log_dir:
      with (
          patch.dict(os.environ, {'DEVICE_LOG_DIR': log_dir}),
          patch(bt_patch_target) as mock_get_server,
          patch('cirque.nodes.androiddockernode.time.sleep'),
          self.assertLogs(level='WARNING') as logs,
      ):
        mock_get_server.return_value.get_controller.return_value = MagicMock()
        self.assertFalse(node.start_pty_bridge(bt_port=23458))

      self.assertEqual(len(launches), 2)
      self.assertIn(
          'Bluetooth did not reach STATE_ON with live pty_bridge',
          '\n'.join(logs.output),
      )
      files = sorted(os.listdir(log_dir))
      pty_logs = [f for f in files if f.endswith('-pty_bridge.log')]
      bt_logs = [f for f in files if f.endswith('-bluetooth_manager.log')]
      self.assertEqual(len(pty_logs), 1)
      self.assertEqual(len(bt_logs), 1)
      pty_path = os.path.join(log_dir, pty_logs[0])
      bt_path = os.path.join(log_dir, bt_logs[0])
      self.assertEqual(os.stat(pty_path).st_mode & 0o777, 0o644)
      self.assertEqual(os.stat(bt_path).st_mode & 0o777, 0o644)
      with open(pty_path, 'r', encoding='utf-8') as fp:
        self.assertIn('[pty_bridge] Forwarding loop', fp.read())
      with open(bt_path, 'r', encoding='utf-8') as fp:
        self.assertIn('state: OFF', fp.read())
      self.assertIn('timeout 10 adb shell pidof pty_bridge', cmds)
      self.assertIn('timeout 10 adb shell readlink /dev/bluetooth0', cmds)
      self.assertIn(
          'timeout 15 adb shell dumpsys bluetooth_manager 2>/dev/null', cmds
      )
      self.assertIn(
          'timeout 10 adb shell cat /data/local/tmp/pty_bridge.log 2>/dev/null',
          cmds,
      )

  def test_ensure_pty_bridge_healthy_restarts_after_wifi_setup_exit(self):
    """Post-WiFi health check restarts pty_bridge if it exited during Wi-Fi."""
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      if 'pidof pty_bridge' in cmd_str:
        return SimpleNamespace(exit_code=1, output=b'')
      if 'readlink' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'')
      if 'dumpsys bluetooth_manager' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'  state: OFF\n')
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    node.start_emulator = MagicMock(return_value=True)
    node.install_chiptool = MagicMock(return_value=True)
    node.setup_guest_wifi = MagicMock(return_value='10.0.1.5')
    node.ensure_wifi_network_registered = MagicMock(return_value=True)
    # Initial start_pty_bridge succeeds; post-WiFi retry #1 succeeds.
    node.start_pty_bridge = MagicMock(side_effect=[True, True])

    bt_patch_target = (
        'cirque.capabilities.bluetoothcapability.'
        'BlueToothCapability.get_or_start_virtual_server'
    )
    with patch(bt_patch_target, return_value=None):
      res = node.run_android_emulator(timeout_sec=10.0, bt_port=23458)

    self.assertEqual(res.get('status'), 'success')
    self.assertEqual(node.start_pty_bridge.call_count, 2)

  def test_stop_archives_bluetooth_diagnostics_before_killing_emulator(self):
    """stop() archives pty_bridge.log and dumpsys bluetooth_manager first."""
    import tempfile

    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    cmd_order = []

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      cmd_order.append(cmd_str)
      if 'pty_bridge.log' in cmd_str:
        return SimpleNamespace(
            exit_code=0, output=b'[pty_bridge] Stats: PTY->TCP: 42\n'
        )
      if 'dumpsys bluetooth_manager' in cmd_str:
        return SimpleNamespace(
            exit_code=0,
            output=b'Bluetooth Status\n  enabled: true\n  state: ON\n',
        )
      return SimpleNamespace(exit_code=0, output=b'')

    self.mock_container.exec_run = fake_exec
    with tempfile.TemporaryDirectory() as log_dir:
      with (
          patch.dict(os.environ, {'DEVICE_LOG_DIR': log_dir}),
          patch('cirque.nodes.dockernode.DockerNode.stop'),
      ):
        node.stop()

      files = sorted(os.listdir(log_dir))
      pty_logs = [f for f in files if f.endswith('-teardown-pty_bridge.log')]
      bt_logs = [
          f for f in files if f.endswith('-teardown-bluetooth_manager.log')
      ]
      self.assertEqual(len(pty_logs), 1)
      self.assertEqual(len(bt_logs), 1)
      self.assertEqual(
          os.stat(os.path.join(log_dir, pty_logs[0])).st_mode & 0o777, 0o644
      )
      self.assertEqual(
          os.stat(os.path.join(log_dir, bt_logs[0])).st_mode & 0o777, 0o644
      )

    pty_idx = next(i for i, c in enumerate(cmd_order) if 'pty_bridge.log' in c)
    kill_idx = next(i for i, c in enumerate(cmd_order) if 'adb emu kill' in c)
    self.assertLess(pty_idx, kill_idx)
    self.assertIn(
        'timeout 10 adb shell cat /data/local/tmp/pty_bridge.log 2>/dev/null',
        cmd_order,
    )
    self.assertIn(
        'timeout 15 adb shell dumpsys bluetooth_manager 2>/dev/null',
        cmd_order,
    )

  def test_is_bluetooth_state_on_ignores_historical_state_on_when_off(self):
    """Anchored state check ignores historical STATE_ON lines when OFF."""
    dumpsys_off_with_history = (
        'Bluetooth Status\n'
        '  enabled: false\n'
        '  state: OFF\n'
        'BluetoothManagerService history:\n'
        '  04-14 12:00:01.000 state changed STATE_TURNING_ON -> STATE_ON\n'
        '  04-14 12:00:05.000 state changed STATE_ON -> STATE_OFF\n'
    )
    self.assertFalse(
        AndroidDockerNode._is_bluetooth_state_on(dumpsys_off_with_history)
    )
    self.assertTrue(
        AndroidDockerNode._is_bluetooth_state_on(
            'Bluetooth Status\n  enabled: true\n  state: ON\n'
        )
    )
    self.assertTrue(
        AndroidDockerNode._is_bluetooth_state_on(
            'Bluetooth Status\n  enabled: true\n  state: STATE_ON\n'
        )
    )
    self.assertFalse(AndroidDockerNode._is_bluetooth_state_on(''))

  def test_ui_automator_helper_xml_fixture(self):
    from cirque.nodes.androiddockernode import UiAutomatorHelper

    xml_fixture = (
        "<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>\n"
        '<hierarchy rotation="0">\n'
        '  <node index="0" text="" resource-id="" '
        'class="android.widget.FrameLayout" '
        'package="com.google.chip.chiptool" bounds="[0,0][1080,2400]">\n'
        '    <node index="0" text="PROVISION CHIP DEVICE WITH WI-FI" '
        'resource-id="com.google.chip.chiptool:id/provisionWiFiCredentialsBtn" '
        'class="android.widget.Button" bounds="[21,443][694,569]" />\n'
        '    <node index="1" text="MANUAL CODE" '
        'resource-id="com.google.chip.chiptool:id/manualCodeBtn" '
        'class="android.widget.RadioButton" bounds="[849,2211][1080,2337]" />\n'
        '    <node index="2" text="" '
        'resource-id="com.google.chip.chiptool:id/manualCodeEditText" '
        'class="android.widget.EditText" bounds="[42,2211][849,2337]" />\n'
        '    <node index="3" text="" '
        'resource-id="com.google.chip.chiptool:id/ssidEd" '
        'class="android.widget.EditText" bounds="[42,596][1038,722]" />\n'
        '    <node index="4" text="" '
        'resource-id="com.google.chip.chiptool:id/pwdEd" '
        'class="android.widget.EditText" bounds="[42,806][1038,932]" />\n'
        '    <node index="5" text="SAVE NETWORK" '
        'resource-id="com.google.chip.chiptool:id/saveNetworkBtn" '
        'class="android.widget.Button" bounds="[679,2160][1038,2295]" />\n'
        '    <node index="6" text="LIGHT ON/OFF &amp; LEVEL CLUSTER" '
        'resource-id="com.google.chip.chiptool:id/onOffClusterBtn" '
        'class="android.widget.Button" bounds="[21,884][639,1010]" />\n'
        '    <node index="7" text="TOGGLE" '
        'resource-id="com.google.chip.chiptool:id/toggleBtn" '
        'class="android.widget.Button" bounds="[432,631][643,772]" />\n'
        '    <node index="8" text="READ" '
        'resource-id="com.google.chip.chiptool:id/readBtn" '
        'class="android.widget.Button" bounds="[21,631][232,772]" />\n'
        '  </node>\n'
        '</hierarchy>\n'
    )
    parsed = UiAutomatorHelper.parse_bounds('[21,443][694,569]')
    self.assertEqual(parsed, (21, 443, 694, 569))

    center = UiAutomatorHelper.get_element_center(
        xml_fixture, resource_id='provisionWiFiCredentialsBtn'
    )
    self.assertEqual(center, ((21 + 694) // 2, (443 + 569) // 2))

    center_text = UiAutomatorHelper.get_element_center(
        xml_fixture, text='SAVE NETWORK'
    )
    self.assertEqual(center_text, ((679 + 1038) // 2, (2160 + 2295) // 2))

    center_toggle = UiAutomatorHelper.get_element_center(
        xml_fixture, resource_id='toggleBtn'
    )
    self.assertEqual(center_toggle, ((432 + 643) // 2, (631 + 772) // 2))

    self.assertIsNone(
        UiAutomatorHelper.get_element_center(
            xml_fixture, resource_id='nonexistent'
        )
    )

  def test_setup_guest_wifi(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      if 'adb shell id' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'uid=0(root)\n')
      if 'ip addr show' in cmd_str:
        return SimpleNamespace(
            exit_code=0, output=b'inet 10.0.1.5/24 brd 10.0.1.255 dev wlan0\n'
        )
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    self.assertEqual(
        node.setup_guest_wifi('wlan0', timeout_sec=1.0), '10.0.1.5'
    )

  def test_setup_guest_wifi_retries_dhcpclient_and_link_up(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    exec_cmds = []
    poll_count = [0]

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      exec_cmds.append(cmd_str)
      if 'ip addr show' in cmd_str:
        poll_count[0] += 1
        if poll_count[0] >= 3:
          return SimpleNamespace(
              exit_code=0, output=b'inet 10.0.1.42/24 dev wlan0\n'
          )
        return SimpleNamespace(exit_code=0, output=b'')
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    with (
        patch('cirque.nodes.androiddockernode.time.time') as mock_time,
        patch('cirque.nodes.androiddockernode.time.sleep'),
    ):
      mock_time.side_effect = [
          100.0,  # start, last_retry
          100.0,  # loop 1 time.time() - start
          101.0,  # loop 1 time.time() - last_retry
          107.0,  # loop 2 time.time() - start
          107.0,  # loop 2 time.time() - last_retry >= 6.0 trigger
          107.0,  # loop 2 last_retry = time.time()
          108.0,  # loop 3 time.time() - start (acquired!)
      ]
      res = node.setup_guest_wifi('wlan0', timeout_sec=20.0)
      self.assertEqual(res, '10.0.1.42')

    link_up_cmds = [c for c in exec_cmds if 'ip link set dev wlan0 up' in c]
    self.assertGreaterEqual(len(link_up_cmds), 2)
    dhcp_cmds = [c for c in exec_cmds if 'dhcpclient -i wlan0' in c]
    self.assertGreaterEqual(len(dhcp_cmds), 2)

  def test_get_emulator_cmdline_fallback_to_ps_ef(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      if cmd_str == 'ps -efww':
        return SimpleNamespace(exit_code=1, output=b'')
      if cmd_str == 'ps -ef':
        return SimpleNamespace(
            exit_code=0,
            output=self._EMULATOR_PS_LINE.encode('utf-8'),
        )
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    cmdline = node.get_emulator_cmdline()
    self.assertIn('-avd Pixel_6_API_34', cmdline)
    self.assertIn('-wifi-tap cirque_tap0', cmdline)

  # uiautomator dump of CHIPTool's Wi-Fi provisioning screens.
  _WIFI_PROVISION_XML = (
      "<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>\n"
      '<hierarchy rotation="0">\n'
      '  <node bounds="[0,0][1080,2400]">\n'
      '    <node '
      'resource-id="com.google.chip.chiptool:id/provisionWiFiCredentialsBtn" '
      'bounds="[21,443][694,569]"\n'
      '      text="PROVISION CHIP DEVICE WITH WI-FI" />\n'
      '    <node resource-id="com.google.chip.chiptool:id/manualCodeBtn" '
      'bounds="[849,2211][1080,2337]" text="MANUAL CODE" />\n'
      '    <node '
      'resource-id="com.google.chip.chiptool:id/manualCodeEditText" '
      'bounds="[42,2211][849,2337]" text="" />\n'
      '    <node resource-id="com.google.chip.chiptool:id/ssidEd" '
      'bounds="[42,596][1038,722]" text="" />\n'
      '    <node resource-id="com.google.chip.chiptool:id/pwdEd" '
      'bounds="[42,806][1038,932]" text="" />\n'
      '    <node resource-id="com.google.chip.chiptool:id/saveNetworkBtn" '
      'bounds="[679,2160][1038,2295]" text="SAVE NETWORK" />\n'
      '  </node>\n'
      '</hierarchy>\n'
  )
  _INTENT_ACTION = 'com.google.chip.chiptool.action.COMMISSION_BLE_WIFI'
  _BLE_SCAN_LINE = (
      b'I DeviceProvisioningFragment: showMessage:'
      b'Scanning for BLE device 3840\n'
  )
  _COMMISSIONED_LINE = b'D CHIP: onCommissioningComplete for nodeId 1: 0\n'

  def test_commission_via_chiptool_ui(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      if 'cat /data/local/tmp/ui.xml' in cmd_str:
        return SimpleNamespace(
            exit_code=0, output=self._WIFI_PROVISION_XML.encode('utf-8')
        )
      if 'logcat' in cmd_str:
        return SimpleNamespace(exit_code=0, output=self._COMMISSIONED_LINE)
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    res = node.commission_via_chiptool_ui(
        ssid='CIRQUE_HOME_AP',
        psk='cirque_home_psk',
        timeout_sec=1.0,
        trigger='ui',
    )
    self.assertEqual(res.get('status'), 'success')
    self.assertEqual(res.get('commissioned_node_id'), 1)
    self.assertEqual(res.get('trigger'), 'ui')
    self.assertIn('video_recording', res)
    self.assertEqual(
        res['video_recording']['name'], '1_ble_wifi_commissioning.mp4'
    )

  def _intent_node(self, apk_handles_intent: bool):
    """Builds a node whose fake adb behaves like CHIPTool.

    When `apk_handles_intent` is False the fake models an APK that predates
    the commissioning intent: the BLE scan only starts once the UI flow has
    launched the activity without an action.
    """
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    executed_cmds = []
    state = {'ui_flow_started': False}

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      executed_cmds.append(cmd_str)
      if 'am start' in cmd_str and ' -a ' not in cmd_str:
        state['ui_flow_started'] = True
      if 'cat /data/local/tmp/ui.xml' in cmd_str:
        return SimpleNamespace(
            exit_code=0, output=self._WIFI_PROVISION_XML.encode('utf-8')
        )
      if 'Scanning for BLE device' in cmd_str:
        if apk_handles_intent or state['ui_flow_started']:
          return SimpleNamespace(exit_code=0, output=self._BLE_SCAN_LINE)
        return SimpleNamespace(exit_code=1, output=b'')
      if 'Submit Code:' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'Submit Code: ok\n')
      if 'grep -E' in cmd_str:
        return SimpleNamespace(exit_code=0, output=self._COMMISSIONED_LINE)
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    return node, executed_cmds

  @staticmethod
  def _guest_extras(start_cmd: str) -> dict:
    """Recovers the `am start` string extras as the guest shell sees them.

    docker-py splits the command with shlex, adb joins that argv with
    spaces, and the guest shell splits it again.
    """
    host_argv = shlex.split(start_cmd)
    guest_line = ' '.join(host_argv[host_argv.index('shell') + 1 :])
    guest_argv = shlex.split(guest_line)
    return {
        guest_argv[i + 1]: guest_argv[i + 2]
        for i, tok in enumerate(guest_argv)
        if tok == '--es'
    }

  def test_commission_via_chiptool_intent(self):
    node, executed_cmds = self._intent_node(apk_handles_intent=True)
    res = node.commission_via_chiptool_ui(timeout_sec=1.0)
    self.assertEqual(res.get('status'), 'success')
    self.assertEqual(res.get('commissioned_node_id'), 1)
    self.assertEqual(res.get('trigger'), 'intent')

    start_cmd = next(c for c in executed_cmds if 'am start' in c)
    self.assertIn('-n com.google.chip.chiptool/.CHIPToolActivity', start_cmd)
    self.assertIn(f'-a {self._INTENT_ACTION}', start_cmd)
    self.assertIn('--ei discriminator 3840', start_cmd)
    self.assertIn('--el setupPinCode 20202021', start_cmd)
    self.assertEqual(
        self._guest_extras(start_cmd),
        {'wifiSsid': 'CIRQUE_HOME_AP', 'wifiPassword': 'cirque_home_psk'},
    )
    self.assertFalse(
        [c for c in executed_cmds if 'uiautomator dump' in c],
        'intent path must not drive the UI',
    )

  def test_commission_intent_quotes_credentials(self):
    node, executed_cmds = self._intent_node(apk_handles_intent=True)
    res = node.commission_via_chiptool_intent(
        ssid='Home AP', psk="p@ss word's $1", timeout_sec=1.0
    )
    self.assertEqual(res.get('status'), 'success')
    start_cmd = next(c for c in executed_cmds if 'am start' in c)
    self.assertEqual(
        self._guest_extras(start_cmd),
        {'wifiSsid': 'Home AP', 'wifiPassword': "p@ss word's $1"},
    )

  def test_commission_auto_falls_back_to_ui_when_intent_ignored(self):
    node, executed_cmds = self._intent_node(apk_handles_intent=False)
    res = node.commission_via_chiptool_ui(
        timeout_sec=1.0, intent_ack_timeout_sec=0.2
    )
    self.assertEqual(res.get('status'), 'success')
    self.assertEqual(res.get('trigger'), 'ui')
    starts = [c for c in executed_cmds if 'am start' in c]
    self.assertEqual(len(starts), 2)
    self.assertIn(f'-a {self._INTENT_ACTION}', starts[0])
    self.assertNotIn(' -a ', starts[1])
    self.assertTrue([c for c in executed_cmds if 'uiautomator dump' in c])

  def test_commission_trigger_intent_reports_unacknowledged(self):
    node, executed_cmds = self._intent_node(apk_handles_intent=False)
    res = node.commission_via_chiptool_ui(
        timeout_sec=1.0, trigger='intent', intent_ack_timeout_sec=0.2
    )
    self.assertEqual(res.get('status'), 'failed')
    self.assertEqual(res.get('error'), 'intent_not_acknowledged')
    self.assertEqual(res.get('trigger'), 'intent')
    self.assertIsNone(res.get('commissioned_node_id'))
    self.assertEqual(len([c for c in executed_cmds if 'am start' in c]), 1)
    self.assertFalse([c for c in executed_cmds if 'uiautomator dump' in c])

  def test_commission_rejects_unknown_trigger(self):
    node, _ = self._intent_node(apk_handles_intent=True)
    with self.assertRaises(ValueError):
      node.commission_via_chiptool_ui(trigger='tap')

  def test_toggle_and_read_onoff_via_chiptool_ui(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    xml_cluster = (
        "<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>\n"
        '<hierarchy rotation="0">\n'
        '  <node bounds="[0,0][1080,2400]">\n'
        '    <node resource-id="com.google.chip.chiptool:id/onOffClusterBtn"\n'
        '      bounds="[21,884][639,1010]" '
        'text="LIGHT ON/OFF &amp; LEVEL CLUSTER" />\n'
        '    <node resource-id="com.google.chip.chiptool:id/toggleBtn" '
        'bounds="[432,631][643,772]" text="TOGGLE" />\n'
        '    <node resource-id="com.google.chip.chiptool:id/readBtn" '
        'bounds="[21,631][232,772]" text="READ" />\n'
        '  </node>\n'
        '</hierarchy>\n'
    )

    # `logcat -d` dumps the whole buffer, so both the toggle response and
    # the later attribute read appear in one answer. Lines are verbatim
    # CHIPTool OnOffClientFragment output.
    logcat_dump = (
        b'10-15 17:16:31.875  5017  5105 E OnOffClientFragment: onResponse :'
        b' Endpoint 1, cluster 6, command 2, Code : 0\n'
        b'10-15 17:16:34.708  5017  5105 V OnOffClientFragment: On/Off'
        b' attribute value: true\n'
    )

    executed_cmds = []
    first_ui_dump = True

    def fake_exec(cmd, **kwargs):
      nonlocal first_ui_dump
      cmd_str = str(cmd)
      executed_cmds.append(cmd_str)
      if 'cat /data/local/tmp/ui.xml' in cmd_str:
        if first_ui_dump:
          first_ui_dump = False
          return SimpleNamespace(exit_code=0, output=b'<hierarchy></hierarchy>')
        return SimpleNamespace(exit_code=0, output=xml_cluster.encode('utf-8'))
      if 'logcat -d -s OnOffClientFragment' in cmd_str:
        return SimpleNamespace(exit_code=0, output=logcat_dump)
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    toggle_res = node.toggle_onoff_via_chiptool_ui(node_id=1, timeout_sec=1.0)
    self.assertEqual(toggle_res.get('status'), 'success')
    self.assertIn('video_recording', toggle_res)
    self.assertEqual(
        toggle_res['video_recording']['name'], '3_onoff_cluster_toggle.mp4'
    )
    start_cmd = next(c for c in executed_cmds if 'am start' in c)
    self.assertIn('--activity-clear-top', start_cmd)
    self.assertIn('--activity-single-top', start_cmd)

    read_res = node.read_onoff_via_chiptool_ui(node_id=1, timeout_sec=1.0)
    self.assertEqual(read_res.get('status'), 'success')
    self.assertEqual(read_res.get('value'), 'true')
    self.assertIn('video_recording', read_res)
    self.assertEqual(
        read_res['video_recording']['name'], '3_onoff_cluster_read.mp4'
    )

    # Negative check: 'READ' must not match 'Thread' on SelectActionFragment
    from cirque.nodes.androiddockernode import UiAutomatorHelper

    select_action_xml = (
        "<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>\n"
        '<hierarchy rotation="0">\n'
        '  <node bounds="[0,0][1080,2400]">\n'
        '    <node resource-id="com.google.chip.chiptool:id/'
        'provisionThreadCredentialsBtn" '
        'bounds="[21,590][749,716]" '
        'text="Provision CHIP device with Thread" />\n'
        '  </node>\n'
        '</hierarchy>\n'
    )
    self.assertIsNone(
        UiAutomatorHelper.get_element_center(
            select_action_xml, resource_id='readBtn', text='READ'
        )
    )
    self.assertIsNone(
        UiAutomatorHelper.get_element_center(select_action_xml, text='READ')
    )

  def test_toggle_rejects_bare_command_or_status_markers(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    xml_cluster = (
        '<hierarchy rotation="0"><node bounds="[0,0][1080,2400]">'
        '<node resource-id="com.google.chip.chiptool:id/onOffClusterBtn" '
        'bounds="[21,884][639,1010]" '
        'text="LIGHT ON/OFF &amp; LEVEL CLUSTER" />'
        '<node resource-id="com.google.chip.chiptool:id/toggleBtn" '
        'bounds="[432,631][643,772]" text="TOGGLE" />'
        '</node></hierarchy>'
    )
    # A failed Toggle and a successful On (command 1) carry the bare
    # 'command 2' / 'Code : 0' substrings the old check accepted.
    logcat_dump = (
        b'E OnOffClientFragment: onResponse : Endpoint 1, cluster 6,'
        b' command 2, Code : 1\n'
        b'E OnOffClientFragment: onResponse : Endpoint 1, cluster 6,'
        b' command 1, Code : 0\n'
    )

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      if 'cat /data/local/tmp/ui.xml' in cmd_str:
        return SimpleNamespace(exit_code=0, output=xml_cluster.encode('utf-8'))
      if 'logcat -d -s OnOffClientFragment' in cmd_str:
        return SimpleNamespace(exit_code=0, output=logcat_dump)
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    toggle_res = node.toggle_onoff_via_chiptool_ui(
        node_id=1, timeout_sec=1.0, record_video=False
    )
    self.assertEqual(toggle_res.get('status'), 'failed')

  def test_dismiss_system_dialogs_closes_app_error_window(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    executed_cmds = []

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      executed_cmds.append(cmd_str)
      if 'dumpsys window windows' in cmd_str:
        return SimpleNamespace(
            exit_code=0,
            output=(
                b'Window{1839a67 u0 Application Error: '
                b'com.google.android.bluetooth}\n'
            ),
        )
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    node.dismiss_system_dialogs()
    self.assertTrue(any('hide_error_dialogs 1' in c for c in executed_cmds))
    self.assertTrue(any('input tap 537 730' in c for c in executed_cmds))

  def test_stop_emulator(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    node.stop_emulator()
    all_cmds = [
        str(call[0][0]) for call in self.mock_container.exec_run.call_args_list
    ]
    self.assertTrue(any('adb emu kill' in c for c in all_cmds))
    self.assertTrue(any('rm -rf /root/.android/avd/' in c for c in all_cmds))
    node.stop()
    self.mock_container.stop.assert_called_once()

  def test_description(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    self.mock_container.id = 'dummy_id'
    self.mock_client.api.inspect_container.return_value = {
        'Config': {},
        'NetworkSettings': {'Networks': {}},
    }
    desc = node.description
    self.assertIn('tap_interface', desc)
    self.assertIn('is_tap_station', desc)
    self.assertIn('radio_feature_flags', desc)

  def test_commission_thread_via_chiptool_ui(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    xml_thread = (
        "<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>\n"
        '<hierarchy rotation="0">\n'
        '  <node bounds="[0,0][1080,2400]">\n'
        '    <node '
        'resource-id="com.google.chip.chiptool:id/'
        'provisionThreadCredentialsBtn" '
        'bounds="[21,443][694,569]"\n'
        '      text="PROVISION CHIP DEVICE WITH THREAD" />\n'
        '    <node resource-id="com.google.chip.chiptool:id/manualCodeBtn" '
        'bounds="[849,2211][1080,2337]" text="MANUAL CODE" />\n'
        '    <node '
        'resource-id="com.google.chip.chiptool:id/manualCodeEditText" '
        'bounds="[42,2211][849,2337]" text="" />\n'
        '    <node resource-id="com.google.chip.chiptool:id/channelEd" '
        'bounds="[42,596][1038,722]" text="15" />\n'
        '    <node resource-id="com.google.chip.chiptool:id/panIdEd" '
        'bounds="[42,750][1038,870]" text="1234" />\n'
        '    <node resource-id="com.google.chip.chiptool:id/xpanIdEd" '
        'bounds="[42,900][1038,1020]" text="11:11:11:11:22:22:22:22" />\n'
        '    <node resource-id="com.google.chip.chiptool:id/masterKeyEd" '
        'bounds="[42,1050][1038,1170]" '
        'text="00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF" />\n'
        '    <node resource-id="com.google.chip.chiptool:id/saveNetworkBtn" '
        'bounds="[679,2160][1038,2295]" text="SAVE NETWORK" />\n'
        '  </node>\n'
        '</hierarchy>\n'
    )

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      if 'cat /data/local/tmp/ui.xml' in cmd_str:
        return SimpleNamespace(exit_code=0, output=xml_thread.encode('utf-8'))
      if 'logcat' in cmd_str:
        if 'Submit Code:' in cmd_str:
          return SimpleNamespace(
              exit_code=0, output=b'Submit Code: 34970112332\n'
          )
        if 'Scanning for BLE device' in cmd_str:
          return SimpleNamespace(
              exit_code=0, output=b'Scanning for BLE device\n'
          )
        if 'onCommissioningComplete' in cmd_str:
          return SimpleNamespace(
              exit_code=0,
              output=b'D CHIP: onCommissioningComplete for nodeId 1: 0\n',
          )
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    res = node.commission_thread_via_chiptool_ui(
        channel=15, pan_id='1234', timeout_sec=1.0, trigger='ui'
    )
    self.assertEqual(res.get('status'), 'success')
    self.assertEqual(res.get('commissioned_node_id'), 1)
    self.assertIn('video_recording', res)
    self.assertEqual(
        res['video_recording']['name'], '2_ble_thread_commissioning.mp4'
    )

  def test_commission_thread_via_chiptool_intent_ack(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      if 'logcat' in cmd_str:
        if 'Scanning for BLE device' in cmd_str:
          return SimpleNamespace(
              exit_code=0, output=b'Scanning for BLE device\n'
          )
        if 'onCommissioningComplete' in cmd_str:
          return SimpleNamespace(
              exit_code=0,
              output=b'D CHIP: onCommissioningComplete for nodeId 1: 0\n',
          )
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    res = node.commission_thread_via_chiptool_intent(
        channel=15, pan_id='1234', timeout_sec=1.0, ack_timeout_sec=1.0
    )
    self.assertEqual(res.get('status'), 'success')
    self.assertEqual(res.get('trigger'), 'intent')
    self.assertEqual(res.get('commissioned_node_id'), 1)

  def test_commission_thread_via_chiptool_intent_unack(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    def fake_exec(cmd, **kwargs):
      return SimpleNamespace(exit_code=0, output=b'no matching logs\n')

    self.mock_container.exec_run = fake_exec
    res = node.commission_thread_via_chiptool_intent(
        channel=15, pan_id='1234', timeout_sec=0.1, ack_timeout_sec=0.1
    )
    self.assertEqual(res.get('status'), 'failed')
    self.assertEqual(res.get('error'), 'intent_not_acknowledged')
    self.assertEqual(res.get('trigger'), 'intent')

  def test_commission_thread_via_chiptool_ui_auto_trigger(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    node.start_screen_recording = MagicMock(return_value={'started': False})
    node.stop_screen_recording = MagicMock(return_value=None)
    node.dismiss_system_dialogs = MagicMock()
    node.tap_ui_element = MagicMock()
    node.input_text_ui_element = MagicMock()
    node.dump_ui_hierarchy = MagicMock(return_value='manualCodeBtn')

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      if 'logcat' in cmd_str:
        if 'Submit Code:' in cmd_str:
          return SimpleNamespace(
              exit_code=0, output=b'Submit Code: 34970112332\n'
          )
        if 'Scanning for BLE device' in cmd_str:
          return SimpleNamespace(
              exit_code=0, output=b'Scanning for BLE device\n'
          )
        if 'onCommissioningComplete' in cmd_str:
          return SimpleNamespace(
              exit_code=0,
              output=b'D CHIP: onCommissioningComplete for nodeId 1: 0\n',
          )
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    with patch.object(
        node,
        'commission_thread_via_chiptool_intent',
        return_value={'status': 'failed', 'error': 'intent_not_acknowledged'},
    ):
      res = node.commission_thread_via_chiptool_ui(
          channel=15, pan_id='1234', timeout_sec=1.0, trigger='auto', record_video=False
      )
      self.assertEqual(res.get('status'), 'success')
      self.assertEqual(res.get('trigger'), 'ui')
      self.assertEqual(res.get('commissioned_node_id'), 1)
      # The 'auto' fallback leaves CHIPTool's defaults alone.
      node.input_text_ui_element.assert_not_called()

  def test_commission_thread_explicit_ui_types_every_dataset_field(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    node.start_screen_recording = MagicMock(return_value={'started': False})
    node.stop_screen_recording = MagicMock(return_value=None)
    node.dismiss_system_dialogs = MagicMock()
    node.tap_ui_element = MagicMock()
    node.input_text_ui_element = MagicMock()
    node.dump_ui_hierarchy = MagicMock(return_value='manualCodeBtn')
    node.commission_thread_via_chiptool_intent = MagicMock()

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      for marker, out in (
          ('Submit Code:', b'Submit Code: 34970112332\n'),
          ('Scanning for BLE device', b'Scanning for BLE device\n'),
          ('onCommissioningComplete',
           b'D CHIP: onCommissioningComplete for nodeId 1: 0\n'),
      ):
        if 'logcat' in cmd_str and marker in cmd_str:
          return SimpleNamespace(exit_code=0, output=out)
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    res = node.commission_thread_via_chiptool_ui(
        channel=15,
        pan_id='1234',
        xpan_id='1111111122222222',
        master_key='00112233445566778899aabbccddeeff',
        timeout_sec=1.0,
        trigger='ui',
        record_video=False,
    )
    self.assertEqual(res.get('trigger'), 'ui')
    node.commission_thread_via_chiptool_intent.assert_not_called()
    typed = {
        c.kwargs['resource_id']: (c.args[0], c.kwargs.get('clear_all'))
        for c in node.input_text_ui_element.call_args_list
    }
    self.assertEqual(
        typed,
        {
            'channelEd': ('15', True),
            'panIdEd': ('1234', True),
            'xpanIdEd': ('11:11:11:11:22:22:22:22', True),
            'masterKeyEd': (
                '00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF',
                True,
            ),
        },
    )

  def test_input_text_clear_all_deletes_prefilled_value(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    node.tap_ui_element = MagicMock(return_value=(1, 2))
    issued = []
    self.mock_container.exec_run = lambda cmd, **kw: issued.append(cmd)
    with patch('time.sleep'):
      node.input_text_ui_element('15', resource_id='channelEd', clear_all=True)
    self.assertEqual(
        issued[0],
        'adb shell input keyevent 93 123 ' + ' '.join(['67'] * 64),
    )
    self.assertEqual(issued[1], 'adb shell input text 15')

  def test_input_text_quotes_shell_metacharacters(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    node.tap_ui_element = MagicMock(return_value=(1, 2))
    issued = []
    self.mock_container.exec_run = lambda cmd, **kw: issued.append(cmd)
    with patch('time.sleep'):
      node.input_text_ui_element("my pa$s;reboot'", resource_id='pwdEd')
    typed_cmds = [c for c in issued if c.startswith('adb shell input text ')]
    self.assertEqual(len(typed_cmds), 1)
    # docker exec splits once on the host; adb hands the rest to the guest sh.
    host_argv = shlex.split(typed_cmds[0])
    self.assertEqual(host_argv[:4], ['adb', 'shell', 'input', 'text'])
    self.assertEqual(len(host_argv), 5)
    self.assertEqual(shlex.split(host_argv[4]), ["my%spa$s;reboot'"])

  def test_input_text_xml_snapshot_reuses_bounds_and_sizes_deletes(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    node.dump_ui_hierarchy = MagicMock()
    xml_snap = (
        '<hierarchy rotation="0"><node bounds="[0,0][1080,2400]">'
        '<node resource-id="com.google.chip.chiptool:id/channelEd" '
        'bounds="[42,596][1038,722]" text="15" />'
        '</node></hierarchy>'
    )
    issued = []
    self.mock_container.exec_run = lambda cmd, **kw: issued.append(cmd)
    with patch('time.sleep'):
      coords = node.input_text_ui_element(
          '15',
          resource_id='channelEd',
          clear_all=True,
          xml_snapshot=xml_snap,
          hide_keyboard=False,
      )
    self.assertEqual(coords, (540, 659))
    node.dump_ui_hierarchy.assert_not_called()
    self.assertEqual(
        issued,
        [
            'adb shell input tap 540 659',
            'adb shell input keyevent 93 123 67 67 67 67',
            'adb shell input text 15',
        ],
    )

  def test_rest_service_commission_thread_chiptool(self):
    from cirque.restservice import service
    test_client = service.app.test_client()

    mock_home = MagicMock()
    mock_node = MagicMock()
    mock_node.commission_thread_via_chiptool_ui.return_value = {
        'status': 'success', 'commissioned_node_id': 1, 'trigger': 'ui'
    }
    mock_node.commission_via_chiptool_ui.return_value = {
        'status': 'success', 'commissioned_node_id': 1, 'trigger': 'ui'
    }
    mock_thread_dev = MagicMock()
    mock_thread_dev.type = 'GenericNode'
    mock_thread_dev.capabilities = [SimpleNamespace(name='Thread')]
    mock_thread_dev.container = MagicMock()

    mock_home.devices = {
        'android_emu': mock_node,
        'matter_dev': mock_thread_dev,
    }
    service.homes['test_home_123'] = mock_home
    try:
      resp = test_client.get(
          '/commission_thread_chiptool/test_home_123/android_emu'
          '?network_type=thread&channel=15&pan_id=1234'
      )
      self.assertEqual(resp.status_code, 200)
      data = resp.get_json()
      self.assertEqual(data.get('status'), 'success')
      self.assertEqual(data.get('commissioned_node_id'), 1)
      self.assertEqual(
          mock_node.commission_thread_via_chiptool_ui.call_args.kwargs.get(
              'trigger'
          ),
          'ui',
      )

      resp_wifi = test_client.get(
          '/commission_thread_chiptool/test_home_123/android_emu?network_type=wifi&ssid=TestSSID&psk=TestPSK'
      )
      self.assertEqual(resp_wifi.status_code, 200)
      self.assertEqual(resp_wifi.get_json().get('status'), 'success')

      mock_home.devices['plain_dev'] = MagicMock(spec=[])
      resp_err = test_client.get(
          '/commission_thread_chiptool/test_home_123/plain_dev?network_type=thread'
      )
      self.assertEqual(resp_err.status_code, 400)
      self.assertEqual(resp_err.get_json().get('status'), 'failed')
    finally:
      service.homes.pop('test_home_123', None)

  def test_default_android_emulator_ble_thread_config(self):
    config = VirtualHomeTopology.default_android_emulator_ble_thread_config()
    self.assertIn('wifi_ap', config)
    self.assertIn('android_emulator', config)
    self.assertIn('matter_device', config)
    self.assertIn('thread_border_router', config)
    tbr_cfg = config['thread_border_router']
    self.assertEqual(tbr_cfg.get('type'), 'ThreadBorderRouter')
    self.assertTrue(tbr_cfg.get('rcp_mode'))
    self.assertTrue(tbr_cfg.get('wifi_auto_connect'))
    self.assertIn('WiFi', tbr_cfg.get('capability', []))
    self.assertIn('Thread', tbr_cfg.get('capability', []))
    matter_cfg = config['matter_device']
    self.assertTrue(matter_cfg.get('rcp_mode'))
    self.assertFalse(matter_cfg.get('wifi_auto_connect', False))
    self.assertIn('Thread', matter_cfg.get('capability', []))
    self.assertNotIn('WiFi', matter_cfg.get('capability', []))
    self.assertIn('Bluetooth', matter_cfg.get('capability', []))
    self.assertEqual(matter_cfg.get('labels', {}).get('owner'), 't10')

  def test_clean_chip_thread_device_state_and_restart(self):
    mock_home = MagicMock()

    def fake_cmd(cmd, device_id, **kwargs):
      cmd_str = str(cmd)
      if 'iptables' in cmd_str:
        return SimpleNamespace(
            exit_code=0,
            output=(
                b'-A OUTPUT -o eth0 -p udp -m udp --dport 5353 -j DROP\n'
                b'-A INPUT -i eth0 -p udp -m udp --dport 5353 -j DROP\n'
            ),
        )
      if 'pidof chip-all-clusters-app' in cmd_str:
        return SimpleNamespace(exit_code=1, output=b'')
      if 'ot-ctl state' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'disabled\n')
      if 'grep -E' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'CHIP:DL: BLE adv start\n')
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    mock_home.execute_device_cmd = fake_cmd
    VirtualHomeTopology.clean_chip_thread_device_state_and_restart(
        cirque_home=mock_home,
        device_id='matter_device',
        timeout_sec=1.0,
    )

  def test_verify_android_emulator_ble_thread_commissioning(self):
    mock_home = MagicMock()
    mock_android = MagicMock()
    mock_android.get_guest_wlan_mac.return_value = '02:15:b2:00:00:00'
    mock_android.get_wifi_station_id.return_value = 'android_emulator'
    mock_android.capabilities = []
    mock_android.commission_thread_via_chiptool_ui.return_value = {
        'status': 'success',
        'commissioned_node_id': 1,
    }
    mock_android.toggle_onoff_via_chiptool_ui.return_value = {
        'status': 'success'
    }
    mock_android.read_onoff_via_chiptool_ui.return_value = {
        'status': 'success',
        'value': 'true',
    }
    mock_home.home = {'devices': {'android_emulator': mock_android}}

    def fake_cmd(cmd, device_id, **kwargs):
      cmd_str = str(cmd)
      if 'iptables' in cmd_str:
        return SimpleNamespace(
            exit_code=0,
            output=(
                b'-A OUTPUT -o eth0 -p udp -m udp --dport 5353 -j DROP\n'
                b'-A INPUT -i eth0 -p udp -m udp --dport 5353 -j DROP\n'
            ),
        )
      if 'pidof chip-all-clusters-app' in cmd_str:
        return SimpleNamespace(exit_code=1, output=b'')
      if 'ot-ctl state' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'leader\n')
      if 'ot-ctl extpanid' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'1111111122222222\n')
      if 'ot-ctl panid' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'0x1234\n')
      if 'ot-ctl channel' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'15\n')
      if 'grep -E' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'CHIP:DL: BLE adv start\n')
      if 'ip -4 addr show dev wlan0' in cmd_str:
        return SimpleNamespace(
            exit_code=0, output=b'inet 10.0.1.10/24 brd 10.0.1.255 dev wlan0\n'
        )
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    mock_home.execute_device_cmd = fake_cmd
    res = VirtualHomeTopology.verify_android_emulator_ble_thread_commissioning(
        cirque_home=mock_home,
        controller_id='android_emulator',
        device_id='matter_device',
        timeout_sec=1.0,
        restart_app=True,
    )
    self.assertEqual(res.get('status'), 'success')
    self.assertEqual(res.get('thread_state'), 'leader')
    self.assertEqual(res.get('thread_extpanid'), '1111111122222222')
    self.assertEqual(res.get('thread_panid'), '0x1234')
    self.assertEqual(res.get('thread_channel'), '15')
    self.assertIn('android_hci_frames', res.get('radio_path', {}))
    self.assertIn('bt_controller_bound', res.get('radio_path', {}))

  def test_run_android_emulator(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    node.start_emulator = MagicMock(return_value=True)
    node.install_chiptool = MagicMock(return_value=True)
    node.start_pty_bridge = MagicMock(return_value=True)
    node.ensure_pty_bridge_healthy = MagicMock(return_value=True)
    node.setup_guest_wifi = MagicMock(return_value='10.0.1.5')

    res = node.run_android_emulator(timeout_sec=10.0, bt_port=23458)
    self.assertEqual(res.get('status'), 'success')
    self.assertTrue(res.get('booted'))
    self.assertTrue(res.get('bridge_ok'))
    self.assertEqual(res.get('guest_ip'), '10.0.1.5')
    node.start_emulator.assert_called_once_with(timeout_sec=10.0)
    node.install_chiptool.assert_called_once()
    node.start_pty_bridge.assert_called_once_with(
        bt_port=23458, host_ip='10.0.2.2', bind_id='android_hci0'
    )
    node.setup_guest_wifi.assert_called_once_with('wlan0', timeout_sec=20.0)

  def test_run_android_emulator_boot_fail(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    node.start_emulator = MagicMock(return_value=False)

    res = node.run_android_emulator(timeout_sec=5.0)
    self.assertEqual(res.get('status'), 'failed')
    self.assertIn('timeout', res.get('error', ''))

  def test_clean_avd_locks_preserves_vwifi_l2_agent_and_fallback_wifi(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    executed_cmds = []

    def fake_exec(cmd, **kwargs):
      executed_cmds.append(str(cmd))
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    node._clean_avd_locks_and_runtime()
    self.assertTrue(len(executed_cmds) == 1)
    self.assertNotIn('vwifi_l2_agent.py', executed_cmds[0])

    executed_cmds.clear()
    node.start_emulator = MagicMock(return_value=True)
    node.install_chiptool = MagicMock(return_value=True)
    node.start_pty_bridge = MagicMock(return_value=True)
    node.ensure_pty_bridge_healthy = MagicMock(return_value=True)
    node.setup_guest_wifi = MagicMock(return_value=None)
    res = node.run_android_emulator(timeout_sec=5.0, bt_port=23458)
    self.assertEqual(res.get('status'), 'success')
    self.assertEqual(res.get('guest_ip'), '10.0.1.5')
    joined = '\n'.join(executed_cmds)
    self.assertIn('cmd wifi connect-network AndroidWifi open', joined)
    self.assertIn('ip -4 addr replace 10.0.1.5/24', joined)
    self.assertIn('table eth0', joined)

  def test_android_ble_wifi_and_thread_topology_configs(self):
    wifi_cfg = VirtualHomeTopology.default_android_emulator_ble_wifi_config(
        ssid='TEST_AP', wifi_psk='test_psk'
    )
    self.assertIn('wifi_ap', wifi_cfg)
    self.assertIn('android_emulator', wifi_cfg)
    self.assertIn('matter_device', wifi_cfg)
    emu_cfg = wifi_cfg['android_emulator']
    self.assertEqual(emu_cfg['type'], 'android_emulator')
    self.assertTrue(emu_cfg['is_tap_station'])
    self.assertEqual(emu_cfg['tap_interface'], 'cirque_tap0')
    self.assertEqual(emu_cfg['preferred_mode'], 'kvm_emulator')
    self.assertIn('Bluetooth', emu_cfg['capability'])
    self.assertIn('WiFi', emu_cfg['capability'])

    thread_cfg = VirtualHomeTopology.default_android_emulator_ble_thread_config(
        ssid='TEST_AP', wifi_psk='test_psk'
    )
    self.assertIn('thread_border_router', thread_cfg)
    tbr_cfg = thread_cfg['thread_border_router']
    self.assertEqual(tbr_cfg.get('type'), 'ThreadBorderRouter')
    self.assertTrue(tbr_cfg.get('rcp_mode'))
    self.assertTrue(tbr_cfg.get('wifi_auto_connect'))
    self.assertIn('WiFi', tbr_cfg.get('capability', []))
    self.assertIn('Thread', tbr_cfg.get('capability', []))
    dev_cfg = thread_cfg['matter_device']
    self.assertTrue(dev_cfg.get('rcp_mode'))
    self.assertFalse(dev_cfg.get('wifi_auto_connect', False))
    self.assertIn('Thread', dev_cfg['capability'])
    self.assertNotIn('WiFi', dev_cfg['capability'])

  def test_validate_virtual_android_home_cli(self):
    help_proc = subprocess.run(
        [_VALIDATE_SCRIPT, '--help'],
        capture_output=True,
        text=True,
        check=False,
    )
    self.assertEqual(help_proc.returncode, 0)
    self.assertIn('Usage:', help_proc.stdout)
    self.assertIn('--negative-psk', help_proc.stdout)
    self.assertIn('--negative-bt', help_proc.stdout)

    # The script shells out to `python3`; expose the running interpreter under
    # that name so the test also works where python3 is not on PATH.
    shim_dir = tempfile.mkdtemp(prefix='cirque_python3_shim_')
    self.addCleanup(shutil.rmtree, shim_dir, ignore_errors=True)
    os.symlink(sys.executable, os.path.join(shim_dir, 'python3'))
    bt_proc = subprocess.run(
        [_VALIDATE_SCRIPT, '--negative-bt'],
        capture_output=True,
        text=True,
        check=False,
        env=dict(
            os.environ,
            PYTHONPATH=_REPO_ROOT,
            PATH=os.pathsep.join([shim_dir, os.environ.get('PATH', '')]),
        ),
    )
    self.assertEqual(bt_proc.returncode, 0)
    self.assertIn(
        'SUCCESS: BT relay enable/disable negative control verified',
        bt_proc.stdout,
    )

    psk_proc = subprocess.run(
        [_VALIDATE_SCRIPT, '--negative-psk'],
        capture_output=True,
        text=True,
        check=False,
        env=dict(os.environ, CIRQUE_DISABLE_CONTAINER_AUTODISCOVERY='1'),
    )
    self.assertNotEqual(psk_proc.returncode, 0)
    self.assertIn(
        'ERROR: IoTEndDevice container required for negative PSK test',
        psk_proc.stderr,
    )

  def test_pcap_generation_and_summarize(self):
    tmp_dir = tempfile.mkdtemp(prefix='cirque_android_unit_')
    try:
      pcap_path = os.path.join(tmp_dir, 'wifi_medium.pcap')
      writer = PcapWriter(pcap_path, dlt=DLT_EN10MB)
      eapol_frame = (
          b'\x02\x00\x00\x00\x01\x01\x02\x15\xb2\x00\x00\x00\x88\x8e'
          b'\x01\x03\x00\x00'
      )
      writer.write_frame(eapol_frame)
      udp5540_frame = (
          b'\x02\x00\x00\x00\x01\x02\x02\x15\xb2\x00\x00\x00\x08\x00'
          b'\x45\x00\x00\x20\x00\x01\x00\x00\x40\x11\x00\x00'
          b'\x0a\x00\x01\x05\x0a\x00\x01\x0a'
          b'\x15\xa4\x15\xa4\x00\x0c\x00\x00'
          b'\x00\x01\x02\x03'
      )
      writer.write_frame(udp5540_frame)
      writer.close()

      summary = summarize_pcap(pcap_path)
      self.assertEqual(summary['records'], 2)
      self.assertEqual(summary['dlt'], 1)
      self.assertIn('EN10MB', summary['dlt_name'])

      proc = subprocess.run(
          [
              sys.executable,
              '-m',
              'cirque.pcap.summarize_pcap',
              '--dir',
              tmp_dir,
              '--json',
          ],
          capture_output=True,
          text=True,
          check=False,
          env=dict(os.environ, PYTHONPATH=_REPO_ROOT),
      )
      self.assertEqual(proc.returncode, 0)
      self.assertIn('wifi_medium.pcap', proc.stdout)
    finally:
      shutil.rmtree(tmp_dir, ignore_errors=True)

  def test_wait_for_boot_does_not_kill_alive_emulator_on_thread_hang_log(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    exec_calls = []
    boot_checks = 0

    def fake_exec(cmd, **kwargs):
      nonlocal boot_checks
      cmd_str = str(cmd)
      exec_calls.append(cmd_str)
      if 'tail -n 60 /tmp/emulator.log' in cmd_str:
        return SimpleNamespace(
            exit_code=0,
            output=(
                b'WARNING | Unable to connect to packet streamer\n'
                b"ERROR | detected a hanging thread 'QEMU2 CPU0 thread'. "
                b"No response for 19811 ms\n"
                b"ERROR | detected a hanging thread 'QEMU2 CPU1 thread'. "
                b"No response for 19812 ms\n"
            ),
        )
      if 'pgrep -f' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'104\n')
      if 'sys.boot_completed' in cmd_str:
        boot_checks += 1
        if boot_checks >= 2:
          return SimpleNamespace(exit_code=0, output=b'1\n')
        return SimpleNamespace(exit_code=0, output=b'0\n')
      if 'pm path android' in cmd_str:
        return SimpleNamespace(
            exit_code=0,
            output=b'package:/system/framework/framework-res.apk\n',
        )
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    with patch('cirque.nodes.androiddockernode.time.sleep'):
      with self.assertLogs(level='WARNING') as cm:
        booted = node.wait_for_boot(timeout_sec=10.0, max_restarts=2)
    self.assertTrue(booted)
    self.assertFalse(any('emulator -avd' in c for c in exec_calls))
    self.assertTrue(any('pm path android' in c for c in exec_calls))
    hang_warnings = [
        msg
        for msg in cm.output
        if (
            'Emulator hang-detector warning (advisory, emulator still alive)'
            in msg
        )
    ]
    self.assertEqual(len(hang_warnings), 2)

  def test_wait_for_boot_auto_restarts_on_crash(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    exec_calls = []
    launch_count = 0

    def fake_exec(cmd, **kwargs):
      nonlocal launch_count
      cmd_str = str(cmd)
      exec_calls.append(cmd_str)
      if 'emulator -avd' in cmd_str:
        launch_count += 1
        return SimpleNamespace(exit_code=0, output=b'')
      if 'tail -n 60 /tmp/emulator.log' in cmd_str:
        if launch_count < 1:
          return SimpleNamespace(
              exit_code=0,
              output=b"ERROR | detected a hanging thread 'QEMU2 CPU0 thread'\n",
          )
        return SimpleNamespace(exit_code=0, output=b'INFO | Running normally\n')
      if 'pgrep -f' in cmd_str:
        if launch_count < 1:
          return SimpleNamespace(exit_code=1, output=b'')
        return SimpleNamespace(exit_code=0, output=b'200\n')
      if 'sys.boot_completed' in cmd_str:
        if launch_count >= 1:
          return SimpleNamespace(exit_code=0, output=b'1\n')
        return SimpleNamespace(exit_code=0, output=b'0\n')
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    with patch('cirque.nodes.androiddockernode.time.sleep'):
      booted = node.wait_for_boot(timeout_sec=10.0, max_restarts=2)
    self.assertTrue(booted)
    self.assertEqual(launch_count, 1)
    self.assertTrue(any('rm -rf /root/.android/avd/' in c for c in exec_calls))

  def test_wait_for_boot_fails_when_max_restarts_exceeded(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    launch_count = 0

    def fake_exec(cmd, **kwargs):
      nonlocal launch_count
      cmd_str = str(cmd)
      if 'emulator -avd' in cmd_str:
        launch_count += 1
        return SimpleNamespace(exit_code=0, output=b'')
      if 'tail -n 60 /tmp/emulator.log' in cmd_str:
        return SimpleNamespace(
            exit_code=0,
            output=b'ERROR | Segmentation fault (core dumped)\n',
        )
      if 'sys.boot_completed' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'0\n')
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    with patch('cirque.nodes.androiddockernode.time.sleep'):
      booted = node.wait_for_boot(timeout_sec=10.0, max_restarts=2)
    self.assertFalse(booted)
    self.assertEqual(launch_count, 2)

  def test_dockernode_ephemeral_udp_reuseport_guard(self):
    from cirque.nodes.dockernode import DockerNode

    b64_src = DockerNode._build_ephemeral_udp_guard_b64()
    self.assertTrue(len(b64_src) > 100)
    node = DockerNode(self.mock_client, 'test_image')
    node.container = self.mock_container
    self.assertTrue(node._install_ephemeral_udp_reuseport_guard(force=True))
    called_cmd = self.mock_container.exec_run.call_args[0][0]
    self.assertIn('libno_ephemeral_reuseport.so', called_cmd)
    self.assertIn('/etc/ld.so.preload', called_cmd)

  def test_setup_guest_wifi_routes_without_su_root(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    executed_cmds = []

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      executed_cmds.append(cmd_str)
      if 'adb shell id' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'uid=0(root)\n')
      if 'ip addr show' in cmd_str:
        return SimpleNamespace(
            exit_code=0, output=b'inet 10.0.1.5/24 brd 10.0.1.255 dev wlan0\n'
        )
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    self.assertEqual(
        node.setup_guest_wifi('wlan0', timeout_sec=1.0), '10.0.1.5'
    )
    self.assertFalse(any('su root' in c for c in executed_cmds))
    self.assertTrue(any('fd11:22::/64' in c for c in executed_cmds))
    self.assertTrue(any('fe80::/64' in c for c in executed_cmds))

  def test_check_emulator_crashed_on_qemu_main_loop_hang(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    pgrep_exit_code = 0

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      if 'tail -n 60 /tmp/emulator.log' in cmd_str:
        return SimpleNamespace(
            exit_code=0,
            output=b"ERROR | detected a hanging thread 'QEMU2 main loop'\n",
        )
      if 'pgrep -f' in cmd_str:
        return SimpleNamespace(exit_code=pgrep_exit_code, output=b'104\n')
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    crashed_alive, _ = node._check_emulator_crashed()
    self.assertFalse(crashed_alive)
    pgrep_exit_code = 1
    crashed_exited, reason = node._check_emulator_crashed()
    self.assertTrue(crashed_exited)
    self.assertIn('QEMU thread hang detected', reason)

  def test_check_emulator_crashed_on_multi_hanging_threads_pgrep_zero(
      self,
  ):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      if 'tail -n 60 /tmp/emulator.log' in cmd_str:
        log_content = (
            b"ERROR | detected a hanging thread 'QEMU2 CPU0 thread'. "
            b"No response for 19811 ms\n"
            b"ERROR | detected a hanging thread 'QEMU2 CPU1 thread'. "
            b"No response for 19812 ms\n"
        )
        return SimpleNamespace(exit_code=0, output=log_content)
      if 'pgrep -f' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'104\n')
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    crashed, reason = node._check_emulator_crashed()
    self.assertFalse(crashed)
    self.assertEqual(reason, '')

  def test_check_emulator_crashed_on_same_thread_hang_pgrep_nonzero(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      if 'tail -n 60 /tmp/emulator.log' in cmd_str:
        log_content = (
            b"ERROR | detected a hanging thread 'QEMU2 CPU0 thread'. "
            b"No response for 19811 ms\n"
            b"ERROR | detected a hanging thread 'QEMU2 CPU0 thread'. "
            b"No response for 15000 ms\n"
        )
        return SimpleNamespace(exit_code=0, output=log_content)
      if 'pgrep -f' in cmd_str:
        return SimpleNamespace(exit_code=1, output=b'')
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    crashed, reason = node._check_emulator_crashed()
    self.assertTrue(crashed)
    self.assertEqual(reason, 'QEMU thread hang detected')

  def test_check_emulator_crashed_on_hang_then_crashpad(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      if 'tail -n 60 /tmp/emulator.log' in cmd_str:
        log_content = (
            b"ERROR | detected a hanging thread 'QEMU2 CPU0 thread'. "
            b"No response for 19811 ms\n"
            b"ERROR | detected a hanging thread 'QEMU2 CPU1 thread'. "
            b"No response for 19812 ms\n"
            b'[125:125:20261007,043311.398715:ERROR file_io_posix.cc:145] '
            b'open /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq: '
            b'No such file or directory (2)\n'
        )
        return SimpleNamespace(exit_code=0, output=log_content)
      if 'pgrep -f' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'104\n')
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    crashed, reason = node._check_emulator_crashed()
    self.assertTrue(crashed)
    self.assertEqual(reason, 'Crashpad crash report generated')

  def test_check_emulator_crashed_on_crashpad_file_io_posix(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      if 'tail -n 60 /tmp/emulator.log' in cmd_str:
        log_content = (
            b'[125:125:20261007,043311.398715:ERROR file_io_posix.cc:145] '
            b'open /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq: '
            b'No such file or directory (2)\n'
        )
        return SimpleNamespace(exit_code=0, output=log_content)
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    crashed, reason = node._check_emulator_crashed()
    self.assertTrue(crashed)
    self.assertEqual(reason, 'Crashpad crash report generated')

  def test_check_emulator_crashed_on_chardev_failure_logged_once(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    chardev_log = (
        b'qemu-system-x86_64-headless: Unable to connect character device'
        b' modem: address resolution failed for ::1:44119: Name or service'
        b' not known\n'
    )

    def fake_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      if 'tail -n 60 /tmp/emulator.log' in cmd_str:
        return SimpleNamespace(exit_code=0, output=chardev_log)
      if 'pgrep -f' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'104\n')
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec

    with self.assertLogs(level='ERROR') as cm:
      crashed1, reason1 = node._check_emulator_crashed()
      self.assertFalse(crashed1)
      self.assertEqual(reason1, '')
      self.assertTrue(
          any(
              'emulator chardev connect failed; guest radio/10.0.2.2 path'
              ' will be down:' in msg
              for msg in cm.output
          )
      )
      self.assertEqual(len(node._reported_chardev_lines), 1)

    # Calling a second time should not log the same line again
    with self.assertLogs(level='INFO') as cm2:
      logging.info('sentinel marker')
      crashed2, reason2 = node._check_emulator_crashed()
      self.assertFalse(crashed2)
      self.assertEqual(reason2, '')
      error_logs = [m for m in cm2.output if 'emulator chardev connect' in m]
      self.assertEqual(len(error_logs), 0)

  def test_stop_emulator_uses_sh_c_and_bracket_regex(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    executed_cmds = []

    def fake_exec(cmd, **kwargs):
      executed_cmds.append(str(cmd))
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    node.stop_emulator()
    self.assertTrue(len(executed_cmds) >= 2)
    self.assertTrue(
        any('sh -c' in c and '[q]emu-system' in c for c in executed_cmds)
    )
    self.assertTrue(
        any(
            f'timeout {ADB_QUICK_TIMEOUT_SEC} adb emu kill' in c
            for c in executed_cmds
        ),
        f'Expected timed adb emu kill in stop_emulator: {executed_cmds!r}',
    )

  def test_stop_emulator_and_clean_avd_locks_when_container_none(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = None
    node.stop_emulator()
    node._clean_avd_locks_and_runtime()

  def test_start_and_stop_screen_recording(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    executed_cmds = []

    def fake_exec(cmd, **kwargs):
      executed_cmds.append(cmd)
      if isinstance(cmd, (list, tuple)) and 'stat -c %s' in str(cmd):
        return SimpleNamespace(exit_code=0, output=b'123456\n')
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    start_res = node.start_screen_recording(
        '1_ble_wifi_commissioning.mp4', bit_rate=4000000, time_limit_sec=120
    )
    self.assertTrue(start_res['started'])
    self.assertEqual(start_res['name'], '1_ble_wifi_commissioning.mp4')
    self.assertEqual(
        start_res['guest_path'], '/sdcard/1_ble_wifi_commissioning.mp4'
    )
    self.assertEqual(
        start_res['container_path'],
        '/tmp/cirque_videos/1_ble_wifi_commissioning.mp4',
    )

    # Stop recording
    stop_res = node.stop_screen_recording()
    self.assertTrue(stop_res['stopped'])
    self.assertEqual(stop_res['name'], '1_ble_wifi_commissioning.mp4')
    self.assertIsNone(node._active_screen_recording)
    self.assertEqual(len(node._recorded_videos), 1)

    # Calling stop again when no recording is active returns no_active_recording
    stop_again = node.stop_screen_recording()
    self.assertFalse(stop_again['stopped'])
    self.assertEqual(stop_again['reason'], 'no_active_recording')

  def test_nested_screen_recording_guard(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    # Outer caller starts continuous recording
    outer_res = node.start_screen_recording('3_onoff_cluster_toggle_read.mp4')
    self.assertTrue(outer_res['started'])
    self.assertEqual(outer_res['name'], '3_onoff_cluster_toggle_read.mp4')

    # Inner caller tries to start recording (e.g. from
    # toggle_onoff_via_chiptool_ui)
    inner_res = node.start_screen_recording('3_onoff_cluster_toggle.mp4')
    self.assertFalse(inner_res['started'])
    self.assertTrue(inner_res['nested'])
    self.assertEqual(inner_res['active'], '3_onoff_cluster_toggle_read.mp4')

    # Active recording remains the outer one
    self.assertEqual(
        node._active_screen_recording['name'], '3_onoff_cluster_toggle_read.mp4'
    )

    # Stop outer recording
    stop_res = node.stop_screen_recording()
    self.assertTrue(stop_res['stopped'])
    self.assertEqual(stop_res['name'], '3_onoff_cluster_toggle_read.mp4')

  def test_list_screen_recordings(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    node._recorded_videos = [{
        'name': 'test1.mp4',
        'container_path': '/tmp/cirque_videos/test1.mp4',
        'guest_path': '/sdcard/test1.mp4',
        'size_bytes': 1000,
        'stopped': True,
    }]

    def fake_exec(cmd, **kwargs):
      if (
          isinstance(cmd, (list, tuple))
          and 'find /tmp/cirque_videos' in str(cmd)
      ):
        return SimpleNamespace(
            exit_code=0, output=b'test1.mp4 1000\ntest2.mp4 2000\n'
        )
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    recs = node.list_screen_recordings()
    rec_names = [r['name'] for r in recs]
    self.assertIn('test1.mp4', rec_names)
    self.assertIn('test2.mp4', rec_names)

  def test_get_screen_recording_bytes(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    # When get_archive raises or is unmocked, base64 fallback is used
    self.mock_container.get_archive.side_effect = Exception('no archive')
    self.mock_container.exec_run.return_value = SimpleNamespace(
        exit_code=0, output=b'AAAA\n'
    )
    data = node.get_screen_recording_bytes('sample.mp4')
    self.assertEqual(data, b'\x00\x00\x00')

  def test_get_screen_recording_bytes_via_tar_archive(self):
    import io
    import tarfile
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode='w') as tar:
      data_content = b'mock_mp4_bytes'
      tarinfo = tarfile.TarInfo(name='sample.mp4')
      tarinfo.size = len(data_content)
      tar.addfile(tarinfo, io.BytesIO(data_content))

    tar_buf.seek(0)
    self.mock_container.get_archive.side_effect = None
    self.mock_container.get_archive.return_value = ([tar_buf.getvalue()], None)
    data = node.get_screen_recording_bytes('sample.mp4')
    self.assertEqual(data, b'mock_mp4_bytes')

  def test_rest_service_screen_recording_endpoints(self):
    from cirque.restservice import service
    test_app = service.app.test_client()

    fake_home = SimpleNamespace(
        home_id='home1',
        devices={
            'dev1': SimpleNamespace(
                start_screen_recording=MagicMock(
                    return_value={
                        'started': True,
                        'name': 'test.mp4',
                        'container_path': '/tmp/cirque_videos/test.mp4',
                    }
                ),
                stop_screen_recording=MagicMock(
                    return_value={
                        'stopped': True,
                        'name': 'test.mp4',
                        'size_bytes': 100,
                    }
                ),
                list_screen_recordings=MagicMock(
                    return_value=[{'name': 'test.mp4', 'size_bytes': 100}]
                ),
                get_screen_recording_bytes=MagicMock(
                    return_value=b'fake_mp4_bytes'
                ),
            )
        },
    )
    service.homes['home1'] = fake_home
    try:
      # start_screen_recording
      res = test_app.get(
          '/start_screen_recording/home1/dev1?name=test.mp4&bit_rate=2000000'
      )
      self.assertEqual(res.status_code, 200)
      self.assertTrue(res.get_json().get('started'))

      # stop_screen_recording
      res = test_app.get('/stop_screen_recording/home1/dev1')
      self.assertEqual(res.status_code, 200)
      self.assertTrue(res.get_json().get('stopped'))

      # list_screen_recordings
      res = test_app.get('/list_screen_recordings/home1/dev1')
      self.assertEqual(res.status_code, 200)
      self.assertEqual(len(res.get_json().get('recordings', [])), 1)

      # get_screen_recording
      res = test_app.get('/get_screen_recording/home1/dev1/test.mp4')
      self.assertEqual(res.status_code, 200)
      self.assertEqual(res.mimetype, 'video/mp4')
      self.assertEqual(res.data, b'fake_mp4_bytes')

      # 404 for unknown home
      res = test_app.get('/list_screen_recordings/unknown_home/dev1')
      self.assertEqual(res.status_code, 404)
    finally:
      service.homes.pop('home1', None)
      service.TaskRunner.stop()

  def test_generic_app_controller_methods(self):
    node = AndroidDockerNode(docker_client=MagicMock())
    mock_container = MagicMock()
    mock_container.exec_run.return_value = SimpleNamespace(exit_code=0, output=b'Success\n')
    node.container = mock_container

    with patch.object(node, 'install_chiptool', return_value=True) as mock_inst:
      with patch.object(node, 'grant_app_runtime_permissions', return_value=True) as mock_grant:
        res = node.install_app_apk('/path/to/app.apk', package_name='com.example.app')
        self.assertTrue(res)
        mock_inst.assert_called_once_with(apk_path='/path/to/app.apk')
        mock_grant.assert_called_once_with('com.example.app')

    # grant_app_runtime_permissions
    self.assertTrue(node.grant_app_runtime_permissions('com.example.app'))
    self.assertTrue(any('pm grant com.example.app' in str(c) for c in mock_container.exec_run.call_args_list))

    # start_app_activity
    self.assertTrue(
        node.start_app_activity(
            activity='com.example.app/.MainActivity',
            extras={'debug': True, 'count': 42, 'msg': 'hello'},
        )
    )
    start_calls = [
        str(c) for c in mock_container.exec_run.call_args_list if 'am start -n com.example.app/.MainActivity' in str(c)
    ]
    self.assertTrue(len(start_calls) > 0)
    self.assertIn('--ez debug true', start_calls[0])
    self.assertIn('--ei count 42', start_calls[0])
    self.assertIn('--es msg "hello"', start_calls[0])

    # commission_device_via_ui
    with patch.object(
        node, 'commission_via_chiptool_ui', return_value={'delegated': 'wifi_ok'}
    ) as mock_comm_wifi:
      res = node.commission_device_via_ui(network_type='wifi', ssid='AP')
      self.assertEqual(res.get('delegated'), 'wifi_ok')
      mock_comm_wifi.assert_called_once_with(ssid='AP')

    with patch.object(
        node,
        'commission_thread_via_chiptool_ui',
        return_value={'delegated': 'thread_ok'},
    ) as mock_comm_thread:
      res = node.commission_device_via_ui(network_type='thread', channel=15)
      self.assertEqual(res.get('delegated'), 'thread_ok')
      mock_comm_thread.assert_called_once_with(channel=15)

    # toggle_cluster_via_ui
    with patch.object(
        node,
        'toggle_onoff_via_chiptool_ui',
        return_value={'delegated': 'toggle_ok'},
    ) as mock_toggle:
      res = node.toggle_cluster_via_ui(node_id=1, endpoint=1)
      self.assertEqual(res.get('delegated'), 'toggle_ok')
      mock_toggle.assert_called_once_with(
          node_id=1, endpoint=1, timeout_sec=30.0
      )

    # read_cluster_via_ui
    with patch.object(
        node,
        'read_onoff_via_chiptool_ui',
        return_value={'delegated': 'read_ok', 'value': '1'},
    ) as mock_read:
      res = node.read_cluster_via_ui(node_id=1, endpoint=1)
      self.assertEqual(res.get('delegated'), 'read_ok')
      mock_read.assert_called_once_with(
          node_id=1, endpoint=1, timeout_sec=30.0
      )

  def test_rest_service_generic_app_endpoints(self):
    from cirque.restservice import service

    mock_node = MagicMock()
    mock_node.commission_via_chiptool_ui.return_value = {
        'delegated': 'comm_ok',
        'phase': 'commissioned',
    }
    mock_node.toggle_onoff_via_chiptool_ui.return_value = {
        'delegated': 'toggle_ok',
    }
    mock_node.read_onoff_via_chiptool_ui.return_value = {
        'delegated': 'read_ok',
        'value': 'true',
    }

    mock_home = MagicMock()
    mock_home.devices = {'dev1': mock_node}
    service.homes['home1'] = mock_home

    test_app = service.app.test_client()
    try:
      # /commission_app/<home_id>/<device_id>
      res = test_app.get('/commission_app/home1/dev1')
      self.assertEqual(res.status_code, 200)
      self.assertEqual(res.get_json().get('delegated'), 'comm_ok')

      # /toggle_app/<home_id>/<device_id>
      res = test_app.get('/toggle_app/home1/dev1')
      self.assertEqual(res.status_code, 200)
      self.assertEqual(res.get_json().get('delegated'), 'toggle_ok')

      # /read_app/<home_id>/<device_id>
      res = test_app.get('/read_app/home1/dev1')
      self.assertEqual(res.status_code, 200)
      self.assertEqual(res.get_json().get('delegated'), 'read_ok')

      # Single-home variants
      res = test_app.get('/commission_app/dev1')
      self.assertEqual(res.status_code, 200)
      self.assertEqual(res.get_json().get('delegated'), 'comm_ok')

      res = test_app.get('/toggle_app/dev1')
      self.assertEqual(res.status_code, 200)
      self.assertEqual(res.get_json().get('delegated'), 'toggle_ok')

      res = test_app.get('/read_app/dev1')
      self.assertEqual(res.status_code, 200)
      self.assertEqual(res.get_json().get('delegated'), 'read_ok')
    finally:
      service.homes.pop('home1', None)
      service.TaskRunner.stop()

  def test_screen_recording_uses_non_edge_swipe(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    executed_cmds = []

    def fake_exec(cmd, **kwargs):
      executed_cmds.append(str(cmd))
      return SimpleNamespace(exit_code=0, output=b'1024\n')

    self.mock_container.exec_run = fake_exec
    node.start_screen_recording('test.mp4')
    node.stop_screen_recording()
    joined = '\n'.join(executed_cmds)
    self.assertIn('input swipe 540 100 541 101 50', joined)
    self.assertNotIn('input swipe 1 1 2 2 50', joined)


  def test_topology_and_android_node_device_base_image_defaults(self):
    """Verifies default base_image is cirque-device-base:latest across topology.
    """
    spec = VirtualHomeNodeSpec(name='node1', device_type='IoTEndDevice')
    self.assertEqual(spec.base_image, 'cirque-device-base:latest')
    cfg = spec.to_device_config()
    self.assertEqual(cfg.get('base_image'), 'cirque-device-base:latest')

    ap_spec = VirtualHomeApSpec()
    self.assertEqual(ap_spec.base_image, 'cirque-device-base:latest')

    home_cfg = VirtualHomeTopology.default_two_node_ble_wifi_config()
    self.assertEqual(
        home_cfg['mobile_controller']['base_image'], 'cirque-device-base:latest'
    )
    self.assertEqual(
        home_cfg['iot_end_device']['base_image'], 'cirque-device-base:latest'
    )

    em_cfg = VirtualHomeTopology.default_android_emulator_ble_wifi_config()
    self.assertEqual(
        em_cfg['matter_device']['base_image'], 'cirque-device-base:latest'
    )

    th_cfg = VirtualHomeTopology.default_android_emulator_ble_thread_config()
    self.assertEqual(
        th_cfg['matter_device']['base_image'], 'cirque-device-base:latest'
    )

  def test_android_node_emulator_switches_device_base_to_android_runner(self):
    """Verifies run() switches base_image to cirque-android-runner:latest."""
    with (
        patch('os.path.exists', return_value=True),
        patch('os.path.isdir', return_value=True),
    ):
      # Case 1: Default base_image 'cirque-device-base:latest'
      node1 = AndroidDockerNode(
          self.mock_client,
          preferred_mode='kvm_emulator',
      )
      self.assertEqual(node1.image_name, 'cirque-device-base:latest')
      node1.run()
      called_image1 = self.mock_client.containers.run.call_args[0][0]
      self.assertEqual(called_image1, 'cirque-android-runner:latest')

      # Case 2: Custom *-device-base image name
      self.mock_client.containers.run.reset_mock()
      node2 = AndroidDockerNode(
          self.mock_client,
          base_image='custom-device-base:v1',
          preferred_mode='kvm_emulator',
      )
      node2.run()
      called_image2 = self.mock_client.containers.run.call_args[0][0]
      self.assertEqual(called_image2, 'cirque-android-runner:latest')

      # Case 3: Explicit runner image remains untouched
      self.mock_client.containers.run.reset_mock()
      node3 = AndroidDockerNode(
          self.mock_client,
          base_image='my-custom-runner:latest',
          preferred_mode='kvm_emulator',
      )
      node3.run()
      called_image3 = self.mock_client.containers.run.call_args[0][0]
      self.assertEqual(called_image3, 'my-custom-runner:latest')

  def test_setup_guest_wifi_disables_captive_portal_mode(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    setup_cmds = []
    ensure_cmds = []
    active_list = setup_cmds

    def fake_exec(cmd, **kwargs):
      del kwargs
      cmd_str = str(cmd)
      active_list.append(cmd_str)
      if 'ip addr show' in cmd_str:
        return SimpleNamespace(
            exit_code=0,
            output=(
                b'3: wlan0: <BROADCAST,MULTICAST> state DOWN\n'
                b'    inet 10.0.1.20/24 dev wlan0\n'
            ),
        )
      if 'cmd wifi status' in cmd_str:
        return SimpleNamespace(
            exit_code=0, output=b'Wifi is connected to "AndroidWifi"\n'
        )
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    leased = node.setup_guest_wifi('wlan0', timeout_sec=1.0)
    self.assertEqual(leased, '10.0.1.20')
    joined_setup = '\n'.join(setup_cmds)
    self.assertIn('captive_portal_mode 0', joined_setup)
    self.assertIn('captive_portal_detection_enabled 0', joined_setup)

    active_list = ensure_cmds
    node._ensure_guest_wifi_ready('wlan0')
    joined_ensure = '\n'.join(ensure_cmds)
    self.assertIn('captive_portal_mode 0', joined_ensure)
    self.assertIn('captive_portal_detection_enabled 0', joined_ensure)

  def test_setup_guest_wifi_retries_when_cmd_wifi_disconnected(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    exec_cmds = []
    wifi_polls = [0]

    def fake_exec(cmd, **kwargs):
      del kwargs
      cmd_str = str(cmd)
      exec_cmds.append(cmd_str)
      if 'ip addr show' in cmd_str:
        return SimpleNamespace(
            exit_code=0, output=b'inet 10.0.1.20/24 brd 10.0.1.255 dev wlan0\n'
        )
      if 'cmd wifi status' in cmd_str:
        wifi_polls[0] += 1
        if wifi_polls[0] == 1:
          return SimpleNamespace(exit_code=0, output=b'Wifi is disconnected\n')
        return SimpleNamespace(
            exit_code=0, output=b'Wifi is connected to "AndroidWifi"\n'
        )
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    with patch('cirque.nodes.androiddockernode.time.sleep'):
      leased = node.setup_guest_wifi('wlan0', timeout_sec=5.0)
    self.assertEqual(leased, '10.0.1.20')
    self.assertEqual(wifi_polls[0], 2)
    connect_cmds = [
        c for c in exec_cmds if 'cmd wifi connect-network AndroidWifi open' in c
    ]
    self.assertGreaterEqual(len(connect_cmds), 2)

    # Timeout fallback path when cmd wifi status remains disabled.
    fallback_cmds = []

    def fake_exec_disabled(cmd, **kwargs):
      del kwargs
      cmd_str = str(cmd)
      fallback_cmds.append(cmd_str)
      if 'ip addr show' in cmd_str:
        return SimpleNamespace(
            exit_code=0, output=b'inet 10.0.1.21/24 brd 10.0.1.255 dev wlan0\n'
        )
      if 'cmd wifi status' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'Wifi is disabled\n')
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec_disabled
    with (
        patch('cirque.nodes.androiddockernode.time.time') as mock_time,
        patch('cirque.nodes.androiddockernode.time.sleep'),
    ):
      mock_time.side_effect = [100.0, 100.0, 106.0]
      fallback_ip = node.setup_guest_wifi('wlan0', timeout_sec=5.0)
    self.assertEqual(fallback_ip, '10.0.1.21')
    self.assertTrue(
        any('224.0.0.0/4' in c for c in fallback_cmds),
        'Expected multicast/guest Wi-Fi routes applied for fallback_leased_ip',
    )

  def test_ensure_wifi_network_registered(self):
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    exec_cmds = []
    attempt = [0]

    def fake_exec(cmd, **kwargs):
      del kwargs
      cmd_str = str(cmd)
      exec_cmds.append(cmd_str)
      if 'cmd wifi status' in cmd_str:
        attempt[0] += 1
        if attempt[0] == 1:
          return SimpleNamespace(exit_code=0, output=b'Wifi is disconnected\n')
        return SimpleNamespace(
            exit_code=0, output=b'Wifi is connected to "AndroidWifi"\n'
        )
      if 'dumpsys connectivity' in cmd_str:
        if attempt[0] == 1:
          return SimpleNamespace(
              exit_code=0,
              output=(
                  b'Current Networks:\n'
                  b'  NetworkAgentInfo{network{101} ni{MOBILE CONNECTED}}\n'
                  b'Network Connectivity Log:\n'
                  b'  [102 WIFI] going from CONNECTING to CONNECTED\n'
              ),
          )
        return SimpleNamespace(
            exit_code=0,
            output=(
                b'Current Networks:\n'
                b'  NetworkAgentInfo{network{102} ni{WIFI CONNECTED}}\n'
            ),
        )
      if 'ip -4 addr show' in cmd_str or 'ip addr show' in cmd_str:
        if attempt[0] == 1:
          return SimpleNamespace(exit_code=0, output=b'3: wlan0: mtu 1500\n')
        return SimpleNamespace(
            exit_code=0, output=b'inet 10.0.1.20/24 brd 10.0.1.255 dev wlan0\n'
        )
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    with patch('cirque.nodes.androiddockernode.time.sleep'):
      ok = node.ensure_wifi_network_registered(
          'wlan0', expected_ip='10.0.1.20', timeout_sec=5.0
      )
    self.assertTrue(ok)
    self.assertEqual(attempt[0], 2)
    joined = '\n'.join(exec_cmds)
    self.assertIn('captive_portal_mode 0', joined)
    self.assertIn('cmd wifi connect-network AndroidWifi open', joined)
    self.assertIn('224.0.0.0/4', joined)

    # Verify run_android_emulator invokes ensure_wifi_network_registered.
    node.start_emulator = MagicMock(return_value=True)
    node.install_chiptool = MagicMock(return_value=True)
    node.start_pty_bridge = MagicMock(return_value=True)
    node.ensure_pty_bridge_healthy = MagicMock(return_value=True)
    node.setup_guest_wifi = MagicMock(return_value='10.0.1.20')
    node.ensure_wifi_network_registered = MagicMock(return_value=True)
    res = node.run_android_emulator(timeout_sec=5.0, bt_port=23458)
    self.assertEqual(res.get('status'), 'success')
    node.ensure_wifi_network_registered.assert_called_once()

  def test_run_merges_xvnc_list_environment_with_dict(self):
    """Regression: XvncCapability returns list environment ['DISPLAY=:0']."""
    xvnc_like_cap = SimpleNamespace(
        name='Xvnc',
        get_docker_run_args=lambda node: {
            'environment': ['DISPLAY=:0', 'XAUTHORITY=/tmp/.Xauth'],
            'volumes': ['/tmp/.X11-unix/X0:/tmp/.X11-unix/X0'],
        },
        enable_capability=MagicMock(),
        disable_capability=MagicMock(),
        description={'display_id': 0},
    )
    dict_env_cap = SimpleNamespace(
        name='CustomEnv',
        get_docker_run_args=lambda node: {'environment': {'CUSTOM_VAR': 'yes'}},
        enable_capability=MagicMock(),
        disable_capability=MagicMock(),
        description={},
    )
    node = AndroidDockerNode(
        self.mock_client, capabilities=[xvnc_like_cap, dict_env_cap]
    )
    node.run(environment={'CALLER_ENV': '1'})
    self.mock_client.containers.run.assert_called_once()
    run_kwargs = self.mock_client.containers.run.call_args[1]
    env = run_kwargs['environment']
    self.assertIsInstance(env, dict)
    self.assertEqual(env['DISPLAY'], ':0')
    self.assertEqual(env['XAUTHORITY'], '/tmp/.Xauth')
    self.assertEqual(env['CUSTOM_VAR'], 'yes')
    self.assertEqual(env['CALLER_ENV'], '1')
    self.assertEqual(env['ANDROID_SERIAL'], 'emulator-5554')
    self.assertIn('/tmp/.X11-unix/X0:/tmp/.X11-unix/X0', run_kwargs['volumes'])

  def test_wait_for_chiptool_commissioning_separate_line_chip_error(self):
    """Regression: grep -E must preserve separate-line CHIP Error messages."""
    import re

    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    def make_grep_exec(raw_logcat: str):
      def fake_exec(cmd, **kwargs):
        del kwargs
        cmd_str = str(cmd)
        if 'grep -E' in cmd_str:
          m = re.search(r"grep -E '([^']+)'", cmd_str)
          self.assertIsNotNone(m, f'Missing grep -E pattern in {cmd_str}')
          pat = re.compile(m.group(1))
          matched = [
              line for line in raw_logcat.splitlines() if pat.search(line)
          ]
          return SimpleNamespace(
              exit_code=0 if matched else 1,
              output=('\n'.join(matched) + '\n').encode('utf-8'),
          )
        return SimpleNamespace(exit_code=0, output=b'ok\n')

      return fake_exec

    # Separate-line CHIP Error 0x00000032 before onCommissioningComplete -> fail
    raw_err_logcat = (
        'E CHIP: CHIP Error 0x00000032: Timeout\n'
        'D CHIP: onCommissioningComplete for nodeId 1\n'
    )
    self.mock_container.exec_run = make_grep_exec(raw_err_logcat)
    res_fail = node._wait_for_chiptool_commissioning(timeout_sec=1.0)
    self.assertEqual(res_fail['status'], 'failed')
    self.assertIn('CHIP Error 0x00000032', res_fail['logcat'])

    # Both 0x00000000 and non-zero 0x00000032 -> must still fail
    raw_mixed = (
        'D CHIP: CHIP Error 0x00000000: Success\n'
        'E CHIP: CHIP Error 0x00000032: Timeout\n'
        'D CHIP: onCommissioningComplete for nodeId 1\n'
    )
    self.mock_container.exec_run = make_grep_exec(raw_mixed)
    res_mixed = node._wait_for_chiptool_commissioning(timeout_sec=1.0)
    self.assertEqual(res_mixed['status'], 'failed')

    # Only 0x00000000 (CHIP_NO_ERROR) -> success
    raw_ok = (
        'D CHIP: CHIP Error 0x00000000: Success\n'
        'D CHIP: onCommissioningComplete for nodeId 1: 0\n'
    )
    self.mock_container.exec_run = make_grep_exec(raw_ok)
    res_ok = node._wait_for_chiptool_commissioning(timeout_sec=1.0)
    self.assertEqual(res_ok['status'], 'success')
    self.assertEqual(res_ok['commissioned_node_id'], 1)

    # Real Android logcat with expected GetClock_RealTimeMS() 0x0000006C
    # fallback and retried Sigma1 timeout before ": success" -> success
    raw_android_success = (
        'E CTL     : Session establishment failed for <0000000000000001, 1>, '
        'error: src/protocols/secure_channel/CASESession.cpp:619: '
        'CHIP Error 0x00000032: Timeout.  Next retry expected\n'
        'E SC      : The device does not support GetClock_RealTimeMS() API: '
        'src/system/SystemClock.cpp:125: CHIP Error 0x0000006C: Required '
        'feature not supported by this configuration.\n'
        'I CTL     : Commissioning complete for node ID '
        '0x0000000000000001: success\n'
    )
    self.mock_container.exec_run = make_grep_exec(raw_android_success)
    res_android = node._wait_for_chiptool_commissioning(timeout_sec=1.0)
    self.assertEqual(res_android['status'], 'success')
    self.assertEqual(res_android['commissioned_node_id'], 1)

    # Explicit C++ commissioning failure status -> failed
    raw_cpp_fail = (
        'E SC      : The device does not support GetClock_RealTimeMS() API: '
        'src/system/SystemClock.cpp:125: CHIP Error 0x0000006C: Required '
        'feature not supported by this configuration.\n'
        'I CTL     : Commissioning complete for node ID '
        '0x0000000000000001: CHIP Error 0x00000032: Timeout\n'
    )
    self.mock_container.exec_run = make_grep_exec(raw_cpp_fail)
    res_cpp_fail = node._wait_for_chiptool_commissioning(timeout_sec=1.0)
    self.assertEqual(res_cpp_fail['status'], 'failed')
    self.assertIsNone(res_cpp_fail['commissioned_node_id'])

    # Benign GetClock_RealTimeMS() 0x0000006C alongside bare completion marker
    raw_getclock_bare = (
        'E SC      : The device does not support GetClock_RealTimeMS() API: '
        'src/system/SystemClock.cpp:125: CHIP Error 0x0000006C: Required '
        'feature not supported by this configuration.\n'
        'D CHIP: Device commissioning completed for nodeId 1\n'
    )
    self.mock_container.exec_run = make_grep_exec(raw_getclock_bare)
    res_bare_ok = node._wait_for_chiptool_commissioning(timeout_sec=1.0)
    self.assertEqual(res_bare_ok['status'], 'success')
    self.assertEqual(res_bare_ok['commissioned_node_id'], 1)

    # Non-zero error code on onCommissioningComplete -> must fail with None
    raw_nonzero_cb = 'D CHIP: onCommissioningComplete for nodeId 1: 50\n'
    self.mock_container.exec_run = make_grep_exec(raw_nonzero_cb)
    res_nonzero_cb = node._wait_for_chiptool_commissioning(timeout_sec=1.0)
    self.assertEqual(res_nonzero_cb['status'], 'failed')
    self.assertIsNone(res_nonzero_cb['commissioned_node_id'])

    # Benign CHIP Error 0x0000006C followed by onCommissioningComplete : 0
    raw_benign_with_cb = (
        'E CHIP: [DL] GetClock_RealTimeMS() failed: '
        'CHIP Error 0x0000006C: Unsupported CHIP Feature\n'
        'D CHIP: onCommissioningComplete for nodeId 1: 0\n'
    )
    self.mock_container.exec_run = make_grep_exec(raw_benign_with_cb)
    res_benign_cb = node._wait_for_chiptool_commissioning(timeout_sec=1.0)
    self.assertEqual(res_benign_cb['status'], 'success')
    self.assertEqual(res_benign_cb['commissioned_node_id'], 1)

  def test_identifier_validation_and_shell_safety(self):
    """Validates structured identifiers and shell quoting across helpers."""
    # __init__ rejects malformed identifiers
    for bad_avd in ('', '../etc', 'avd;id', '-flag', 'avd$(id)'):
      with self.assertRaises(ValueError):
        AndroidDockerNode(self.mock_client, avd_name=bad_avd)
    for bad_tap in ('', 'tap0;id', 'a' * 16, '../tap0', '-tap0'):
      with self.assertRaises(ValueError):
        AndroidDockerNode(self.mock_client, tap_interface=bad_tap)
    for bad_mac in ('', '02:00:00:00:00:01;id', 'not-a-mac'):
      with self.assertRaises(ValueError):
        AndroidDockerNode(self.mock_client, mac_address=bad_mac)
    for bad_ip in ('', '10.0.1.5;id', '999.0.0.1', '10.0.1.5/24'):
      with self.assertRaises(ValueError):
        AndroidDockerNode(self.mock_client, ipv4_addr=bad_ip)
    for bad_port in (0, -1, 65536, True):
      with self.assertRaises(ValueError):
        AndroidDockerNode(self.mock_client, adb_port=bad_port)

    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    # setup_tap_device rejects unsafe interface
    with self.assertRaises(ValueError):
      node.setup_tap_device('tap0; rm -rf /')

    # _clean_avd_locks_and_runtime & _launch_emulator_process reject mutated avd
    node.avd_name = "Pixel 6'API_34"
    with self.assertRaises(ValueError):
      node._clean_avd_locks_and_runtime()
    with self.assertRaises(ValueError):
      node._launch_emulator_process()
    node.avd_name = 'Pixel_6_API_34'

    # start_screen_recording validates size parameter
    for bad_size in ('720x1280;id', '0x100', '1080', '720x1280 --foo'):
      with self.assertRaises(ValueError):
        node.start_screen_recording('test.mp4', size=bad_size)
    rec = node.start_screen_recording('ok.mp4', size='720x1280')
    self.assertTrue(rec['started'])
    self.assertIn(
        '--size 720x1280', str(self.mock_container.exec_run.call_args[0][0])
    )
    node._active_screen_recording = None

    # start_pty_bridge validates host_ip, bt_port, bind_id
    with self.assertRaises(ValueError):
      node.start_pty_bridge(bt_port=0)
    with self.assertRaises(ValueError):
      node.start_pty_bridge(bt_port=23458, host_ip='10.0.2.2;id')
    with self.assertRaises(ValueError):
      node.start_pty_bridge(bt_port=23458, bind_id='hci0;reboot')

    # interface & IP validation across guest Wi-Fi helpers
    with self.assertRaises(ValueError):
      node.get_guest_wlan_mac('wlan0;id')
    with self.assertRaises(ValueError):
      node._apply_guest_wifi_routes('wlan0;id', '10.0.1.5')
    with self.assertRaises(ValueError):
      node._apply_guest_wifi_routes('wlan0', '10.0.1.5;id')
    with self.assertRaises(ValueError):
      node._ensure_guest_wifi_ready('wlan0;id')
    with self.assertRaises(ValueError):
      node.setup_guest_wifi('wlan0;id')
    with self.assertRaises(ValueError):
      node.ensure_wifi_network_registered('wlan0', expected_ip='10.0.1.5;id')

    # package, permission, activity, and extra key/value safety
    with self.assertRaises(ValueError):
      node.grant_app_runtime_permissions('com.bad;id')
    with self.assertRaises(ValueError):
      node.grant_app_runtime_permissions(
          'com.example.app', permissions=['android.permission.CAMERA;id']
      )
    with self.assertRaises(ValueError):
      node.start_app_activity('com.example.app/.Main;id')
    with self.assertRaises(ValueError):
      node.start_app_activity(
          'com.example.app/.Main', extras={'bad;key': 'val'}
      )

    issued = []
    self.mock_container.exec_run = lambda cmd, **kw: (
        issued.append(cmd) or SimpleNamespace(exit_code=0, output=b'ok\n')
    )
    self.assertTrue(
        node.start_app_activity(
            'com.example.app/.MainActivity',
            extras={'secret': "a'; $(id) \"b\""},
        )
    )
    self.assertEqual(
        self._guest_extras(issued[-1]),
        {'secret': "a'; $(id) \"b\""},
    )

    # _chiptool_logcat_contains safely quotes metacharacters and leading '-'
    issued.clear()
    needle = "-v'; $(reboot) \""
    self.mock_container.exec_run = lambda cmd, **kw: (
        issued.append(cmd)
        or SimpleNamespace(exit_code=0, output=needle.encode('utf-8'))
    )
    self.assertTrue(node._chiptool_logcat_contains(needle))
    host_argv = shlex.split(issued[0])
    self.assertEqual(host_argv[:2], ['adb', 'shell'])
    self.assertEqual(len(host_argv), 3)
    guest_parts = shlex.split(host_argv[2])
    self.assertEqual(guest_parts[-2:], ['--', needle])

    # run_chiptool_ble_wifi_commission quotes SSID/PSK with spaces & metachars
    issued.clear()
    self.mock_container.exec_run = lambda cmd, **kw: (
        issued.append(cmd) or SimpleNamespace(exit_code=0, output=b'ok\n')
    )
    node.run_chiptool_ble_wifi_commission(
        node_id='0x10',
        ssid='My Home AP',
        psk="p@ss'word; $(id)",
        chip_tool_bin='/opt/chip-tool',
    )
    argv = shlex.split(issued[-1])
    self.assertEqual(
        argv,
        [
            '/opt/chip-tool',
            'pairing',
            'ble-wifi',
            '16',
            'My Home AP',
            "p@ss'word; $(id)",
            '20202021',
            '3840',
            '--ble-controller',
            '0',
            '--bypass-attestation-verifier',
            'true',
        ],
    )

  def test_dockerfile_android_runner_uses_sdk_adb_without_apt_adb(self):
    """Dockerfile.android_runner must omit apt adb and prepend SDK PATH."""
    dockerfile_path = os.path.join(
        _REPO_ROOT, 'cirque', 'nodes', 'Dockerfile.android_runner'
    )
    with open(dockerfile_path, 'r', encoding='utf-8') as fp:
      content = fp.read()

    # Apt must not install Ubuntu's stale `adb` package (prevents dual-adb
    # port-5037 version wedges with /opt/android/sdk/platform-tools/adb).
    apt_tokens = []
    in_apt = False
    for raw_line in content.splitlines():
      line = raw_line.strip()
      if not line or line.startswith('#'):
        continue
      if 'apt-get install' in line:
        in_apt = True
      if in_apt:
        cleaned = line.rstrip('\\').strip()
        apt_tokens.extend(cleaned.split())
        if not line.endswith('\\'):
          in_apt = False
    self.assertNotIn('adb', apt_tokens)

    # ENV PATH must prepend /opt/android/sdk/platform-tools before $PATH.
    path_lines = [
        line.strip()
        for line in content.splitlines()
        if line.strip().startswith('ENV PATH=')
    ]
    self.assertTrue(
        path_lines, 'Expected ENV PATH= in Dockerfile.android_runner'
    )
    path_val = path_lines[-1].split('=', 1)[1].strip('"\'')
    parts = path_val.split(':')
    self.assertEqual(parts[0], '/opt/android/sdk/platform-tools')
    self.assertTrue(
        parts[-1] in ('$PATH', '${PATH}'),
        f'Expected $PATH at end of ENV PATH, got {path_val!r}',
    )
    self.assertIn('ENV ANDROID_HOME=/opt/android/sdk', content)
    self.assertIn('ENV ANDROID_SDK_ROOT=/opt/android/sdk', content)

  def test_adb_timeout_helpers_and_shell_safety(self):
    """Verifies timeout calculation, clamping >=1, idempotence, and quoting."""
    from cirque.nodes.androiddockernode import (
        _compute_adb_timeout,
        _wrap_adb_timeout,
    )

    self.assertEqual(_compute_adb_timeout(15), 15)
    self.assertEqual(_compute_adb_timeout(0), 1)
    self.assertEqual(_compute_adb_timeout(-5), 1)

    with patch('cirque.nodes.androiddockernode.time.time', return_value=100.0):
      self.assertEqual(_compute_adb_timeout(15, deadline=104.8), 4)
      self.assertEqual(_compute_adb_timeout(60, deadline=112.2), 12)
      self.assertEqual(_compute_adb_timeout(15, deadline=100.2), 1)
      self.assertEqual(_compute_adb_timeout(15, deadline=95.0), 1)

    # Untimed adb commands get prefixed; timed and non-adb pass through.
    self.assertEqual(
        _wrap_adb_timeout('adb shell getprop sys.boot_completed', 15),
        'timeout 15 adb shell getprop sys.boot_completed',
    )
    self.assertEqual(
        _wrap_adb_timeout('timeout 10 adb shell pidof pty_bridge', 15),
        'timeout 10 adb shell pidof pty_bridge',
    )
    self.assertEqual(_wrap_adb_timeout('ps -ef', 10), 'ps -ef')
    self.assertEqual(_wrap_adb_timeout('ss -ltnp', 10), 'ss -ltnp')

    # Metacharacters in quoted arguments stay a single argv token under shlex.
    tricky_path = "/tmp/dir with space/pty'; $(id)"
    wrapped = _wrap_adb_timeout(
        f'adb push {shlex.quote(tricky_path)} /data/local/tmp/pty_bridge', 30
    )
    self.assertEqual(
        shlex.split(wrapped),
        [
            'timeout',
            '30',
            'adb',
            'push',
            tricky_path,
            '/data/local/tmp/pty_bridge',
        ],
    )

  def test_wait_for_boot_bounds_all_adb_calls_and_respects_deadline(self):
    """Every adb call in wait_for_boot is timeout-wrapped within deadline."""
    import re

    timeout_adb_re = re.compile(r'^timeout (\d+) adb ')

    # Case 1: Successful boot path wraps getprop, root, wait-for-device,
    # setenforce, pm path, and dismiss_system_dialogs (including tap).
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    boot_cmds = []

    def fake_exec_success(cmd, **kwargs):
      del kwargs
      cmd_str = str(cmd)
      boot_cmds.append(cmd_str)
      if 'sys.boot_completed' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'1\n')
      if 'pm path android' in cmd_str:
        return SimpleNamespace(
            exit_code=0,
            output=b'package:/system/framework/framework-res.apk\n',
        )
      if 'dumpsys window windows' in cmd_str:
        return SimpleNamespace(
            exit_code=0, output=b'Window{1 u0 Application Error: com.test}\n'
        )
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec_success
    with patch('cirque.nodes.androiddockernode.time.sleep'):
      self.assertTrue(node.wait_for_boot(timeout_sec=420.0))

    adb_cmds = [c for c in boot_cmds if 'adb ' in c]
    self.assertGreaterEqual(len(adb_cmds), 7)
    for cmd in adb_cmds:
      m = timeout_adb_re.match(cmd)
      self.assertIsNotNone(m, f'Untimed adb command in wait_for_boot: {cmd!r}')
      self.assertGreaterEqual(int(m.group(1)), 1)
    self.assertTrue(any('getprop sys.boot_completed' in c for c in adb_cmds))
    self.assertTrue(any(c.endswith(' adb root') for c in adb_cmds))
    self.assertTrue(any('adb wait-for-device' in c for c in adb_cmds))
    self.assertTrue(any('adb shell setenforce 0' in c for c in adb_cmds))
    self.assertTrue(any('adb shell pm path android' in c for c in adb_cmds))
    self.assertTrue(any('hide_error_dialogs 1' in c for c in adb_cmds))
    self.assertTrue(any('input tap 537 730' in c for c in adb_cmds))

    # Case 2: Wedged adb server (every call hits its timeout and returns 124)
    # must shrink per-call timeouts to remaining budget and terminate cleanly.
    clock = [1000.0]
    deadline = 1045.0
    wedged_calls = []

    def fake_time():
      return clock[0]

    def fake_sleep(sec):
      clock[0] += float(sec)

    def fake_exec_wedged(cmd, **kwargs):
      del kwargs
      cmd_str = str(cmd)
      start_t = clock[0]
      m = timeout_adb_re.match(cmd_str)
      if m:
        sec = int(m.group(1))
        wedged_calls.append((start_t, sec, cmd_str))
        clock[0] += sec
        return SimpleNamespace(exit_code=124, output=b'')
      if 'adb ' in cmd_str:
        self.fail(f'Untimed adb command on wedged path: {cmd_str!r}')
      return SimpleNamespace(exit_code=0, output=b'')

    self.mock_container.exec_run = fake_exec_wedged
    with (
        patch(
            'cirque.nodes.androiddockernode.time.time', side_effect=fake_time
        ),
        patch(
            'cirque.nodes.androiddockernode.time.sleep', side_effect=fake_sleep
        ),
    ):
      self.assertFalse(node.wait_for_boot(timeout_sec=45.0, max_restarts=1))

    self.assertTrue(wedged_calls)
    # All loop calls before deadline must respect remaining budget.
    loop_calls = [c for c in wedged_calls if c[0] < deadline]
    self.assertTrue(loop_calls)
    for start_t, sec, cmd_str in loop_calls:
      remaining = deadline - start_t
      self.assertLessEqual(
          sec,
          max(1, int(remaining)),
          f'Command {cmd_str!r} exceeded remaining {remaining:.1f}s',
      )
    # Progress and final failure adb devices -l calls must both be bounded.
    self.assertTrue(
        any('adb devices -l' in cmd for _, _, cmd in wedged_calls),
        f'Expected bounded adb devices -l in {wedged_calls}',
    )
    # Final diagnostic call runs once after deadline (<= 10s), never unbounded.
    post_deadline = [c for c in wedged_calls if c[0] >= deadline]
    self.assertEqual(len(post_deadline), 1)
    self.assertEqual(post_deadline[0][2], 'timeout 10 adb devices -l')

  def test_start_pty_bridge_and_adb_text_wrap_all_blocking_adb_calls(self):
    """Blocking adb calls in start_pty_bridge and _adb_text are timed."""
    import re

    timeout_adb_re = re.compile(r'^timeout (\d+) adb ')
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container

    # Direct _adb_text checks: wrap untimed adb, keep timed & non-adb intact.
    text_cmds = []
    self.mock_container.exec_run = lambda cmd, **kw: (
        text_cmds.append(str(cmd))
        or SimpleNamespace(exit_code=0, output=b'ok\n')
    )
    node._adb_text('adb shell id')
    node._adb_text('timeout 15 adb shell dumpsys bluetooth_manager')
    node._adb_text('ps -ef')
    node._adb_text('ss -ltnp')
    self.assertEqual(
        text_cmds,
        [
            'timeout 10 adb shell id',
            'timeout 15 adb shell dumpsys bluetooth_manager',
            'ps -ef',
            'ss -ltnp',
        ],
    )

    # Full start_pty_bridge execution (forcing fallback push and bt_vhci fd
    # inspection, plus mid-poll bluetooth_manager enable).
    pty_calls = []
    push_count = [0]
    bt_polls = [0]

    def fake_exec(cmd, **kwargs):
      detach = bool(kwargs.get('detach', False))
      cmd_str = str(cmd)
      pty_calls.append((cmd_str, detach))
      if 'adb push' in cmd_str:
        push_count[0] += 1
        return SimpleNamespace(
            exit_code=1 if push_count[0] == 1 else 0, output=b''
        )
      if 'adb shell id' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'uid=0(root)\n')
      if 'readlink' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'/dev/pts/2\n')
      if 'pidof pty_bridge' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'4321\n')
      if 'pidof bt_vhci_forwarder' in cmd_str:
        return SimpleNamespace(exit_code=0, output=b'777\n')
      if 'dumpsys bluetooth_manager' in cmd_str:
        bt_polls[0] += 1
        if bt_polls[0] < 18:
          return SimpleNamespace(exit_code=0, output=b'  state: TURNING_ON\n')
        return SimpleNamespace(exit_code=0, output=b'  state: ON\n')
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec
    bt_patch_target = (
        'cirque.capabilities.bluetoothcapability.'
        'BlueToothCapability.get_or_start_virtual_server'
    )
    with (
        patch.object(
            node, 'ensure_pty_bridge_binary', return_value='/tmp/pty_bridge'
        ),
        patch(bt_patch_target) as mock_get_server,
        patch('cirque.nodes.androiddockernode.time.sleep'),
    ):
      mock_get_server.return_value.get_controller.return_value = MagicMock()
      self.assertTrue(node.start_pty_bridge(bt_port=23458, host_ip='10.0.2.2'))

    blocking_adb = [
        cmd for cmd, detach in pty_calls if not detach and 'adb ' in cmd
    ]
    detached_adb = [
        cmd for cmd, detach in pty_calls if detach and 'adb ' in cmd
    ]
    self.assertEqual(len(detached_adb), 1)
    self.assertFalse(detached_adb[0].startswith('timeout '))
    self.assertGreaterEqual(len(blocking_adb), 12)
    for cmd in blocking_adb:
      m = timeout_adb_re.match(cmd)
      self.assertIsNotNone(
          m, f'Untimed blocking adb call in start_pty_bridge: {cmd!r}'
      )
      self.assertGreaterEqual(int(m.group(1)), 1)
    self.assertTrue(any('adb push' in c for c in blocking_adb))
    self.assertTrue(any('chmod 755' in c for c in blocking_adb))
    self.assertTrue(any('adb root' in c for c in blocking_adb))
    self.assertTrue(any('setenforce 0' in c for c in blocking_adb))
    self.assertTrue(any('ls -l /proc/777/fd' in c for c in blocking_adb))
    self.assertTrue(
        any('cmd bluetooth_manager enable' in c for c in blocking_adb)
    )

  def test_pty_bridge_polling_enforces_wall_clock_deadlines(self):
    """uid=0 and _launch_pty_bridge_until_pty loops stop at wall deadlines."""
    # 1. uid=0 polling in start_pty_bridge exits early and caps timeout.
    node = AndroidDockerNode(self.mock_client)
    node.container = self.mock_container
    clock = [1000.0]
    id_cmds = []

    def fake_time():
      return clock[0]

    def fake_exec_root(cmd, **kwargs):
      del kwargs
      cmd_str = str(cmd)
      if 'adb shell id' in cmd_str:
        id_cmds.append(cmd_str)
        # First poll at t=1000 (15s left -> timeout 10), then jump to t=1010.5
        # (4.5s left -> timeout 4), then jump past t=1015 deadline.
        if len(id_cmds) == 1:
          clock[0] = 1010.5
        else:
          clock[0] = 1016.0
        return SimpleNamespace(exit_code=0, output=b'uid=2000(shell)\n')
      return SimpleNamespace(exit_code=0, output=b'ok\n')

    self.mock_container.exec_run = fake_exec_root
    with (
        patch.object(
            node, 'ensure_pty_bridge_binary', return_value='/tmp/pty_bridge'
        ),
        patch.object(
            node, '_launch_pty_bridge_until_pty', return_value=(False, '')
        ),
        patch.object(node, 'archive_bluetooth_diagnostics'),
        patch('cirque.nodes.androiddockernode.time.sleep'),
        patch(
            'cirque.nodes.androiddockernode.time.time', side_effect=fake_time
        ),
    ):
      self.assertFalse(node.start_pty_bridge(bt_port=23458, host_ip='10.0.2.2'))

    self.assertEqual(
        id_cmds,
        ['timeout 10 adb shell id', 'timeout 4 adb shell id'],
    )

    # 2. _launch_pty_bridge_until_pty exits each attempt early and caps timeout.
    attempt_clock = [2000.0]
    poll_cmds = []

    def fake_attempt_time():
      return attempt_clock[0]

    def fake_exec_launch(cmd, **kwargs):
      del kwargs
      cmd_str = str(cmd)
      if 'readlink /dev/bluetooth0' in cmd_str:
        poll_cmds.append(cmd_str)
        # Advance 6.5s so cat/pidof see 3.5s remaining (timeout 3).
        attempt_clock[0] += 6.5
        return SimpleNamespace(exit_code=0, output=b'/dev/null\n')
      if 'cat /data/local/tmp/pty_bridge.log' in cmd_str:
        poll_cmds.append(cmd_str)
        return SimpleNamespace(exit_code=0, output=b'connecting...\n')
      if 'pidof pty_bridge' in cmd_str:
        poll_cmds.append(cmd_str)
        # Push past the 10s attempt deadline so the attempt exits after 1 poll.
        attempt_clock[0] += 5.0
        return SimpleNamespace(exit_code=0, output=b'1234\n')
      return SimpleNamespace(exit_code=0, output=b'')

    self.mock_container.exec_run = fake_exec_launch
    with (
        patch('cirque.nodes.androiddockernode.time.sleep'),
        patch(
            'cirque.nodes.androiddockernode.time.time',
            side_effect=fake_attempt_time,
        ),
    ):
      ok, rl_out = node._launch_pty_bridge_until_pty('/data/local/tmp/pty')

    self.assertFalse(ok)
    self.assertEqual(rl_out, '/dev/null')
    # 3 attempts x 1 poll each (far below 3 x 20 = 60 polls).
    self.assertEqual(len(poll_cmds), 9)
    self.assertEqual(
        poll_cmds[:3],
        [
            'timeout 10 adb shell readlink /dev/bluetooth0',
            'timeout 3 adb shell cat /data/local/tmp/pty_bridge.log '
            '2>/dev/null',
            'timeout 3 adb shell pidof pty_bridge',
        ],
    )


class TestBtTcpRelayReadiness(unittest.TestCase):
  """The container TCP-to-Unix relay is verified and relaunched if absent."""

  _PORT = 36501

  def setUp(self):
    super().setUp()
    self.node = AndroidDockerNode(MagicMock())
    self.node.container = MagicMock()
    self.node.container.exec_run = self._fake_exec
    # Whether each relay launch (1-based) ends up listening.
    self.launch_listens = lambda launch: True
    self.relay_launches = []
    self.bridge_launches = []
    # Ordered 'pkill' / 'relay' / 'bridge' launches, to assert sequencing.
    self.events = []
    self.listening = False
    self.kill_relay_on_bridge_launch = 0
    self.relay_log = b''

  def _fake_exec(self, cmd, **kwargs):
    del kwargs
    cmd_str = str(cmd)

    def ok(out=b''):
      return SimpleNamespace(exit_code=0, output=out)

    if 'pkill' in cmd_str:
      self.events.append('pkill')
      self.listening = False
      return ok()
    if 'exec python3' in cmd_str and 'bt_tcp_to_unix_relay.py' in cmd_str:
      self.events.append('relay')
      self.relay_launches.append(cmd_str)
      self.listening = self.launch_listens(len(self.relay_launches))
      return ok()
    if 'pty_bridge.log 2>&1 &' in cmd_str:
      self.events.append('bridge')
      self.bridge_launches.append(cmd_str)
      if len(self.bridge_launches) <= self.kill_relay_on_bridge_launch:
        self.listening = False
      return ok()
    if cmd_str == 'ss -ltnp':
      if not self.listening:
        return ok(b'State Recv-Q Send-Q Local Address:Port\n')
      return ok(
          b'LISTEN 0 16 127.0.0.1:36501 0.0.0.0:* '
          b'users:(("python3",pid=90,fd=3))\n'
      )
    if cmd_str == 'ps -ef':
      rows = [b'root 1 0 0 00:00 ? 00:00:00 /sbin/init\n']
      if self.listening:
        rows.append(
            b'root 90 1 0 00:00 ? 00:00:00 python3 '
            b'/dev/virtual_bt/bin/bt_tcp_to_unix_relay.py 36501 '
            b'/dev/virtual_bt/shared_hci.sock\n'
        )
      return ok(b''.join(rows))
    if 'tail -n 20 /tmp/bt_tcp_relay.log' in cmd_str:
      return ok(self.relay_log)
    if 'readlink /dev/bluetooth0' in cmd_str:
      return ok(b'/dev/pts/0\n' if self.listening else b'')
    if 'cat /data/local/tmp/pty_bridge.log' in cmd_str:
      return ok(
          b'' if self.listening else b'connect: Connection refused\n'
      )
    if 'pidof pty_bridge' in cmd_str:
      return ok(b'4127\n' if self.listening else b'')
    if 'dumpsys bluetooth_manager' in cmd_str:
      return ok(b'Bluetooth Status\n  enabled: true\n  state: ON\n')
    if 'adb shell id' in cmd_str:
      return ok(b'uid=0(root)\n')
    return ok(b'ok\n')

  def _start_pty_bridge(self):
    """Runs start_pty_bridge through the relay branch (str container id)."""
    self.node.container.id = 'cid'
    bt_patch_target = (
        'cirque.capabilities.bluetoothcapability.'
        'BlueToothCapability.get_or_start_virtual_server'
    )
    with (
        patch.object(
            self.node, 'ensure_pty_bridge_binary', return_value='/pty_bridge'
        ),
        patch(bt_patch_target, return_value=None),
        patch('cirque.nodes.androiddockernode.time.sleep'),
    ):
      return self.node.start_pty_bridge(bt_port=self._PORT)

  def test_start_pty_bridge_restarts_relay_once_before_bridge(self):
    # A relay left over from an earlier run is replaced, not trusted.
    self.listening = True
    with self.assertNoLogs(level='WARNING'):
      self.assertTrue(self._start_pty_bridge())
    self.assertEqual(self.events, ['pkill', 'relay', 'bridge'])
    self.assertIn(' 10.0.2.2 36501 android_hci0 ', self.bridge_launches[0])

  def test_start_pty_bridge_heals_relay_killed_between_attempts(self):
    self.kill_relay_on_bridge_launch = 1
    with self.assertLogs(level='WARNING') as logs:
      self.assertTrue(self._start_pty_bridge())
    self.assertEqual(
        self.events,
        ['pkill', 'relay', 'bridge', 'pkill', 'relay', 'bridge'],
    )
    self.assertIn(
        'not listening before pty_bridge attempt 2; relaunching it',
        '\n'.join(logs.output),
    )

  def test_start_pty_bridge_fails_fast_when_relay_never_listens(self):
    self.launch_listens = lambda launch: False
    self.relay_log = b'OSError: [Errno 98] Address already in use\n'
    with (
        patch.object(self.node, 'archive_bluetooth_diagnostics') as archive,
        self.assertLogs(level='WARNING') as logs,
    ):
      self.assertFalse(self._start_pty_bridge())
    self.assertEqual(self.events, ['pkill', 'relay'] * BT_TCP_RELAY_LAUNCHES)
    self.assertEqual(self.bridge_launches, [])
    archive.assert_called_once_with(reason='bt_tcp_relay_not_listening')
    joined = '\n'.join(logs.output)
    self.assertIn('bt_tcp_to_unix_relay never listened on :36501', joined)
    self.assertIn('[Errno 98] Address already in use', joined)

  def test_start_pty_bridge_stops_when_relay_cannot_be_healed(self):
    # The relay comes up once, dies under the first bridge, and stays down.
    self.launch_listens = lambda launch: launch == 1
    self.kill_relay_on_bridge_launch = 1
    with (
        patch.object(self.node, 'archive_bluetooth_diagnostics') as archive,
        self.assertLogs(level='WARNING') as logs,
    ):
      self.assertFalse(self._start_pty_bridge())
    # One heal launch, then no further (doomed) bridge attempts.
    self.assertEqual(
        self.events, ['pkill', 'relay', 'bridge', 'pkill', 'relay']
    )
    archive.assert_called_once_with(reason='pty_bridge_launch_failed')
    self.assertIn(
        'still not listening before pty_bridge attempt 2',
        '\n'.join(logs.output),
    )

  def test_relay_ready_on_first_launch(self):
    with (
        patch('cirque.nodes.androiddockernode.time.sleep'),
        self.assertNoLogs(level='WARNING'),
    ):
      self.assertTrue(self.node._ensure_bt_tcp_relay(self._PORT, restart=True))
    self.assertEqual(len(self.relay_launches), 1)
    self.assertIn(
        '/dev/virtual_bt/bin/bt_tcp_to_unix_relay.py 36501 '
        '/dev/virtual_bt/shared_hci.sock > /tmp/bt_tcp_relay.log 2>&1',
        self.relay_launches[0],
    )

  def test_relay_listening_matches_only_loopback_listener_on_port(self):
    rows = {
        'neighbour ports': (
            b'LISTEN 0 16 127.0.0.1:3650 0.0.0.0:*\n'
            b'LISTEN 0 16 127.0.0.1:136501 0.0.0.0:*\n'
            b'LISTEN 0 16 127.0.0.1:365010 0.0.0.0:*\n'
        ),
        'other address': b'LISTEN 0 16 0.0.0.0:36501 0.0.0.0:*\n',
        'not listening': (
            b'ESTAB 0 0 127.0.0.1:36501 127.0.0.1:40000\n'
            b'FIN-WAIT-2 0 0 127.0.0.1:36501 127.0.0.1:40002\n'
        ),
    }
    for name, out in rows.items():
      with self.subTest(name):
        self.node.container.exec_run = MagicMock(
            return_value=SimpleNamespace(exit_code=0, output=out)
        )
        self.assertFalse(self.node._bt_tcp_relay_listening(self._PORT))
    def positive_exec(cmd, **kwargs):
      del kwargs
      if str(cmd) == 'ss -ltnp':
        return SimpleNamespace(
            exit_code=0,
            output=(
                b'LISTEN 0 16 127.0.0.1:36501 0.0.0.0:* '
                b'users:(("python3",pid=90,fd=3))\n'
            ),
        )
      if str(cmd) == 'ps -ef':
        return SimpleNamespace(
            exit_code=0,
            output=(
                b'root 90 1 0 00:00 ? 00:00:00 python3 '
                b'/dev/virtual_bt/bin/bt_tcp_to_unix_relay.py 36501 '
                b'/dev/virtual_bt/shared_hci.sock\n'
            ),
        )
      return SimpleNamespace(exit_code=0, output=b'')

    self.node.container.exec_run = positive_exec
    self.assertTrue(self.node._bt_tcp_relay_listening(self._PORT))

  def test_relay_listening_rejects_foreign_listener_and_fails_fast(self):
    def foreign_exec(cmd, **kwargs):
      cmd_str = str(cmd)
      if cmd_str == 'ss -ltnp':
        return SimpleNamespace(
            exit_code=0,
            output=(
                b'LISTEN 0 16 127.0.0.1:36501 0.0.0.0:* '
                b'users:(("python3",pid=999,fd=3))\n'
            ),
        )
      if cmd_str == 'ps -ef':
        return SimpleNamespace(
            exit_code=0,
            output=(
                b'root 999 1 0 00:00 ? 00:00:00 '
                b'python3 -m http.server 36501\n'
            ),
        )
      return self._fake_exec(cmd, **kwargs)

    self.node.container.exec_run = foreign_exec
    self.assertFalse(self.node._bt_tcp_relay_listening(self._PORT))
    with (
        patch.object(self.node, 'archive_bluetooth_diagnostics') as archive,
        self.assertLogs(level='WARNING'),
    ):
      self.assertFalse(self._start_pty_bridge())
    self.assertEqual(self.bridge_launches, [])
    archive.assert_called_once_with(reason='bt_tcp_relay_not_listening')

  def test_relay_listening_fails_closed_without_ss_pid(self):
    def no_pid_exec(cmd, **kwargs):
      del kwargs
      if str(cmd) == 'ss -ltnp':
        return SimpleNamespace(
            exit_code=0,
            output=b'LISTEN 0 16 127.0.0.1:36501 0.0.0.0:*\n',
        )
      if str(cmd) == 'ps -ef':
        return SimpleNamespace(
            exit_code=0,
            output=(
                b'root 90 1 0 00:00 ? 00:00:00 python3 '
                b'/dev/virtual_bt/bin/bt_tcp_to_unix_relay.py 36501 '
                b'/dev/virtual_bt/shared_hci.sock\n'
            ),
        )
      return SimpleNamespace(exit_code=0, output=b'')

    self.node.container.exec_run = no_pid_exec
    self.assertFalse(self.node._bt_tcp_relay_listening(self._PORT))

  def test_relay_listening_rejects_relay_for_different_port(self):
    for other_port in (b'36502', b'365010'):
      with self.subTest(other_port=other_port):
        def wrong_port_exec(cmd, port=other_port, **kwargs):
          del kwargs
          if str(cmd) == 'ss -ltnp':
            return SimpleNamespace(
                exit_code=0,
                output=(
                    b'LISTEN 0 16 127.0.0.1:36501 0.0.0.0:* '
                    b'users:(("python3",pid=90,fd=3))\n'
                ),
            )
          if str(cmd) == 'ps -ef':
            return SimpleNamespace(
                exit_code=0,
                output=(
                    b'root 90 1 0 00:00 ? 00:00:00 python3 '
                    b'/dev/virtual_bt/bin/bt_tcp_to_unix_relay.py '
                    + port
                    + b' /dev/virtual_bt/shared_hci.sock\n'
                ),
            )
          return SimpleNamespace(exit_code=0, output=b'')

        self.node.container.exec_run = wrong_port_exec
        self.assertFalse(self.node._bt_tcp_relay_listening(self._PORT))

  def test_listening_relay_is_not_relaunched_without_restart(self):
    self.listening = True
    self.assertTrue(self.node._ensure_bt_tcp_relay(self._PORT))
    self.assertEqual(self.relay_launches, [])

  def test_relay_not_ready_is_relaunched(self):
    self.launch_listens = lambda launch: launch >= 2
    self.relay_log = (
        b'bt_tcp_to_unix_relay: bind 127.0.0.1:36501 failed: '
        b'[Errno 98] Address already in use\n'
    )
    with (
        patch('cirque.nodes.androiddockernode.time.sleep'),
        self.assertLogs(level='WARNING') as logs,
    ):
      self.assertTrue(self.node._ensure_bt_tcp_relay(self._PORT, restart=True))
    self.assertEqual(len(self.relay_launches), 2)
    joined = '\n'.join(logs.output)
    self.assertIn('not listening on :36501 (launch 1 of 3)', joined)
    self.assertIn('[Errno 98] Address already in use', joined)
    self.assertNotIn('ERROR', joined)

  def test_relay_that_dies_between_attempts_is_restarted(self):
    self.listening = True
    self.kill_relay_on_bridge_launch = 1
    run_cmd = (
        '/data/local/tmp/pty_bridge /dev/bluetooth0 10.0.2.2 36501 '
        'android_hci0 > /data/local/tmp/pty_bridge.log 2>&1 &'
    )
    with (
        patch('cirque.nodes.androiddockernode.time.sleep'),
        self.assertLogs(level='WARNING') as logs,
    ):
      ok, rl_out = self.node._launch_pty_bridge_until_pty(
          run_cmd, relay_port=self._PORT
      )
    self.assertTrue(ok)
    self.assertEqual(rl_out, '/dev/pts/0')
    self.assertEqual(len(self.bridge_launches), 2)
    self.assertEqual(len(self.relay_launches), 1)
    self.assertIn(
        'not listening before pty_bridge attempt 2; relaunching it',
        '\n'.join(logs.output),
    )

  def test_relay_never_ready_fails_with_diagnostics(self):
    self.launch_listens = lambda launch: False
    self.relay_log = b'Traceback (most recent call last):\nOSError: boom\n'
    run_cmd = (
        '/data/local/tmp/pty_bridge /dev/bluetooth0 10.0.2.2 36501 '
        'android_hci0 > /data/local/tmp/pty_bridge.log 2>&1 &'
    )
    with (
        patch('cirque.nodes.androiddockernode.time.sleep'),
        self.assertLogs(level='WARNING') as logs,
    ):
      ok, _ = self.node._launch_pty_bridge_until_pty(
          run_cmd, relay_port=self._PORT
      )
    self.assertFalse(ok)
    # One heal launch; pty_bridge is never started against a dead relay.
    self.assertEqual(self.events, ['pkill', 'relay'])
    self.assertEqual(self.bridge_launches, [])
    joined = '\n'.join(logs.output)
    self.assertIn('bt_tcp_to_unix_relay never listened on :36501', joined)
    self.assertIn('not listening on :36501 (launch 1 of 1)', joined)
    self.assertIn(
        'still not listening before pty_bridge attempt 1; not launching',
        joined,
    )
    self.assertIn('container listeners on :36501: <none>', joined)
    self.assertIn('OSError: boom', joined)

  def test_relay_diagnostics_stay_quiet_without_a_relay_log(self):
    cmds = []

    def fake_exec(cmd, **kwargs):
      cmds.append(str(cmd))
      return self._fake_exec(cmd, **kwargs)

    self.node.container.exec_run = fake_exec
    diag = self.node._bt_tcp_relay_diagnostics(self._PORT)
    # No relay was launched: `tail` must not report the missing file.
    self.assertIn('sh -c "tail -n 20 /tmp/bt_tcp_relay.log 2>/dev/null"', cmds)
    self.assertIn('relay log (/tmp/bt_tcp_relay.log):\n<empty>', diag)

  def test_relay_log_is_archived(self):
    self.relay_log = b'bt_tcp_to_unix_relay: READY 127.0.0.1:36501\n'
    log_dir = tempfile.mkdtemp(prefix='relay_diag_')
    self.addCleanup(shutil.rmtree, log_dir, ignore_errors=True)

    def fake_exec(cmd, **kwargs):
      if 'tail -n 200 /tmp/bt_tcp_relay.log 2>/dev/null' in str(cmd):
        return SimpleNamespace(exit_code=0, output=self.relay_log)
      return self._fake_exec(cmd, **kwargs)

    self.node.container.exec_run = fake_exec
    saved = self.node.archive_bluetooth_diagnostics(log_dir=log_dir)
    with open(saved['bt_tcp_relay_log'], 'rb') as fp:
      self.assertEqual(fp.read(), self.relay_log)


if __name__ == '__main__':
  unittest.main()
