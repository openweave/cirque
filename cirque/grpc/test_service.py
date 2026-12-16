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
"""Hermetic unit tests for cirque.grpc.service."""

import importlib
import os
import sys
import threading
import types
import unittest
from unittest import mock


class _FakeRepeated(list):
  """Minimal protobuf repeated scalar container."""


class _Proto3Message:
  """Lightweight proto3 message stand-in supporting HasField/WhichOneof/CopyFrom."""

  _DEFAULTS = {}
  _MESSAGE_FIELDS = {}
  _ONEOFS = {}
  _STR_FIELDS = frozenset()

  def __init__(self, **kwargs):
    self._present = set()
    for name, default in self._DEFAULTS.items():
      if isinstance(default, list):
        setattr(self, name, _FakeRepeated(default))
      else:
        setattr(self, name, default)
    for name, cls in self._MESSAGE_FIELDS.items():
      setattr(self, name, cls())
    for key, val in kwargs.items():
      if key in self._STR_FIELDS and not isinstance(val, str):
        raise TypeError(f'Field {key!r} expects str, got {type(val).__name__}')
      if key in self._MESSAGE_FIELDS and val is not None:
        self._present.add(key)
        setattr(self, key, val)
      elif key in self._DEFAULTS and isinstance(self._DEFAULTS[key], list):
        setattr(self, key, _FakeRepeated(val))
      else:
        setattr(self, key, val)

  def HasField(self, name):
    return name in self._present

  def WhichOneof(self, oneof_name):
    field_name = self._ONEOFS.get(oneof_name)
    if field_name and field_name in self._present:
      return field_name
    return None

  def CopyFrom(self, other):
    for name in self._DEFAULTS:
      val = getattr(other, name)
      setattr(self, name, _FakeRepeated(val) if isinstance(val, list) else val)
    for name in self._MESSAGE_FIELDS:
      if other.HasField(name):
        self._present.add(name)
        getattr(self, name).CopyFrom(getattr(other, name))


def _build_proto_stubs():
  """Constructs faithful proto3 stub modules when *_pb2.py are not generated."""
  cap_mod = types.ModuleType('cirque.proto.capability_pb2')

  class WeaveCapability(_Proto3Message):
    _DEFAULTS = {'weave_certificate_path': '', 'target_path': ''}

  class ThreadCapability(_Proto3Message):
    _DEFAULTS = {'petition_id': 0, 'rcp_mode': False, 'daemons': []}

  class WiFiCapability(_Proto3Message):
    _DEFAULTS = {
        'use_virtual_wifi_tcp': False,
        'control_port': 0,
        'mgmt_port': 0,
        'data_port': 0,
        'mac_addr': '',
        'station_id': '',
    }

  class XvncCapability(_Proto3Message):
    _DEFAULTS = {'localhost': False, 'display_id': 0, 'docker_display_id': 0}

  class InteractiveCapability(_Proto3Message):
    _DEFAULTS = {}

  class LanAccessCapability(_Proto3Message):
    _DEFAULTS = {'internal_lan': False}

  class MountPair(_Proto3Message):
    _DEFAULTS = {'host_path': '', 'target_path': ''}

  class MountCapability(_Proto3Message):
    _DEFAULTS = {'mount_pairs': []}

  class TrafficControlCapability(_Proto3Message):
    _DEFAULTS = {'latency_ms': 0, 'loss_rate': 0}

  class BluetoothCapability(_Proto3Message):
    _DEFAULTS = {
        'num_btvirts': 0,
        'use_virtual_bt_tcp': False,
        'control_port': 0,
        'hci_port': 0,
        'phy_port': 0,
        'bd_addr': '',
    }

  for cls in (
      WeaveCapability,
      ThreadCapability,
      WiFiCapability,
      XvncCapability,
      InteractiveCapability,
      LanAccessCapability,
      MountPair,
      MountCapability,
      TrafficControlCapability,
      BluetoothCapability,
  ):
    setattr(cap_mod, cls.__name__, cls)

  dev_mod = types.ModuleType('cirque.proto.device_pb2')

  class DeviceSpecification(_Proto3Message):
    _DEFAULTS = {'device_type': '', 'base_image': ''}
    _MESSAGE_FIELDS = {
        'weave_capability': WeaveCapability,
        'thread_capability': ThreadCapability,
        'wifi_capability': WiFiCapability,
        'xvnc_capability': XvncCapability,
        'interactive_capability': InteractiveCapability,
        'lan_access_capability': LanAccessCapability,
        'mount_capability': MountCapability,
        'trafficcontrol_capability': TrafficControlCapability,
        'bluetooth_capability': BluetoothCapability,
    }
    _ONEOFS = {
        'optional_weave_capability': 'weave_capability',
        'optional_thread_capability': 'thread_capability',
        'optional_wifi_capability': 'wifi_capability',
        'optional_xvnc_capability': 'xvnc_capability',
        'optional_interactive_capability': 'interactive_capability',
        'optional_lan_access_capability': 'lan_access_capability',
        'optional_mount_capability': 'mount_capability',
        'optional_trafficcontrol_capability': 'trafficcontrol_capability',
        'optional_bluetooth_capability': 'bluetooth_capability',
    }

  class DeviceDescription(_Proto3Message):
    _DEFAULTS = {'ipv4_addr': '', 'ssid': '', 'psk': ''}

  class CirqueDevice(_Proto3Message):
    _DEFAULTS = {'device_id': '', 'device_name': ''}
    _MESSAGE_FIELDS = {
        'device_specification': DeviceSpecification,
        'device_description': DeviceDescription,
    }

  dev_mod.DeviceSpecification = DeviceSpecification
  dev_mod.DeviceDescription = DeviceDescription
  dev_mod.CirqueDevice = CirqueDevice

  svc_mod = types.ModuleType('cirque.proto.service_pb2')

  class CreateCirqueHomeRequest(_Proto3Message):
    pass

  class CreateCirqueHomeResponse(_Proto3Message):
    _DEFAULTS = {'home_id': ''}
    _STR_FIELDS = frozenset({'home_id'})

  class CreateCirqueDeviceRequest(_Proto3Message):
    _DEFAULTS = {'home_id': ''}
    _MESSAGE_FIELDS = {'specification': DeviceSpecification}

  class CreateCirqueDeviceResponse(_Proto3Message):
    _MESSAGE_FIELDS = {'device': CirqueDevice}

  class ExecuteDeviceCommandRequest(_Proto3Message):
    _DEFAULTS = {'home_id': '', 'device_id': '', 'command': '', 'streaming': False}

  class ExecuteDeviceCommandResponse(_Proto3Message):
    _DEFAULTS = {'output': ''}
    _STR_FIELDS = frozenset({'output'})

  class ListCirqueHomesRequest(_Proto3Message):
    pass

  class ListCirqueHomesResponse(_Proto3Message):
    _DEFAULTS = {'home_id': []}

  class ListCirqueHomeDevicesRequest(_Proto3Message):
    _DEFAULTS = {'home_id': ''}

  class ListCirqueHomeDevicesResponse(_Proto3Message):
    _DEFAULTS = {'devices': []}

  class QueryCirqueDeviceRequest(_Proto3Message):
    _DEFAULTS = {'home_id': '', 'device_id': ''}

  class QueryCirqueDeviceResponse(_Proto3Message):
    _MESSAGE_FIELDS = {'device': CirqueDevice}

  class StopCirqueDeviceRequest(_Proto3Message):
    _DEFAULTS = {'home_id': '', 'device_id': ''}

  class StopCirqueHomeRequest(_Proto3Message):
    _DEFAULTS = {'home_id': ''}

  class GetCirqueDeviceLogRequest(_Proto3Message):
    _DEFAULTS = {'home_id': '', 'device_id': '', 'tail': 0}

  class GetCirqueDeviceLogResponse(_Proto3Message):
    _DEFAULTS = {'log': ''}
    _STR_FIELDS = frozenset({'log'})

  for cls in (
      CreateCirqueHomeRequest,
      CreateCirqueHomeResponse,
      CreateCirqueDeviceRequest,
      CreateCirqueDeviceResponse,
      ExecuteDeviceCommandRequest,
      ExecuteDeviceCommandResponse,
      ListCirqueHomesRequest,
      ListCirqueHomesResponse,
      ListCirqueHomeDevicesRequest,
      ListCirqueHomeDevicesResponse,
      QueryCirqueDeviceRequest,
      QueryCirqueDeviceResponse,
      StopCirqueDeviceRequest,
      StopCirqueHomeRequest,
      GetCirqueDeviceLogRequest,
      GetCirqueDeviceLogResponse,
  ):
    setattr(svc_mod, cls.__name__, cls)

  grpc_pb_mod = types.ModuleType('cirque.proto.service_pb2_grpc')

  class CirqueServiceServicer:
    pass

  grpc_pb_mod.CirqueServiceServicer = CirqueServiceServicer
  grpc_pb_mod.add_CirqueServiceServicer_to_server = mock.MagicMock()

  return {
      'cirque.proto.capability_pb2': cap_mod,
      'cirque.proto.device_pb2': dev_mod,
      'cirque.proto.service_pb2': svc_mod,
      'cirque.proto.service_pb2_grpc': grpc_pb_mod,
  }


def _install_missing_grpc_deps():
  """Installs stub modules only for packages absent from the test environment."""
  injected = {}
  proto_stubs = _build_proto_stubs()
  for name, mod in proto_stubs.items():
    try:
      importlib.import_module(name)
    except ImportError:
      sys.modules[name] = mod
      injected[name] = mod

  try:
    importlib.import_module('grpc')
  except ImportError:
    grpc_mod = types.ModuleType('grpc')
    grpc_mod.server = mock.MagicMock()
    sys.modules['grpc'] = grpc_mod
    injected['grpc'] = grpc_mod

  try:
    importlib.import_module('google.rpc.code_pb2')
    importlib.import_module('google.rpc.status_pb2')
  except ImportError:
    rpc_pkg = sys.modules.setdefault('google.rpc', types.ModuleType('google.rpc'))
    code_mod = types.ModuleType('google.rpc.code_pb2')
    code_mod.OK = 0
    code_mod.INVALID_ARGUMENT = 3
    code_mod.NOT_FOUND = 5
    code_mod.ABORTED = 10
    code_mod.INTERNAL = 13
    status_mod = types.ModuleType('google.rpc.status_pb2')

    class Status:
      def __init__(self, code=0, message=''):
        if not isinstance(message, str):
          raise TypeError(
              f'Status.message must be str, got {type(message).__name__}'
          )
        self.code = code
        self.message = message

    status_mod.Status = Status
    rpc_pkg.code_pb2 = code_mod
    rpc_pkg.status_pb2 = status_mod
    sys.modules['google.rpc.code_pb2'] = code_mod
    sys.modules['google.rpc.status_pb2'] = status_mod
    injected['google.rpc.code_pb2'] = code_mod
    injected['google.rpc.status_pb2'] = status_mod

  try:
    importlib.import_module('grpc_status')
  except ImportError:
    gs_pkg = types.ModuleType('grpc_status')
    rpc_status_mod = types.ModuleType('grpc_status.rpc_status')
    rpc_status_mod.to_status = lambda st: st
    gs_pkg.rpc_status = rpc_status_mod
    sys.modules['grpc_status'] = gs_pkg
    sys.modules['grpc_status.rpc_status'] = rpc_status_mod
    injected['grpc_status'] = gs_pkg
    injected['grpc_status.rpc_status'] = rpc_status_mod

  return injected


_INJECTED_MODULES = _install_missing_grpc_deps()

from cirque.grpc import service as grpc_service  # pylint: disable=wrong-import-position
from cirque.home.home import CirqueHome  # pylint: disable=wrong-import-position
import cirque.proto.capability_pb2 as capability_pb2  # pylint: disable=wrong-import-position
import cirque.proto.device_pb2 as device_pb2  # pylint: disable=wrong-import-position
import cirque.proto.service_pb2 as service_pb2  # pylint: disable=wrong-import-position
from google.rpc import code_pb2  # pylint: disable=wrong-import-position


class _FakeContext:
  """Captures abort_with_status calls without raising."""

  def __init__(self):
    self.aborted_status = None

  def abort_with_status(self, status):
    self.aborted_status = status


class _FakeExecResult:
  """Mimics docker-py ExecResult(exit_code, output)."""

  def __init__(self, exit_code, output):
    self.exit_code = exit_code
    self.output = output


class TestCirqueGrpcService(unittest.TestCase):
  """Regression tests for CirqueService contracts, config keys, and safety."""

  def setUp(self):
    super().setUp()
    self.svc = grpc_service.CirqueService()
    self.ctx = _FakeContext()

  def test_serve_defaults_to_loopback_and_supports_overrides(self):
    """Verifies serve() binds 127.0.0.1 by default and honors overrides."""
    mock_server = mock.MagicMock()

    with (
        mock.patch.object(grpc_service.grpc, 'server', return_value=mock_server),
        mock.patch.object(
            grpc_service.service_pb2_grpc,
            'add_CirqueServiceServicer_to_server',
        ),
        mock.patch.object(grpc_service.atexit, 'register'),
        mock.patch.dict(os.environ, {}, clear=False),
    ):
      os.environ.pop('CIRQUE_GRPC_BIND_HOST', None)
      grpc_service.serve(service_port=50051)
      mock_server.add_insecure_port.assert_called_with('127.0.0.1:50051')

      mock_server.add_insecure_port.reset_mock()
      os.environ['CIRQUE_GRPC_BIND_HOST'] = '0.0.0.0'
      grpc_service.serve(service_port=50052)
      mock_server.add_insecure_port.assert_called_with('0.0.0.0:50052')

      mock_server.add_insecure_port.reset_mock()
      grpc_service.serve(service_port=50053, bind_host='::')
      mock_server.add_insecure_port.assert_called_with('[::]:50053')

      mock_server.add_insecure_port.reset_mock()
      grpc_service.serve(service_port=50054, bind_host='127.0.0.1')
      mock_server.add_insecure_port.assert_called_with('127.0.0.1:50054')

  def test_capability_config_keys_align_with_cirque_home(self):
    """Verifies gRPC config builders produce keys consumed by CirqueHome."""
    cfg = {'capability': [], 'type': 'generic_node'}
    grpc_service.add_thread_capability_to_config(
        cfg,
        capability_pb2.ThreadCapability(
            petition_id=7, rcp_mode=True, daemons=['otbr-agent']
        ),
    )
    grpc_service.add_bluetooth_capability_to_config(
        cfg,
        capability_pb2.BluetoothCapability(
            num_btvirts=3,
            use_virtual_bt_tcp=True,
            control_port=5200,
            hci_port=5201,
            phy_port=5202,
            bd_addr='11:22:33:44:55:66',
        ),
    )
    grpc_service.add_wifi_capability_to_config(
        cfg,
        capability_pb2.WiFiCapability(
            use_virtual_wifi_tcp=True,
            control_port=6200,
            mgmt_port=6201,
            data_port=6202,
        ),
    )
    grpc_service.add_lan_access_capability_to_config(
        cfg, capability_pb2.LanAccessCapability(internal_lan=True)
    )

    self.assertEqual(cfg['thread_daemon'], ['otbr-agent'])
    self.assertIsInstance(cfg['thread_daemon'], list)
    self.assertEqual(cfg['num_infs'], 3)
    self.assertEqual(cfg['virtual_bt_control_port'], 5200)
    self.assertEqual(cfg['virtual_bt_hci_port'], 5201)
    self.assertEqual(cfg['virtual_bt_phy_port'], 5202)
    self.assertEqual(cfg['wifi_control_port'], 6200)
    self.assertEqual(cfg['wifi_mgmt_port'], 6201)
    self.assertEqual(cfg['wifi_data_port'], 6202)
    self.assertEqual(cfg['docker_network'], 'internal')

    # Verify CirqueHome consumes every generated key cleanly.
    from cirque.common import container_runtime

    container_runtime.clear_runtime_cache()
    self.addCleanup(container_runtime.clear_runtime_cache)
    with mock.patch('docker.from_env', return_value=mock.MagicMock()):
      home = CirqueHome(home_id='grpc_aligned_home')
    self.addCleanup(home.destroy_home)

    with (
        mock.patch(
            'cirque.home.home.ThreadSimPipe.get_next_petition', return_value=42
        ),
        mock.patch('cirque.home.home.ThreadCapability') as m_thread,
        mock.patch('cirque.home.home.BlueToothCapability') as m_bt,
        mock.patch('cirque.home.home.WiFiCapability') as m_wifi,
    ):
      m_bt._SHARED_VIRTUAL_SERVER = None
      m_wifi._SHARED_VIRTUAL_SERVER = None
      home._make_capability('Thread', cfg)
      home._make_capability('Bluetooth', cfg)
      home._make_capability('WiFi', cfg)

    m_thread.assert_called_once_with(1, 42, daemons=['otbr-agent'], rcp=True)
    m_bt.assert_called_once_with(
        num_btvirts=3,
        use_virtual_bt_tcp=True,
        control_port=5200,
        hci_port=5201,
        phy_port=5202,
        bd_addr='11:22:33:44:55:66',
    )
    m_wifi.assert_called_once_with(
        use_virtual_wifi_tcp=True,
        auto_connect=False,
        is_ap=False,
        control_port=6200,
        mgmt_port=6201,
        data_port=6202,
        ssid=None,
        psk=None,
        ap_id=None,
        ipv4_subnet=None,
        ipv6_prefix=None,
        accept_ra=True,
    )

  def test_create_cirque_device_rejects_unset_proto3_specification(self):
    """Verifies HasField('specification') rejects unset specification message."""
    fake_home = mock.MagicMock()
    self.svc.homes['0'] = fake_home

    req = service_pb2.CreateCirqueDeviceRequest(home_id='0')
    # Proto3 submessage attribute is never None, yet HasField is False.
    self.assertIsNotNone(req.specification)
    self.assertFalse(req.HasField('specification'))

    self.svc.CreateCirqueDevice(req, self.ctx)
    self.assertIsNotNone(self.ctx.aborted_status)
    fake_home.add_device.assert_not_called()

  def test_create_query_list_stop_device_rpc_lifecycle(self):
    """Verifies CreateCirqueDevice passes aligned config and serves device RPCs."""
    fake_home = mock.MagicMock()
    device_state = {
        'name': 'node0',
        'type': 'generic_node',
        'base_image': 'generic_node:latest',
        'id': 'dev_1',
        'capability': {
            'Thread': {},
            'Bluetooth': {
                'mode': 'virtual_bt_tcp',
                'control_port': 5200,
                'hci_port': 5201,
                'phy_port': 5202,
                'bd_addr': '11:22:33:44:55:66',
            },
            'WiFi': {
                'mode': 'virtual_wifi_tcp',
                'control_port': 6200,
                'mgmt_port': 6201,
                'data_port': 6202,
                'mac_addr': '02:00:00:00:00:01',
                'station_id': 'wifi0',
            },
            'LanAccess': {},
        },
        'description': {'ipv4_addr': '10.0.1.2'},
    }
    fake_home.devices = {'dev_1': mock.MagicMock()}
    fake_home.add_device.return_value = 'dev_1'
    fake_home.get_device_state.return_value = device_state
    fake_home.get_home_devices.return_value = {'dev_1': device_state}
    self.svc.homes['0'] = fake_home

    spec = device_pb2.DeviceSpecification(
        device_type='generic_node',
        base_image='generic_node:latest',
        thread_capability=capability_pb2.ThreadCapability(
            petition_id=3, rcp_mode=True, daemons=['otbr-agent']
        ),
        bluetooth_capability=capability_pb2.BluetoothCapability(
            num_btvirts=2,
            use_virtual_bt_tcp=True,
            control_port=5200,
            hci_port=5201,
            phy_port=5202,
            bd_addr='11:22:33:44:55:66',
        ),
        wifi_capability=capability_pb2.WiFiCapability(
            use_virtual_wifi_tcp=True,
            control_port=6200,
            mgmt_port=6201,
            data_port=6202,
        ),
        lan_access_capability=capability_pb2.LanAccessCapability(
            internal_lan=True
        ),
    )
    resp = self.svc.CreateCirqueDevice(
        service_pb2.CreateCirqueDeviceRequest(home_id='0', specification=spec),
        self.ctx,
    )
    self.assertIsNone(self.ctx.aborted_status)
    self.assertEqual(resp.device.device_id, 'dev_1')
    passed_cfg = fake_home.add_device.call_args.args[0]
    self.assertEqual(passed_cfg['thread_daemon'], ['otbr-agent'])
    self.assertEqual(passed_cfg['num_infs'], 2)
    self.assertEqual(passed_cfg['virtual_bt_control_port'], 5200)
    self.assertEqual(passed_cfg['wifi_control_port'], 6200)
    self.assertEqual(passed_cfg['docker_network'], 'internal')

    list_resp = self.svc.ListCirqueHomeDevices(
        service_pb2.ListCirqueHomeDevicesRequest(home_id='0'), self.ctx
    )
    self.assertEqual(len(list_resp.devices), 1)
    query_resp = self.svc.QueryCirqueDevice(
        service_pb2.QueryCirqueDeviceRequest(home_id='0', device_id='dev_1'),
        self.ctx,
    )
    self.assertEqual(query_resp.device.device_id, 'dev_1')
    self.svc.StopCirqueDevice(
        service_pb2.StopCirqueDeviceRequest(home_id='0', device_id='dev_1'),
        self.ctx,
    )
    fake_home.stop_device.assert_called_once_with('dev_1')

  def test_get_cirque_device_log_maps_zero_tail_to_all(self):
    """Verifies proto3 uint32 tail=0 maps to 'all', positive tail preserved."""
    fake_home = mock.MagicMock()
    fake_home.devices = {'dev1': mock.MagicMock()}
    fake_home.get_device_log.return_value = 'line1\nline2\n'
    self.svc.homes['0'] = fake_home

    req_all = service_pb2.GetCirqueDeviceLogRequest(
        home_id='0', device_id='dev1', tail=0
    )
    resp_all = self.svc.GetCirqueDeviceLog(req_all, self.ctx)
    self.assertIsNone(self.ctx.aborted_status)
    self.assertEqual(resp_all.log, 'line1\nline2\n')
    fake_home.get_device_log.assert_called_with('dev1', tail='all')

    req_n = service_pb2.GetCirqueDeviceLogRequest(
        home_id='0', device_id='dev1', tail=15
    )
    self.svc.GetCirqueDeviceLog(req_n, self.ctx)
    fake_home.get_device_log.assert_called_with('dev1', tail=15)

  def test_execute_device_command_decodes_bytes_and_handles_streaming(self):
    """Verifies bytes decoding, non-zero exit abort, and streaming generator."""
    fake_home = mock.MagicMock()
    fake_home.devices = {'dev1': mock.MagicMock()}
    self.svc.homes['0'] = fake_home

    # 1. Success with raw bytes (including invalid UTF-8 byte).
    fake_home.execute_device_cmd.return_value = _FakeExecResult(
        0, b'ok:\xff\n'
    )
    resp = self.svc.ExecuteDeviceCommand(
        service_pb2.ExecuteDeviceCommandRequest(
            home_id='0', device_id='dev1', command='echo ok', streaming=False
        ),
        self.ctx,
    )
    self.assertIsNone(self.ctx.aborted_status)
    self.assertEqual(resp.output, 'ok:\ufffd\n')

    # 2. Non-zero exit code with raw bytes -> ABORTED with decoded str message.
    ctx_err = _FakeContext()
    fake_home.execute_device_cmd.return_value = _FakeExecResult(
        2, b'command failed\n'
    )
    self.svc.ExecuteDeviceCommand(
        service_pb2.ExecuteDeviceCommandRequest(
            home_id='0', device_id='dev1', command='false', streaming=False
        ),
        ctx_err,
    )
    self.assertIsNotNone(ctx_err.aborted_status)
    if hasattr(ctx_err.aborted_status, 'code'):
      code_val = ctx_err.aborted_status.code
      if isinstance(code_val, int):
        self.assertEqual(code_val, code_pb2.ABORTED)

    # 3. Streaming=True returns exit_code=None and bytes generator -> drained cleanly.
    ctx_stream = _FakeContext()
    fake_home.execute_device_cmd.return_value = _FakeExecResult(
        None, (chunk for chunk in (b'chunk1-', b'chunk2'))
    )
    resp_stream = self.svc.ExecuteDeviceCommand(
        service_pb2.ExecuteDeviceCommandRequest(
            home_id='0', device_id='dev1', command='tail -f', streaming=True
        ),
        ctx_stream,
    )
    self.assertIsNone(ctx_stream.aborted_status)
    self.assertEqual(resp_stream.output, 'chunk1-chunk2')

  def test_concurrent_home_create_list_stop_thread_safety(self):
    """Verifies RLock prevents ID collisions and double-stop KeyErrors."""
    created_ids = []
    id_lock = threading.Lock()
    barrier = threading.Barrier(8)

    def make_fake_home(home_id):
      h = mock.MagicMock()
      h.home_id = home_id
      h.devices = {}
      return h

    def creator():
      barrier.wait()
      resp = self.svc.CreateCirqueHome(None, _FakeContext())
      with id_lock:
        created_ids.append(resp.home_id)

    with mock.patch.object(grpc_service, 'CirqueHome', side_effect=make_fake_home):
      threads = [threading.Thread(target=creator) for _ in range(8)]
      for th in threads:
        th.start()
      for th in threads:
        th.join(timeout=5.0)

    self.assertEqual(sorted(int(x) for x in created_ids), list(range(8)))
    listed = self.svc.ListCirqueHomes(None, _FakeContext())
    self.assertEqual(len(listed.home_id), 8)

    # Concurrent double-stop of the same home_id: exactly one destroys, one NOT_FOUND.
    stop_barrier = threading.Barrier(2)
    ctxs = [_FakeContext(), _FakeContext()]
    target_home = self.svc.homes['0']

    def stopper(idx):
      stop_barrier.wait()
      self.svc.StopCirqueHome(
          service_pb2.StopCirqueHomeRequest(home_id='0'), ctxs[idx]
      )

    s_threads = [threading.Thread(target=stopper, args=(i,)) for i in range(2)]
    for th in s_threads:
      th.start()
    for th in s_threads:
      th.join(timeout=5.0)

    target_home.destroy_home.assert_called_once()
    aborted_count = sum(1 for c in ctxs if c.aborted_status is not None)
    self.assertEqual(aborted_count, 1)

  def test_exit_handler_guards_none_and_destroys_homes(self):
    """Verifies _exit_handler handles cirque_service=None and active homes."""
    prev_service = grpc_service.cirque_service
    try:
      grpc_service.cirque_service = None
      with mock.patch.object(grpc_service.TaskRunner, 'stop') as mock_stop:
        grpc_service._exit_handler()
      mock_stop.assert_called_once()

      svc = grpc_service.CirqueService()
      h1, h2 = mock.MagicMock(), mock.MagicMock()
      svc.homes = {'0': h1, '1': h2}
      grpc_service.cirque_service = svc
      with mock.patch.object(grpc_service.TaskRunner, 'stop') as mock_stop:
        grpc_service._exit_handler()
      h1.destroy_home.assert_called_once()
      h2.destroy_home.assert_called_once()
      self.assertEqual(svc.homes, {})
      mock_stop.assert_called_once()
    finally:
      grpc_service.cirque_service = prev_service


if __name__ == '__main__':
  unittest.main()
