# Copyright 2021 Google LLC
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
import atexit
import os
from os.path import abspath, dirname
import threading
import time
from cirque.capabilities.basecapability import BaseCapability
from cirque.common.cirquelog import CirqueLog
from cirque.common.container_runtime import (
    is_rootless_runtime,
    require_rootful_feature,
)
from cirque.common.docker_transport import (
    ensure_dbus_system_local_conf,
    prepare_container_dbus_socket,
)
import cirque.common.utils as utils
from cirque.virtual_bt.bluez_dbus_daemon import BluezDbusVirtualService
from cirque.virtual_bt.docker_hci_bridge import DockerVirtualBtManager
from cirque.virtual_bt.server import VirtualBluetoothServer

CIRQUE_ROOT = dirname(dirname(dirname(abspath(__file__))))
BLUEZ_DIR = os.path.join(CIRQUE_ROOT, 'bluez')


_BLE_ADAPTS_LIST = []


class BlueToothCapability(BaseCapability):
  """Cirque Bluetooth Capability with Virtual BT and legacy btvirt support.

  Architecture Overview:
    1. Default Mode (`use_virtual_bt_tcp=True`):
       Uses the kernel-module-free `cirque.virtual_bt` subsystem:
       - `VirtualBluetoothServer`: Host TCP server emulating HCI Command/Event,
         ACL/GATT L2CAP, and Virtual 2.4 GHz BLE advertising/scanning medium.
       - `BluezDbusVirtualService`: Per-container `org.bluez` D-Bus service
         (`Adapter1`, `Device1`, `GattManager1`, `GattService1`,
         `GattCharacteristic1`, `LEAdvertisingManager1`) attached to each
         container's isolated `/run/dbus/system_bus_socket`.
       - Preserves standard Docker bridge networking (`wlan0`, `wpan0`, `eth0`
         namespace isolation) and works on unprivileged CI runners without
         `hci_vhci.ko`.

    2. Legacy Mode (`use_virtual_bt_tcp=False` or `CIRQUE_USE_LEGACY_BTVIRT=1`):
       Uses BlueZ `btvirt -L -l2` backed by the Linux kernel `hci_vhci` driver
       and a shared host `bluetoothd` daemon with `network_mode='host'`.
       Automatically falls back to `use_virtual_bt_tcp=True` if the `btvirt`
       binary or kernel module is unavailable on the host.
  """

  BLE_ADAPTS_LIST = _BLE_ADAPTS_LIST
  _SHARED_LOCK = threading.RLock()
  _SHARED_VIRTUAL_SERVER = None
  _SHARED_DOCKER_MANAGER = None
  _SHARED_BLUEZ_DBUS = None
  _ATEXIT_REGISTERED = False

  @classmethod
  def get_or_start_virtual_server(
      cls,
      host=None,
      control_port=0,
      hci_port=0,
      phy_port=0,
      pcap_dir=None,
  ):
    """Starts or returns singleton VirtualBluetoothServer and D-Bus bridge."""
    if host is None:
      host = os.environ.get('CIRQUE_VIRTUAL_BT_HOST', '127.0.0.1')
    resolved_pcap_dir = (
        pcap_dir
        or os.environ.get('CIRQUE_PCAP_DIR')
        or os.environ.get('DEVICE_LOG_DIR')
    )
    with cls._SHARED_LOCK:
      if cls._SHARED_VIRTUAL_SERVER is None:
        server = docker_mgr = bluez_dbus = None
        try:
          server = VirtualBluetoothServer(
              host=host,
              control_port=control_port,
              hci_port=hci_port,
              phy_port=phy_port,
              pcap_dir=resolved_pcap_dir,
          )
          server.start()
          manager_host = '127.0.0.1' if host in ('0.0.0.0', '') else host
          docker_mgr = DockerVirtualBtManager(
              host=manager_host,
              control_port=server.control_port,
              hci_port=server.hci_port,
              phy_port=server.phy_port,
          )
          bluez_dbus = BluezDbusVirtualService(docker_mgr)
          bluez_dbus.start()
        except BaseException:
          # Publish the singleton only once fully started, and stop whatever
          # this call started so later calls never reuse a half-started one.
          log = CirqueLog.get_cirque_logger('bluetooth')
          if bluez_dbus is not None:
            try:
              bluez_dbus.stop()
            except Exception as exc:  # pylint: disable=broad-exception-caught
              log.debug('Rollback bluez_dbus.stop failed: %s', exc)
          if docker_mgr is not None:
            try:
              docker_mgr.stop_all()
            except Exception as exc:  # pylint: disable=broad-exception-caught
              log.debug('Rollback docker_mgr.stop_all failed: %s', exc)
          if server is not None:
            try:
              server.stop()
            except Exception as exc:  # pylint: disable=broad-exception-caught
              log.debug('Rollback server.stop failed: %s', exc)
          raise
        cls._SHARED_VIRTUAL_SERVER = server
        cls._SHARED_DOCKER_MANAGER = docker_mgr
        cls._SHARED_BLUEZ_DBUS = bluez_dbus
        if not cls._ATEXIT_REGISTERED:
          # The shared service owns a dbus-daemon child process. Stop it when
          # the interpreter exits so callers that never call
          # stop_virtual_server() (e.g. unit tests) do not orphan it.
          atexit.register(cls._stop_virtual_server_at_exit)
          cls._ATEXIT_REGISTERED = True
      elif resolved_pcap_dir:
        cls._SHARED_VIRTUAL_SERVER.enable_pcap(resolved_pcap_dir)
      return cls._SHARED_VIRTUAL_SERVER

  @classmethod
  def _stop_virtual_server_at_exit(cls):
    try:
      cls.stop_virtual_server()
    except Exception as exc:  # pylint: disable=broad-exception-caught
      CirqueLog.get_cirque_logger('bluetooth').debug(
          'stop_virtual_server at exit failed: %s', exc
      )

  @classmethod
  def stop_virtual_server(cls):
    """Stops singleton VirtualBluetoothServer, Docker HCI, and BlueZ D-Bus."""
    with cls._SHARED_LOCK:
      bluez_dbus = cls._SHARED_BLUEZ_DBUS
      cls._SHARED_BLUEZ_DBUS = None
      docker_mgr = cls._SHARED_DOCKER_MANAGER
      cls._SHARED_DOCKER_MANAGER = None
      server = cls._SHARED_VIRTUAL_SERVER
      cls._SHARED_VIRTUAL_SERVER = None
    if bluez_dbus is not None:
      bluez_dbus.stop()
    if docker_mgr is not None:
      docker_mgr.stop_all()
    if server is not None:
      server.stop()

  def __init__(
      self,
      num_btvirts=2,
      use_virtual_bt_tcp=None,
      bd_addr=None,
      *,
      control_port=0,
      hci_port=0,
      phy_port=0,
  ):
    """Initializes a Bluetooth capability instance for a Cirque DockerNode."""
    self.num_btvirts = num_btvirts
    if use_virtual_bt_tcp is None:
      legacy_env = (
          os.environ.get('CIRQUE_USE_LEGACY_BTVIRT', '0').strip().lower()
      )
      use_virtual_bt_tcp = legacy_env not in ('1', 'true', 'yes')
    self.use_virtual_bt_tcp = bool(use_virtual_bt_tcp)
    self.logger = CirqueLog.get_cirque_logger(self.__class__.__name__)
    self.virtual_bt_host = os.environ.get(
        'CIRQUE_VIRTUAL_BT_HOST', '127.0.0.1'
    )
    self.control_port = control_port
    self.hci_port = hci_port
    self.dedicated_hci_port = 0
    self.phy_port = phy_port
    self.bd_addr = bd_addr or ''
    self.ble_adapt = ''
    self.ble_adapt_id = 0
    self.pty_device_path = ''

    btvirt_bin = os.path.join(BLUEZ_DIR, 'emulator/btvirt')
    if not self.use_virtual_bt_tcp:
      require_rootful_feature(
          'Legacy Bluetooth (btvirt/hci_vhci)',
          alternative=(
              'Use default virtual BT TCP mode (use_virtual_bt_tcp=True).'
          ),
      )
    if self.use_virtual_bt_tcp or not os.path.exists(btvirt_bin):
      if not self.use_virtual_bt_tcp:
        self.logger.warning(
            'Legacy btvirt binary not found at %s; falling back to TCP'
            ' VirtualBT',
            btvirt_bin,
        )
      self.use_virtual_bt_tcp = True
      self._setup_virtual_bt_controller()
    else:
      self._run_bluetoothd()
      self._run_btvirt_infs()
      self._get_ble_controller()

  @property
  def name(self):
    return 'Bluetooth'

  @property
  def description(self):
    return {
        'ble_adapt': self.ble_adapt,
        'ble_adapt_id': self.ble_adapt_id,
        'bd_addr': self.bd_addr,
        'mode': 'virtual_bt_tcp' if self.use_virtual_bt_tcp else 'btvirt',
        'host': self.virtual_bt_host,
        'control_port': self.control_port,
        'hci_port': self.hci_port,
        'dedicated_hci_port': self.dedicated_hci_port,
        'phy_port': self.phy_port,
        'pty_device_path': self.pty_device_path,
        'hciconfig_path': (
            BlueToothCapability._SHARED_DOCKER_MANAGER.hciconfig_path
            if BlueToothCapability._SHARED_DOCKER_MANAGER
            else ''
        ),
    }

  def _setup_virtual_bt_controller(self):
    server_was_running = BlueToothCapability._SHARED_VIRTUAL_SERVER is not None
    server = self.get_or_start_virtual_server(
        host=self.virtual_bt_host,
        control_port=self.control_port,
        hci_port=self.hci_port,
        phy_port=self.phy_port,
    )
    self.control_port = server.control_port
    self.hci_port = server.hci_port
    self.phy_port = server.phy_port

    idx = 0
    while f'hci{idx}' in BlueToothCapability.BLE_ADAPTS_LIST:
      idx += 1
    self.ble_adapt_id = idx
    self.ble_adapt = f'hci{idx}'
    BlueToothCapability.BLE_ADAPTS_LIST.append(self.ble_adapt)
    # A controller that already exists under this id belongs to someone else
    # (create_controller returns it as is); never tear it down on rollback.
    get_controller = getattr(server, 'get_controller', None)
    owns_controller = (
        get_controller is None or get_controller(self.ble_adapt) is None
    )

    try:
      ctrl = server.create_controller(
          controller_id=self.ble_adapt,
          bd_addr=self.bd_addr if self.bd_addr else None,
          dedicated_port=True,
      )
      self.bd_addr = ctrl.state.bd_addr
      self.dedicated_hci_port = ctrl.dedicated_hci_port

      if BlueToothCapability._SHARED_DOCKER_MANAGER is not None:
        pty_path, _ = (
            BlueToothCapability._SHARED_DOCKER_MANAGER.register_controller(
                controller_id=self.ble_adapt,
                bd_addr=self.bd_addr,
                dedicated_hci_port=self.dedicated_hci_port,
            )
        )
        self.pty_device_path = pty_path
      if BlueToothCapability._SHARED_BLUEZ_DBUS is not None:
        BlueToothCapability._SHARED_BLUEZ_DBUS.export_adapter(self.ble_adapt)
    except BaseException:
      self._rollback_virtual_bt_controller(
          server, owns_controller, server_was_running
      )
      raise

    self.logger.info(
        'Allocated TCP VirtualBT controller %s (bd_addr=%s, control=%d, hci=%d,'
        ' dedicated_hci=%d, phy=%d, pty=%s)',
        self.ble_adapt,
        self.bd_addr,
        self.control_port,
        self.hci_port,
        self.dedicated_hci_port,
        self.phy_port,
        self.pty_device_path,
    )

  def _rollback_virtual_bt_controller(
      self, server, owns_controller, server_was_running
  ):
    """Releases what a failed _setup_virtual_bt_controller acquired."""
    adapt = self.ble_adapt
    if owns_controller:
      mgr = BlueToothCapability._SHARED_DOCKER_MANAGER
      for release in (
          getattr(mgr, 'unregister_controller', None),
          server.destroy_controller,
      ):
        if release is None:
          continue
        try:
          release(adapt)
        except Exception as exc:  # pylint: disable=broad-exception-caught
          self.logger.debug('Rollback of controller %s failed: %s', adapt, exc)
    if adapt in BlueToothCapability.BLE_ADAPTS_LIST:
      BlueToothCapability.BLE_ADAPTS_LIST.remove(adapt)
    self.ble_adapt = ''
    if not server_was_running and not BlueToothCapability.BLE_ADAPTS_LIST:
      try:
        BlueToothCapability.stop_virtual_server()
      except Exception as exc:  # pylint: disable=broad-exception-caught
        self.logger.debug('stop_virtual_server failed: %s', exc)

  def get_docker_run_args(self, docker_node):
    env = {
        'BLE_ADAPT': self.ble_adapt,
        'BLE_ADAPT_ID': str(self.ble_adapt_id),
        'DBUS_SYSTEM_BUS_ADDRESS': 'unix:path=/var/run/dbus/system_bus_socket',
    }
    if os.environ.get('PIP_NO_INDEX'):
      env['PIP_NO_INDEX'] = os.environ['PIP_NO_INDEX']
    volumes = []
    if self.use_virtual_bt_tcp:
      env.update({
          'VIRTUAL_BT_ENABLED': '1',
          'VIRTUAL_BT_HOST': self.virtual_bt_host,
          'VIRTUAL_BT_CONTROL_PORT': str(self.control_port),
          'VIRTUAL_BT_HCI_PORT': str(self.hci_port),
          'VIRTUAL_BT_DEDICATED_HCI_PORT': str(self.dedicated_hci_port),
          'VIRTUAL_BT_PHY_PORT': str(self.phy_port),
          'VIRTUAL_BT_BDADDR': self.bd_addr,
          'VIRTUAL_BT_HCI_DEV': f'/dev/virtual_bt/{self.ble_adapt}',
      })
      if BlueToothCapability._SHARED_DOCKER_MANAGER is not None:
        mgr = BlueToothCapability._SHARED_DOCKER_MANAGER
        bin_dir = mgr.bin_dir
        c_dbus_dir = mgr.get_container_dbus_dir(self.ble_adapt)
        org_bluez_conf = mgr.org_bluez_conf_path
        hciconfig_bin = mgr.hciconfig_path
        volumes.extend([
            f'{c_dbus_dir}:/run/dbus',
            f'{org_bluez_conf}:/etc/dbus-1/system.d/org.bluez.conf:ro',
            f'{bin_dir}:/dev/virtual_bt/bin:ro',
            f'{hciconfig_bin}:/usr/local/bin/hciconfig:ro',
            f'{hciconfig_bin}:/usr/bin/hciconfig:ro',
        ])
        if is_rootless_runtime(getattr(docker_node, '_client', None)):
          system_local_conf = ensure_dbus_system_local_conf(mgr.runtime_dir)
          volumes.append(
              f'{system_local_conf}:/etc/dbus-1/system-local.conf:ro'
          )
        is_android_node = (
            getattr(docker_node, 'type', '')
            in ('android_emulator', 'android_device')
            or docker_node.__class__.__name__ == 'AndroidDockerNode'
        )
        if hasattr(mgr, 'get_container_mounts'):
          if is_android_node:
            volumes.extend(
                mgr.get_container_mounts(
                    self.ble_adapt, include_shared_hci=True
                )
            )
          else:
            volumes.extend(mgr.get_container_mounts(self.ble_adapt))
      elif not is_rootless_runtime(getattr(docker_node, '_client', None)):
        volumes.append('/var/run/dbus:/var/run/dbus')
    else:
      require_rootful_feature(
          'Legacy Bluetooth (btvirt/hci_vhci)',
          client=getattr(docker_node, '_client', None),
          alternative=(
              'Use default virtual BT TCP mode (use_virtual_bt_tcp=True).'
          ),
      )
      volumes.append('/var/run/dbus:/var/run/dbus')
    run_args = {
        'environment': env,
        'volumes': volumes,
    }
    if not self.use_virtual_bt_tcp:
      run_args['network_mode'] = 'host'
    return run_args

  @staticmethod
  def _prepare_container_dbus_socket(
      container, sock_path, stop_wpa=False, timeout_s=5.0
  ):
    """Ensures host UID exists in container and D-Bus socket is writable."""
    prepare_container_dbus_socket(
        container=container,
        sock_path=sock_path,
        stop_wpa=stop_wpa,
        timeout_s=timeout_s,
    )

  def enable_capability(self, docker_node):
    if not self.use_virtual_bt_tcp:
      require_rootful_feature(
          'Legacy Bluetooth (btvirt/hci_vhci)',
          client=getattr(docker_node, '_client', None),
          alternative=(
              'Use default virtual BT TCP mode (use_virtual_bt_tcp=True).'
          ),
      )
      return
    if not (
        BlueToothCapability._SHARED_BLUEZ_DBUS is not None
        and BlueToothCapability._SHARED_DOCKER_MANAGER is not None
    ):
      return
    if (
        getattr(docker_node, 'type', '')
        in ('android_emulator', 'android_device')
        or docker_node.__class__.__name__ == 'AndroidDockerNode'
    ):
      return
    c_dbus_dir = os.path.join(
        BlueToothCapability._SHARED_DOCKER_MANAGER.containers_dir,
        self.ble_adapt,
        'dbus',
    )
    sock_path = os.path.join(c_dbus_dir, 'system_bus_socket')
    self._prepare_container_dbus_socket(
        getattr(docker_node, 'container', None), sock_path
    )
    BlueToothCapability._SHARED_BLUEZ_DBUS.attach_container_bus(
        self.ble_adapt, sock_path
    )

  def disable_capability(self, docker_node):
    self.logger.info('ble_adapt:%s', self.ble_adapt)
    self.logger.info('BLE_ADAPTS_LIST: %s', BlueToothCapability.BLE_ADAPTS_LIST)
    if self.ble_adapt in BlueToothCapability.BLE_ADAPTS_LIST:
      BlueToothCapability.BLE_ADAPTS_LIST.remove(self.ble_adapt)
    elif (
        isinstance(self.ble_adapt, str)
        and self.ble_adapt.encode('utf-8') in BlueToothCapability.BLE_ADAPTS_LIST
    ):
      BlueToothCapability.BLE_ADAPTS_LIST.remove(
          self.ble_adapt.encode('utf-8')
      )
    if self.use_virtual_bt_tcp:
      if BlueToothCapability._SHARED_BLUEZ_DBUS is not None:
        BlueToothCapability._SHARED_BLUEZ_DBUS.detach_container_bus(
            self.ble_adapt
        )
      if BlueToothCapability._SHARED_DOCKER_MANAGER is not None:
        BlueToothCapability._SHARED_DOCKER_MANAGER.unregister_controller(
            self.ble_adapt
        )
      if BlueToothCapability._SHARED_VIRTUAL_SERVER is not None:
        BlueToothCapability._SHARED_VIRTUAL_SERVER.destroy_controller(
            self.ble_adapt
        )
      if not BlueToothCapability.BLE_ADAPTS_LIST:
        BlueToothCapability.stop_virtual_server()
      return
    if len(BlueToothCapability.BLE_ADAPTS_LIST):
      return
    utils.host_run(self.logger, 'killall btvirt')
    utils.host_run(self.logger, 'killall bluetoothd')

  def _get_ble_controller(self):
    self.logger.info('start getting ble adapters...')
    command = os.path.join(
        BLUEZ_DIR, "tools/hciconfig | awk '/Bus: Virtual/ {print $1}' | sort"
    )
    ret = utils.host_run(self.logger, command)
    if ret.returncode != 0:
      self.logger.error(
          'Unable to retrieve ble virtual interface, please run btvirt command'
      )
      raise RuntimeError(ret.stderr)
    self.logger.info('result from getting ble adapters: %s', ret.stdout)
    ble_adapts = ret.stdout.strip(b':\n').split(b':\n')
    self.logger.info(ble_adapts)
    for raw_adapt in ble_adapts:
      adapt = raw_adapt.decode('utf-8')
      if (
          not adapt
          or adapt in BlueToothCapability.BLE_ADAPTS_LIST
          or raw_adapt in BlueToothCapability.BLE_ADAPTS_LIST
      ):
        continue
      BlueToothCapability.BLE_ADAPTS_LIST.append(adapt)
      self.logger.info('assigned ble_adapt: %s', adapt)
      self.ble_adapt = adapt
      if adapt.startswith('hci') and adapt[3:].isdigit():
        self.ble_adapt_id = int(adapt[3:])
      break
    else:
      self.logger.error(
          'Run out of ble virtual interfaces, '
          'please re-run btvirt to get more virtual interfaces'
      )
    self.logger.info(
        'BLE_ADAPTS_LIST: \n%s', BlueToothCapability.BLE_ADAPTS_LIST
    )

  def _is_btvirt_running(self):
    ret = utils.host_run(
        self.logger, "ps aux | grep btvirt | grep -v grep | awk '{print $11}'"
    ).stdout
    self.logger.info('btvirt running: %s', ret)
    return CIRQUE_ROOT in ret.decode('utf-8')

  def _is_bluetoothd_running(self):
    ret = utils.host_run(
        self.logger,
        "ps aux | grep bluetoothd | grep -v grep | awk '{print $11}'",
    ).stdout
    self.logger.warning('bluetoothd running: %s', ret)
    return CIRQUE_ROOT in ret.decode('utf-8')

  def _run_bluetoothd(self):
    if self._is_bluetoothd_running():
      return
    self.logger.info('kill all bluetoothd')
    utils.host_run(self.logger, 'killall bluetoothd')
    time.sleep(3)
    self.logger.info('bringing up bluetoothd')
    os.system(
        os.path.join(BLUEZ_DIR, 'src/bluetoothd --experimental --debug &')
    )
    time.sleep(2)
    if not self._is_bluetoothd_running():
      raise RuntimeError('Unable to run bluetoothd')

  def _run_btvirt_infs(self):
    if self._is_btvirt_running():
      return
    utils.host_run(self.logger, 'killall btvirt')
    time.sleep(3)
    self.logger.info('creating virtual ble interfaces(%s)', self.num_btvirts)
    os.system(os.path.join(BLUEZ_DIR, 'emulator/btvirt -L -l2 &'))
    time.sleep(2)
    self.logger.info('done creating virtual ble...')
    if not self._is_btvirt_running():
      raise RuntimeError('Unable to run btvirt')

  # Backward compatibility aliases for double-underscore methods
  _BlueToothCapability__setup_virtual_bt_controller = (
      _setup_virtual_bt_controller
  )
  _BlueToothCapability__get_ble_controller = _get_ble_controller
  _BlueToothCapability__is_btvirt_running = _is_btvirt_running
  _BlueToothCapability__is_bluetoothd_running = _is_bluetoothd_running
  _BlueToothCapability__run_bluetoothd = _run_bluetoothd
  _BlueToothCapability__run_btvirt_infs = _run_btvirt_infs
