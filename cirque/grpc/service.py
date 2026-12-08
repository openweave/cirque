# Copyright 2020 Google LLC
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
from concurrent import futures
import os
import socket
import sys
import threading

from cirque.common.cirquelog import CirqueLog
from cirque.common.taskrunner import TaskRunner
from cirque.home.home import CirqueHome
import cirque.proto.capability_pb2 as capability_pb2
import cirque.proto.device_pb2 as device_pb2
import cirque.proto.service_pb2 as service_pb2
import cirque.proto.service_pb2_grpc as service_pb2_grpc
import google.protobuf.empty_pb2 as empty_pb2
from google.rpc import code_pb2, status_pb2
import grpc
from grpc_status import rpc_status

logger = None
DEFAULT_GRPC_BIND_HOST = '127.0.0.1'


def _decode_exec_output(output):
  """Safely converts docker exec_run output (bytes, str, or stream) to str."""
  if output is None:
    return ''
  if isinstance(output, bytes):
    return output.decode('utf-8', errors='replace')
  if isinstance(output, str):
    return output
  chunks = []
  for chunk in output:
    if isinstance(chunk, bytes):
      chunks.append(chunk.decode('utf-8', errors='replace'))
    elif chunk is not None:
      chunks.append(str(chunk))
  return ''.join(chunks)


def convert_to_device_pb(device):

  describs = dict()
  for describ in ('ipv4_addr', 'ssid', 'psk'):
    if describ in device['description']:
      describs[describ] = device['description'][describ]

  device_pb = device_pb2.CirqueDevice(
      device_specification=device_pb2.DeviceSpecification(
          device_type=device['type'],
          base_image=device['base_image'],
      ),
      device_id=device['id'],
      device_name=device['name'],
      device_description=device_pb2.DeviceDescription(**describs),
  )
  if 'Weave' in device['capability']:
    device_pb.device_specification.weave_capability.CopyFrom(
        convert_weave_capability_to_pb(device['capability']['Weave'])
    )
  if 'Thread' in device['capability']:
    device_pb.device_specification.thread_capability.CopyFrom(
        convert_thread_capability_to_pb(device['capability']['Thread'])
    )
  if 'WiFi' in device['capability']:
    device_pb.device_specification.wifi_capability.CopyFrom(
        convert_wifi_capability_to_pb(device['capability']['WiFi'])
    )
  if 'Xvnc' in device['capability']:
    device_pb.device_specification.xvnc_capability.CopyFrom(
        convert_xvnc_capability_to_pb(device['capability']['Xvnc'])
    )
  if 'Interactive' in device['capability']:
    device_pb.device_specification.interactive_capability.CopyFrom(
        convert_interactive_capability_to_pb(
            device['capability']['Interactive']
        )
    )
  if 'LanAccess' in device['capability']:
    device_pb.device_specification.lan_access_capability.CopyFrom(
        convert_lan_access_capability_to_pb(device['capability']['LanAccess'])
    )
  if 'Mount' in device['capability']:
    device_pb.device_specification.mount_capability.CopyFrom(
        convert_mount_capability_to_pb(device['capability']['Mount'])
    )
  if 'TrafficControl' in device['capability']:
    device_pb.device_specification.trafficcontrol_capability.CopyFrom(
        convert_trafficcontrol_capability_to_pb(
            device['capability']['TrafficControl']
        )
    )
  if 'Bluetooth' in device['capability']:
    device_pb.device_specification.bluetooth_capability.CopyFrom(
        convert_bluetooth_capability_to_pb(device['capability']['Bluetooth'])
    )

  return device_pb


def add_weave_capability_to_config(device_config, weave_capability):
  device_config['capability'].append('Weave')
  device_config['weave_config_file'] = weave_capability.weave_certificate_path
  device_config['weave_config_target_path'] = weave_capability.target_path


def convert_weave_capability_to_pb(capability_description):
  capability_pb = capability_pb2.WeaveCapability()
  capability_pb.weave_certificate_path = capability_description['config']
  capability_pb.target_path = capability_description['target_path']
  return capability_pb


def add_thread_capability_to_config(device_config, thread_capability):
  device_config['capability'].append('Thread')
  device_config['thread_petition'] = thread_capability.petition_id
  device_config['rcp_mode'] = thread_capability.rcp_mode
  if thread_capability.daemons:
    device_config['thread_daemon'] = list(thread_capability.daemons)


def convert_thread_capability_to_pb(capability_description):
  # TODO: detailed Thread capability info
  capability_pb = capability_pb2.ThreadCapability()
  return capability_pb


def add_wifi_capability_to_config(device_config, wifi_capability):
  device_config['capability'].append('WiFi')
  if wifi_capability.use_virtual_wifi_tcp:
    device_config['use_virtual_wifi_tcp'] = True
  if wifi_capability.control_port:
    device_config['wifi_control_port'] = wifi_capability.control_port
  if wifi_capability.mgmt_port:
    device_config['wifi_mgmt_port'] = wifi_capability.mgmt_port
  if wifi_capability.data_port:
    device_config['wifi_data_port'] = wifi_capability.data_port


def convert_wifi_capability_to_pb(capability_description):
  capability_pb = capability_pb2.WiFiCapability()
  if isinstance(capability_description, dict):
    capability_pb.use_virtual_wifi_tcp = (
        capability_description.get('mode') == 'virtual_wifi_tcp'
    )
    capability_pb.control_port = int(
        capability_description.get('control_port', 0)
    )
    capability_pb.mgmt_port = int(capability_description.get('mgmt_port', 0))
    capability_pb.data_port = int(capability_description.get('data_port', 0))
    capability_pb.mac_addr = str(capability_description.get('mac_addr', ''))
    capability_pb.station_id = str(capability_description.get('station_id', ''))
  return capability_pb


def add_bluetooth_capability_to_config(device_config, bluetooth_capability):
  device_config['capability'].append('Bluetooth')
  if bluetooth_capability.num_btvirts:
    device_config['num_infs'] = bluetooth_capability.num_btvirts
  if bluetooth_capability.use_virtual_bt_tcp:
    device_config['use_virtual_bt_tcp'] = True
  if bluetooth_capability.control_port:
    device_config['virtual_bt_control_port'] = bluetooth_capability.control_port
  if bluetooth_capability.hci_port:
    device_config['virtual_bt_hci_port'] = bluetooth_capability.hci_port
  if bluetooth_capability.phy_port:
    device_config['virtual_bt_phy_port'] = bluetooth_capability.phy_port
  if bluetooth_capability.bd_addr:
    device_config['bd_addr'] = bluetooth_capability.bd_addr


def convert_bluetooth_capability_to_pb(capability_description):
  capability_pb = capability_pb2.BluetoothCapability()
  if isinstance(capability_description, dict):
    capability_pb.use_virtual_bt_tcp = (
        capability_description.get('mode') == 'virtual_bt_tcp'
    )
    capability_pb.control_port = int(
        capability_description.get('control_port', 0)
    )
    capability_pb.hci_port = int(capability_description.get('hci_port', 0))
    capability_pb.phy_port = int(capability_description.get('phy_port', 0))
    capability_pb.bd_addr = str(capability_description.get('bd_addr', ''))
  return capability_pb


def add_xvnc_capability_to_config(device_config, xvnc_capability):
  device_config['capability'].append('Xvnc')
  device_config['xvnc_localhost'] = xvnc_capability.localhost
  device_config['docker_display_id'] = xvnc_capability.docker_display_id
  if xvnc_capability.display_id != 0:
    device_config['display_id'] = xvnc_capability.display_id


def convert_xvnc_capability_to_pb(capability_description):
  capability_pb = capability_pb2.XvncCapability()
  capability_pb.localhost = capability_description['localhost']
  capability_pb.display_id = capability_description['display_id']
  return capability_pb


def add_trafficcontrol_capability_to_config(
    device_config, trafficcontrol_capability
):
  device_config['capability'].append('TrafficControl')
  device_config['traffic_control'] = {
      'latencyMs': trafficcontrol_capability.latency_ms,
      'loss': trafficcontrol_capability.loss_rate,
  }


def convert_trafficcontrol_capability_to_pb(capability_description):
  capability_pb = capability_pb2.TrafficControlCapability()
  capability_pb.latency_ms = capability_description.get(
      'latencyMs', capability_description.get('latency', 0)
  )
  capability_pb.loss_rate = capability_description.get('loss', 0)
  return capability_pb


def add_interactive_capability_to_config(device_config, interactive_capability):
  device_config['capability'].append('Interactive')


def convert_interactive_capability_to_pb(capability_description):
  capability_pb = capability_pb2.InteractiveCapability()
  return capability_pb


def add_lan_access_capability_to_config(device_config, lan_access_capability):
  device_config['capability'].append('LanAccess')
  if lan_access_capability.internal_lan:
    device_config['docker_network'] = 'internal'


def convert_lan_access_capability_to_pb(capability_description):
  capability_pb = capability_pb2.LanAccessCapability()
  return capability_pb


def add_mount_capability_to_config(device_config, mount_capability):
  device_config['capability'].append('Mount')
  mount_pairs = [
      (p.host_path, p.target_path) for p in mount_capability.mount_pairs
  ]
  device_config['mount_pairs'] = mount_pairs


def convert_mount_capability_to_pb(capability_description):
  mount_pb = capability_pb2.MountCapability()
  for host_path, target_path in capability_description['mount_pairs']:
    mount_pb.mount_pairs.append(
        capability_pb2.MountPair(host_path=host_path, target_path=target_path)
    )
  return mount_pb


cirque_service = None


def _exit_handler():
  global cirque_service
  if cirque_service is not None:
    with cirque_service._lock:
      homes = list(cirque_service.homes.values())
      cirque_service.homes.clear()
    for home in homes:
      home.destroy_home()
  TaskRunner.stop()


__exit_handler = _exit_handler


class CirqueService(service_pb2_grpc.CirqueServiceServicer):

  def __init__(self):
    self._lock = threading.RLock()
    self.homes = dict()
    self._next_home_id = 0

  @property
  def _CirqueService__next_home_id(self):
    with self._lock:
      return self._next_home_id

  @_CirqueService__next_home_id.setter
  def _CirqueService__next_home_id(self, val):
    with self._lock:
      self._next_home_id = val

  def CreateCirqueHome(self, _, context):
    with self._lock:
      home_id = str(self._next_home_id)
      self._next_home_id += 1
    home = CirqueHome(home_id)
    with self._lock:
      self.homes[home.home_id] = home
    return service_pb2.CreateCirqueHomeResponse(home_id=home.home_id)

  def CreateCirqueDevice(self, request, context):
    with self._lock:
      home = (
          self.homes.get(request.home_id)
          if request.home_id is not None
          else None
      )
    if home is None:
      context.abort_with_status(
          rpc_status.to_status(status_pb2.Status(code=code_pb2.NOT_FOUND))
      )
      return service_pb2.CreateCirqueDeviceResponse()
    has_spec = (
        request.HasField('specification')
        if hasattr(request, 'HasField')
        else request.specification is not None
    )
    if not has_spec:
      context.abort_with_status(
          rpc_status.to_status(
              status_pb2.Status(code=code_pb2.INVALID_ARGUMENT)
          )
      )
      return service_pb2.CreateCirqueDeviceResponse()
    else:
      specification = request.specification
      device_config = {
          'type': specification.device_type,
          'capability': [],
      }
      if specification.base_image:
        device_config['base_image'] = specification.base_image
      if specification.WhichOneof('optional_weave_capability'):
        add_weave_capability_to_config(
            device_config, specification.weave_capability
        )
      if specification.WhichOneof('optional_thread_capability'):
        add_thread_capability_to_config(
            device_config, specification.thread_capability
        )
      if specification.WhichOneof('optional_wifi_capability'):
        add_wifi_capability_to_config(
            device_config, specification.wifi_capability
        )
      if specification.WhichOneof('optional_xvnc_capability'):
        add_xvnc_capability_to_config(
            device_config, specification.xvnc_capability
        )
      if specification.WhichOneof('optional_interactive_capability'):
        add_interactive_capability_to_config(
            device_config, specification.interactive_capability
        )
      if specification.WhichOneof('optional_lan_access_capability'):
        add_lan_access_capability_to_config(
            device_config, specification.lan_access_capability
        )
      if specification.WhichOneof('optional_mount_capability'):
        add_mount_capability_to_config(
            device_config, specification.mount_capability
        )
      if specification.WhichOneof('optional_trafficcontrol_capability'):
        add_trafficcontrol_capability_to_config(
            device_config, specification.trafficcontrol_capability
        )
      if specification.WhichOneof('optional_bluetooth_capability'):
        add_bluetooth_capability_to_config(
            device_config, specification.bluetooth_capability
        )

      device_id = home.add_device(device_config)
      if device_id is None:
        context.abort_with_status(
            rpc_status.to_status(status_pb2.Status(code=code_pb2.INTERNAL))
        )
        return service_pb2.CreateCirqueDeviceResponse()
      else:
        device = home.get_device_state(device_id)
        return service_pb2.CreateCirqueDeviceResponse(
            device=convert_to_device_pb(device)
        )

  def _lookup_home_and_device(self, home_id, device_id):
    with self._lock:
      home = self.homes.get(home_id) if home_id is not None else None
      if home is None or device_id is None or device_id not in home.devices:
        return None
      return home

  def ExecuteDeviceCommand(self, request, context):
    home = self._lookup_home_and_device(request.home_id, request.device_id)
    if home is None:
      context.abort_with_status(
          rpc_status.to_status(status_pb2.Status(code=code_pb2.NOT_FOUND))
      )
      return service_pb2.ExecuteDeviceCommandResponse()

    ret = home.execute_device_cmd(
        cmd=request.command, node_id=request.device_id, stream=request.streaming
    )
    if ret is None:
      context.abort_with_status(
          rpc_status.to_status(status_pb2.Status(code=code_pb2.INTERNAL))
      )
      return service_pb2.ExecuteDeviceCommandResponse()

    output_str = _decode_exec_output(ret.output)
    if ret.exit_code is not None and ret.exit_code != 0:
      context.abort_with_status(
          rpc_status.to_status(
              status_pb2.Status(code=code_pb2.ABORTED, message=output_str)
          )
      )
      return service_pb2.ExecuteDeviceCommandResponse()

    return service_pb2.ExecuteDeviceCommandResponse(output=output_str)

  def ListCirqueHomes(self, request, context):
    with self._lock:
      home_ids = list(self.homes.keys())
    return service_pb2.ListCirqueHomesResponse(home_id=home_ids)

  def ListCirqueHomeDevices(self, request, context):
    with self._lock:
      home = (
          self.homes.get(request.home_id)
          if request.home_id is not None
          else None
      )
    if home is None:
      context.abort_with_status(
          rpc_status.to_status(status_pb2.Status(code=code_pb2.NOT_FOUND))
      )
      return service_pb2.ListCirqueHomeDevicesResponse()
    devices = home.get_home_devices().values()
    device_pbs = [convert_to_device_pb(d) for d in devices]
    return service_pb2.ListCirqueHomeDevicesResponse(devices=device_pbs)

  def QueryCirqueDevice(self, request, context):
    home = self._lookup_home_and_device(request.home_id, request.device_id)
    if home is None:
      context.abort_with_status(
          rpc_status.to_status(status_pb2.Status(code=code_pb2.NOT_FOUND))
      )
      return service_pb2.QueryCirqueDeviceResponse()
    device = home.get_device_state(request.device_id)
    return service_pb2.QueryCirqueDeviceResponse(
        device=convert_to_device_pb(device)
    )

  def StopCirqueDevice(self, request, context):
    home = self._lookup_home_and_device(request.home_id, request.device_id)
    if home is None:
      context.abort_with_status(
          rpc_status.to_status(status_pb2.Status(code=code_pb2.NOT_FOUND))
      )
    else:
      home.stop_device(request.device_id)
    return empty_pb2.Empty()

  def StopCirqueHome(self, request, context):
    with self._lock:
      home = (
          self.homes.pop(request.home_id, None)
          if request.home_id is not None
          else None
      )
    if home is None:
      context.abort_with_status(
          rpc_status.to_status(status_pb2.Status(code=code_pb2.NOT_FOUND))
      )
    else:
      home.destroy_home()
    return empty_pb2.Empty()

  def GetCirqueDeviceLog(self, request, context):
    home = self._lookup_home_and_device(request.home_id, request.device_id)
    if home is None:
      context.abort_with_status(
          rpc_status.to_status(status_pb2.Status(code=code_pb2.NOT_FOUND))
      )
      return service_pb2.GetCirqueDeviceLogResponse()
    tail = request.tail if (request.tail is not None and request.tail > 0) else 'all'
    log = home.get_device_log(request.device_id, tail=tail)
    if isinstance(log, bytes):
      log = log.decode('utf-8', errors='replace')
    return service_pb2.GetCirqueDeviceLogResponse(log=log)


def serve(service_port=50051, bind_host=None):
  global cirque_service, logger
  if logger is None:
    logger = CirqueLog.get_cirque_logger('grpc_service')
  if bind_host is None:
    bind_host = (
        os.environ.get('CIRQUE_GRPC_BIND_HOST') or DEFAULT_GRPC_BIND_HOST
    )
  cirque_service = CirqueService()
  atexit.register(_exit_handler)
  server = grpc.server(futures.ThreadPoolExecutor(max_workers=10))
  service_pb2_grpc.add_CirqueServiceServicer_to_server(cirque_service, server)
  bind_addr = (
      f'[{bind_host}]:{service_port}'
      if ':' in bind_host and not bind_host.startswith('[')
      else f'{bind_host}:{service_port}'
  )
  logger.info('running grpc service on %s', bind_addr)
  server.add_insecure_port(bind_addr)
  server.start()
  server.wait_for_termination()


def main(service_port, bind_host=None):
  global logger
  CirqueLog.setup_cirque_logger()
  TaskRunner.start()
  logger = CirqueLog.get_cirque_logger('grpc_service')
  serve(service_port, bind_host=bind_host)


if __name__ == '__main__':
  service_port = 50051
  if len(sys.argv) > 1 and sys.argv[1].isdigit():
    service_port = int(sys.argv[1])
    if service_port < 49151:
      raise PermissionError('please use port range in (49152 ~ 65535)')
  bind_host = (
      os.environ.get('CIRQUE_GRPC_BIND_HOST') or DEFAULT_GRPC_BIND_HOST
  )
  probe_host = bind_host.strip('[]')
  addr_family = socket.AF_INET6 if ':' in probe_host else socket.AF_INET
  with socket.socket(addr_family, socket.SOCK_STREAM) as s:
    try:
      s.bind((probe_host, service_port))
    except (OSError, PermissionError) as err:
      raise RuntimeError('{}:{!r}'.format(service_port, err)) from err
  main(service_port, bind_host=bind_host)
