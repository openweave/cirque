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
"""Zero-dependency Matter TLV reader and Interaction Model (IM) message decoder.

Implements the public Matter Core Specification TLV encoding (Appendix A) and
Interaction Model message schemas (Chapter 10) for PCAP/log inspection without
depending on the connectedhomeip source tree.
"""

from dataclasses import dataclass
import math
import struct
from typing import Any, Dict, List, Optional, Tuple


# -----------------------------------------------------------------------------
# Matter Standard Identifiers (Clusters, Attributes, Commands, IM Status Codes)
# -----------------------------------------------------------------------------

IM_OPCODES: Dict[int, str] = {
    0x01: 'StatusResponse',
    0x02: 'ReadRequest',
    0x03: 'SubscribeRequest',
    0x04: 'SubscribeResponse',
    0x05: 'ReportData',
    0x06: 'WriteRequest',
    0x07: 'WriteResponse',
    0x08: 'InvokeRequest',
    0x09: 'InvokeResponse',
    0x0A: 'TimedRequest',
}

CLUSTER_NAMES: Dict[int, str] = {
    0x0003: 'Identify',
    0x0004: 'Groups',
    0x0006: 'OnOff',
    0x0008: 'LevelControl',
    0x001C: 'PulseWidthModulation',
    0x001D: 'Descriptor',
    0x001E: 'Binding',
    0x001F: 'AccessControl',
    0x0025: 'Actions',
    0x0028: 'BasicInformation',
    0x0029: 'OTASoftwareUpdateProvider',
    0x002A: 'OTASoftwareUpdateRequestor',
    0x002B: 'LocalizationConfiguration',
    0x002C: 'TimeFormatLocalization',
    0x002D: 'UnitLocalization',
    0x002E: 'PowerSourceConfiguration',
    0x002F: 'PowerSource',
    0x0030: 'GeneralCommissioning',
    0x0031: 'NetworkCommissioning',
    0x0032: 'DiagnosticLogs',
    0x0033: 'GeneralDiagnostics',
    0x0034: 'SoftwareDiagnostics',
    0x0035: 'ThreadNetworkDiagnostics',
    0x0036: 'WiFiNetworkDiagnostics',
    0x0037: 'EthernetNetworkDiagnostics',
    0x0038: 'TimeSynchronization',
    0x0039: 'BridgedDeviceBasicInformation',
    0x003B: 'Switch',
    0x003C: 'AdministratorCommissioning',
    0x003E: 'OperationalCredentials',
    0x003F: 'GroupKeyManagement',
    0x0040: 'FixedLabel',
    0x0041: 'UserLabel',
    0x0045: 'BooleanState',
    0x0046: 'ICDManagement',
    0x0050: 'ModeSelect',
    0x0062: 'ScenesManagement',
    0x0101: 'DoorLock',
    0x0102: 'WindowCovering',
    0x0201: 'Thermostat',
    0x0202: 'FanControl',
    0x0300: 'ColorControl',
    0x0400: 'IlluminanceMeasurement',
    0x0402: 'TemperatureMeasurement',
    0x0403: 'PressureMeasurement',
    0x0404: 'FlowMeasurement',
    0x0405: 'RelativeHumidityMeasurement',
    0x0406: 'OccupancySensing',
}

GLOBAL_ATTRIBUTE_NAMES: Dict[int, str] = {
    0xFFF8: 'GeneratedCommandList',
    0xFFF9: 'AcceptedCommandList',
    0xFFFA: 'EventList',
    0xFFFB: 'AttributeList',
    0xFFFC: 'FeatureMap',
    0xFFFD: 'ClusterRevision',
}

ATTRIBUTE_NAMES: Dict[Tuple[int, int], str] = {
    # Identify (0x0003)
    (0x0003, 0x0000): 'IdentifyTime',
    (0x0003, 0x0001): 'IdentifyType',
    # Groups (0x0004)
    (0x0004, 0x0000): 'NameSupport',
    # OnOff (0x0006)
    (0x0006, 0x0000): 'OnOff',
    (0x0006, 0x4000): 'GlobalSceneControl',
    (0x0006, 0x4001): 'OnTime',
    (0x0006, 0x4002): 'OffWaitTime',
    (0x0006, 0x4003): 'StartUpOnOff',
    # LevelControl (0x0008)
    (0x0008, 0x0000): 'CurrentLevel',
    (0x0008, 0x0001): 'RemainingTime',
    (0x0008, 0x0002): 'MinLevel',
    (0x0008, 0x0003): 'MaxLevel',
    (0x0008, 0x000F): 'Options',
    (0x0008, 0x4000): 'StartUpCurrentLevel',
    # Descriptor (0x001D)
    (0x001D, 0x0000): 'DeviceTypeList',
    (0x001D, 0x0001): 'ServerList',
    (0x001D, 0x0002): 'ClientList',
    (0x001D, 0x0003): 'PartsList',
    (0x001D, 0x0004): 'TagList',
    # Binding (0x001E)
    (0x001E, 0x0000): 'Binding',
    # AccessControl (0x001F)
    (0x001F, 0x0000): 'ACL',
    (0x001F, 0x0001): 'Extension',
    (0x001F, 0x0002): 'SubjectsPerAccessControlEntry',
    (0x001F, 0x0003): 'TargetsPerAccessControlEntry',
    (0x001F, 0x0004): 'AccessControlEntriesPerFabric',
    # BasicInformation (0x0028)
    (0x0028, 0x0000): 'DataModelRevision',
    (0x0028, 0x0001): 'VendorName',
    (0x0028, 0x0002): 'VendorID',
    (0x0028, 0x0003): 'ProductName',
    (0x0028, 0x0004): 'ProductID',
    (0x0028, 0x0005): 'NodeLabel',
    (0x0028, 0x0006): 'Location',
    (0x0028, 0x0007): 'HardwareVersion',
    (0x0028, 0x0008): 'HardwareVersionString',
    (0x0028, 0x0009): 'SoftwareVersion',
    (0x0028, 0x000A): 'SoftwareVersionString',
    (0x0028, 0x000B): 'ManufacturingDate',
    (0x0028, 0x000C): 'PartNumber',
    (0x0028, 0x000D): 'ProductURL',
    (0x0028, 0x000E): 'ProductLabel',
    (0x0028, 0x000F): 'SerialNumber',
    (0x0028, 0x0010): 'LocalConfigDisabled',
    (0x0028, 0x0011): 'Reachable',
    (0x0028, 0x0012): 'UniqueID',
    (0x0028, 0x0013): 'CapabilityMinima',
    (0x0028, 0x0014): 'ProductAppearance',
    # PowerSource (0x002F)
    (0x002F, 0x0000): 'Status',
    (0x002F, 0x0001): 'Order',
    (0x002F, 0x0002): 'Description',
    (0x002F, 0x000B): 'BatVoltage',
    (0x002F, 0x000C): 'BatPercentRemaining',
    # GeneralCommissioning (0x0030)
    (0x0030, 0x0000): 'Breadcrumb',
    (0x0030, 0x0001): 'BasicCommissioningInfo',
    (0x0030, 0x0002): 'RegulatoryConfig',
    (0x0030, 0x0003): 'LocationCapability',
    (0x0030, 0x0004): 'SupportsConcurrentConnection',
    # NetworkCommissioning (0x0031)
    (0x0031, 0x0000): 'MaxNetworks',
    (0x0031, 0x0001): 'Networks',
    (0x0031, 0x0002): 'ScanMaxTimeSeconds',
    (0x0031, 0x0003): 'ConnectMaxTimeSeconds',
    (0x0031, 0x0004): 'InterfaceEnabled',
    (0x0031, 0x0005): 'LastNetworkingStatus',
    (0x0031, 0x0006): 'LastNetworkID',
    (0x0031, 0x0007): 'LastConnectErrorValue',
    # GeneralDiagnostics (0x0033)
    (0x0033, 0x0000): 'NetworkInterfaces',
    (0x0033, 0x0001): 'RebootCount',
    (0x0033, 0x0002): 'UpTime',
    (0x0033, 0x0008): 'TestEventTriggersEnabled',
    # ThreadNetworkDiagnostics (0x0035)
    (0x0035, 0x0000): 'Channel',
    (0x0035, 0x0001): 'RoutingRole',
    (0x0035, 0x0002): 'NetworkName',
    (0x0035, 0x0003): 'PanId',
    (0x0035, 0x0004): 'ExtendedPanId',
    (0x0035, 0x0005): 'MeshLocalPrefix',
    # WiFiNetworkDiagnostics (0x0036)
    (0x0036, 0x0000): 'Bssid',
    (0x0036, 0x0001): 'SecurityType',
    (0x0036, 0x0002): 'WiFiVersion',
    (0x0036, 0x0003): 'ChannelNumber',
    (0x0036, 0x0004): 'Rssi',
    # AdministratorCommissioning (0x003C)
    (0x003C, 0x0000): 'WindowStatus',
    (0x003C, 0x0001): 'AdminFabricIndex',
    (0x003C, 0x0002): 'AdminVendorId',
    # OperationalCredentials (0x003E)
    (0x003E, 0x0000): 'NOCs',
    (0x003E, 0x0001): 'Fabrics',
    (0x003E, 0x0002): 'SupportedFabrics',
    (0x003E, 0x0003): 'CommissionedFabrics',
    (0x003E, 0x0004): 'TrustedRootCertificates',
    (0x003E, 0x0005): 'CurrentFabricIndex',
    # GroupKeyManagement (0x003F)
    (0x003F, 0x0000): 'GroupKeyMap',
    (0x003F, 0x0001): 'GroupTable',
    (0x003F, 0x0002): 'MaxGroupsPerFabric',
    (0x003F, 0x0003): 'MaxGroupKeysPerFabric',
    # FixedLabel / UserLabel (0x0040 / 0x0041)
    (0x0040, 0x0000): 'LabelList',
    (0x0041, 0x0000): 'LabelList',
    # ICDManagement (0x0046)
    (0x0046, 0x0000): 'IdleModeDuration',
    (0x0046, 0x0001): 'ActiveModeDuration',
    (0x0046, 0x0002): 'ActiveModeThreshold',
    (0x0046, 0x0003): 'RegisteredClients',
    (0x0046, 0x0004): 'ICDCounter',
    (0x0046, 0x0005): 'ClientsSupportedPerFabric',
    (0x0046, 0x0006): 'UserActiveModeTriggerHint',
    (0x0046, 0x0007): 'UserActiveModeTriggerInstruction',
    (0x0046, 0x0008): 'OperatingMode',
    # DoorLock (0x0101)
    (0x0101, 0x0000): 'LockState',
    (0x0101, 0x0001): 'LockType',
    (0x0101, 0x0002): 'ActuatorEnabled',
    # WindowCovering (0x0102)
    (0x0102, 0x0000): 'Type',
    (0x0102, 0x000E): 'CurrentPositionLiftPercent100ths',
    (0x0102, 0x000F): 'CurrentPositionTiltPercent100ths',
    # Thermostat (0x0201)
    (0x0201, 0x0000): 'LocalTemperature',
    (0x0201, 0x0011): 'OccupiedCoolingSetpoint',
    (0x0201, 0x0012): 'OccupiedHeatingSetpoint',
    (0x0201, 0x001C): 'SystemMode',
    # ColorControl (0x0300)
    (0x0300, 0x0000): 'CurrentHue',
    (0x0300, 0x0001): 'CurrentSaturation',
    (0x0300, 0x0003): 'CurrentX',
    (0x0300, 0x0004): 'CurrentY',
    (0x0300, 0x0007): 'ColorTemperatureMireds',
    (0x0300, 0x0008): 'ColorMode',
    # TemperatureMeasurement (0x0402)
    (0x0402, 0x0000): 'MeasuredValue',
    (0x0402, 0x0001): 'MinMeasuredValue',
    (0x0402, 0x0002): 'MaxMeasuredValue',
    # RelativeHumidityMeasurement (0x0405)
    (0x0405, 0x0000): 'MeasuredValue',
    (0x0405, 0x0001): 'MinMeasuredValue',
    (0x0405, 0x0002): 'MaxMeasuredValue',
    # OccupancySensing (0x0406)
    (0x0406, 0x0000): 'Occupancy',
    (0x0406, 0x0001): 'OccupancySensorType',
}

COMMAND_NAMES: Dict[Tuple[int, int], str] = {
    # Identify (0x0003)
    (0x0003, 0x00): 'Identify',
    (0x0003, 0x40): 'TriggerEffect',
    # Groups (0x0004)
    (0x0004, 0x00): 'AddGroup',
    (0x0004, 0x01): 'ViewGroup',
    (0x0004, 0x02): 'GetGroupMembership',
    (0x0004, 0x03): 'RemoveGroup',
    (0x0004, 0x04): 'RemoveAllGroups',
    # OnOff (0x0006)
    (0x0006, 0x00): 'Off',
    (0x0006, 0x01): 'On',
    (0x0006, 0x02): 'Toggle',
    (0x0006, 0x40): 'OffWithEffect',
    (0x0006, 0x41): 'OnWithRecallGlobalScene',
    (0x0006, 0x42): 'OnWithTimedOff',
    # LevelControl (0x0008)
    (0x0008, 0x00): 'MoveToLevel',
    (0x0008, 0x01): 'Move',
    (0x0008, 0x02): 'Step',
    (0x0008, 0x03): 'Stop',
    (0x0008, 0x04): 'MoveToLevelWithOnOff',
    (0x0008, 0x05): 'MoveWithOnOff',
    (0x0008, 0x06): 'StepWithOnOff',
    (0x0008, 0x07): 'StopWithOnOff',
    # GeneralCommissioning (0x0030)
    (0x0030, 0x00): 'ArmFailSafe',
    (0x0030, 0x01): 'ArmFailSafeResponse',
    (0x0030, 0x02): 'SetRegulatoryConfig',
    (0x0030, 0x03): 'SetRegulatoryConfigResponse',
    (0x0030, 0x04): 'CommissioningComplete',
    (0x0030, 0x05): 'CommissioningCompleteResponse',
    # NetworkCommissioning (0x0031)
    (0x0031, 0x00): 'ScanNetworks',
    (0x0031, 0x01): 'ScanNetworksResponse',
    (0x0031, 0x02): 'AddOrUpdateWiFiNetwork',
    (0x0031, 0x03): 'AddOrUpdateThreadNetwork',
    (0x0031, 0x04): 'RemoveNetwork',
    (0x0031, 0x05): 'NetworkConfigResponse',
    (0x0031, 0x06): 'ConnectNetwork',
    (0x0031, 0x07): 'ConnectNetworkResponse',
    (0x0031, 0x08): 'ReorderNetwork',
    # DiagnosticLogs (0x0032)
    (0x0032, 0x00): 'RetrieveLogsRequest',
    (0x0032, 0x01): 'RetrieveLogsResponse',
    # GeneralDiagnostics (0x0033)
    (0x0033, 0x00): 'TestEventTrigger',
    (0x0033, 0x01): 'TimeSnapshot',
    (0x0033, 0x02): 'TimeSnapshotResponse',
    # AdministratorCommissioning (0x003C)
    (0x003C, 0x00): 'OpenCommissioningWindow',
    (0x003C, 0x01): 'OpenBasicCommissioningWindow',
    (0x003C, 0x02): 'RevokeCommissioning',
    # OperationalCredentials (0x003E)
    (0x003E, 0x00): 'AttestationRequest',
    (0x003E, 0x01): 'AttestationResponse',
    (0x003E, 0x02): 'CertificateChainRequest',
    (0x003E, 0x03): 'CertificateChainResponse',
    (0x003E, 0x04): 'CSRRequest',
    (0x003E, 0x05): 'CSRResponse',
    (0x003E, 0x06): 'AddNOC',
    (0x003E, 0x07): 'UpdateNOC',
    (0x003E, 0x08): 'NOCResponse',
    (0x003E, 0x09): 'UpdateFabricLabel',
    (0x003E, 0x0A): 'RemoveFabric',
    (0x003E, 0x0B): 'AddTrustedRootCertificate',
    # GroupKeyManagement (0x003F)
    (0x003F, 0x00): 'KeySetWrite',
    (0x003F, 0x01): 'KeySetRead',
    (0x003F, 0x02): 'KeySetReadResponse',
    (0x003F, 0x03): 'KeySetRemove',
    (0x003F, 0x04): 'KeySetReadAllIndices',
    # ICDManagement (0x0046)
    (0x0046, 0x00): 'RegisterClient',
    (0x0046, 0x01): 'RegisterClientResponse',
    (0x0046, 0x02): 'UnregisterClient',
    (0x0046, 0x03): 'StayActiveRequest',
    (0x0046, 0x04): 'StayActiveResponse',
    # DoorLock (0x0101)
    (0x0101, 0x00): 'LockDoor',
    (0x0101, 0x01): 'UnlockDoor',
    (0x0101, 0x03): 'UnlockWithTimeout',
    # WindowCovering (0x0102)
    (0x0102, 0x00): 'UpOrOpen',
    (0x0102, 0x01): 'DownOrClose',
    (0x0102, 0x02): 'StopMotion',
    (0x0102, 0x05): 'GoToLiftPercentage',
    # Thermostat (0x0201)
    (0x0201, 0x00): 'SetpointRaiseLower',
    # ColorControl (0x0300)
    (0x0300, 0x00): 'MoveToHue',
    (0x0300, 0x03): 'MoveToSaturation',
    (0x0300, 0x06): 'MoveToHueAndSaturation',
    (0x0300, 0x07): 'MoveToColor',
    (0x0300, 0x0A): 'MoveToColorTemperature',
}

IM_STATUS_CODES: Dict[int, str] = {
    0x00: 'SUCCESS',
    0x01: 'FAILURE',
    0x7D: 'INVALID_SUBSCRIPTION',
    0x7E: 'UNSUPPORTED_ACCESS',
    0x7F: 'UNSUPPORTED_ENDPOINT',
    0x80: 'INVALID_ACTION',
    0x81: 'UNSUPPORTED_COMMAND',
    0x85: 'INVALID_COMMAND',
    0x86: 'UNSUPPORTED_ATTRIBUTE',
    0x87: 'CONSTRAINT_ERROR',
    0x88: 'UNSUPPORTED_WRITE',
    0x89: 'RESOURCE_EXHAUSTED',
    0x8B: 'NOT_FOUND',
    0x8C: 'UNREPORTABLE_ATTRIBUTE',
    0x8D: 'INVALID_DATA_TYPE',
    0x8F: 'UNSUPPORTED_READ',
    0x92: 'DATA_VERSION_MISMATCH',
    0x94: 'TIMEOUT',
    0x9B: 'BUSY',
    0xC3: 'UNSUPPORTED_CLUSTER',
    0xC4: 'NO_UPSTREAM_SUBSCRIPTION',
    0xC5: 'NEEDS_TIMED_INTERACTION',
    0xC6: 'UNSUPPORTED_EVENT',
    0xC7: 'PATHS_EXHAUSTED',
    0xC8: 'TIMED_REQUEST_MISMATCH',
    0xC9: 'FAILSAFE_REQUIRED',
    0xCA: 'INVALID_IN_STATE',
    0xCB: 'NO_COMMAND_RESPONSE',
}


def cluster_name(cluster_id: Optional[int]) -> str:
  """Returns the standard Matter cluster name or hex ID."""
  if cluster_id is None:
    return '*'
  return CLUSTER_NAMES.get(cluster_id, f'Cluster(0x{cluster_id:04X})')


def attribute_name(
    cluster_id: Optional[int], attribute_id: Optional[int]
) -> str:
  """Returns the standard Matter attribute name or hex ID."""
  if attribute_id is None:
    return '*'
  if cluster_id is not None and (cluster_id, attribute_id) in ATTRIBUTE_NAMES:
    return ATTRIBUTE_NAMES[(cluster_id, attribute_id)]
  if attribute_id in GLOBAL_ATTRIBUTE_NAMES:
    return GLOBAL_ATTRIBUTE_NAMES[attribute_id]
  return f'0x{attribute_id:04X}'


def command_name(cluster_id: Optional[int], command_id: Optional[int]) -> str:
  """Returns the standard Matter command name or hex ID."""
  if command_id is None:
    return '*'
  if cluster_id is not None and (cluster_id, command_id) in COMMAND_NAMES:
    return COMMAND_NAMES[(cluster_id, command_id)]
  return f'0x{command_id:02X}'


def status_name(status_code: Optional[int]) -> Optional[str]:
  """Returns the standard Matter IM StatusCode name."""
  if status_code is None:
    return None
  return IM_STATUS_CODES.get(status_code, f'STATUS_0x{status_code:02X}')


# -----------------------------------------------------------------------------
# Matter TLV Reader (Matter Core Spec Appendix A)
# -----------------------------------------------------------------------------

_TLV_INT_SIZES = {0: 1, 1: 2, 2: 4, 3: 8}
_TLV_CONTAINER_KINDS = {0x15: 'structure', 0x16: 'array', 0x17: 'list'}
_END_OF_CONTAINER = object()
_MAX_TLV_DEPTH = 32
_MAX_TLV_ELEMENTS = 4096


class TlvError(ValueError):
  """Raised internally when TLV bytes are truncated or malformed."""


@dataclass(frozen=True)
class TlvContainer:
  """Decoded TLV Structure, Array, or List preserving element order & tags."""

  kind: str  # 'structure', 'array', or 'list'
  items: Tuple[Tuple[Any, Any], ...]

  def get(self, tag: Any, default: Any = None) -> Any:
    for item_tag, value in self.items:
      if item_tag == tag:
        return value
    return default

  def values(self) -> List[Any]:
    return [value for _, value in self.items]


def _read_tag(data: bytes, pos: int, tag_ctrl: int) -> Tuple[Any, int]:
  """Decodes a Matter TLV tag according to the 3-bit Tag Control field."""
  if tag_ctrl == 0:  # Anonymous
    return None, pos
  if tag_ctrl == 1:  # Context-specific (1 byte)
    if pos + 1 > len(data):
      raise TlvError('truncated context tag')
    return data[pos], pos + 1
  if tag_ctrl == 2:  # Common profile 2-byte
    if pos + 2 > len(data):
      raise TlvError('truncated common-2 tag')
    return ('common', struct.unpack_from('<H', data, pos)[0]), pos + 2
  if tag_ctrl == 3:  # Common profile 4-byte
    if pos + 4 > len(data):
      raise TlvError('truncated common-4 tag')
    return ('common', struct.unpack_from('<I', data, pos)[0]), pos + 4
  if tag_ctrl == 4:  # Implicit profile 2-byte
    if pos + 2 > len(data):
      raise TlvError('truncated implicit-2 tag')
    return ('implicit', struct.unpack_from('<H', data, pos)[0]), pos + 2
  if tag_ctrl == 5:  # Implicit profile 4-byte
    if pos + 4 > len(data):
      raise TlvError('truncated implicit-4 tag')
    return ('implicit', struct.unpack_from('<I', data, pos)[0]), pos + 4
  if tag_ctrl == 6:  # Fully-qualified 6-byte (vendor u16, profile u16, tag u16)
    if pos + 6 > len(data):
      raise TlvError('truncated fq-6 tag')
    vendor, profile, tag_num = struct.unpack_from('<HHH', data, pos)
    return ('fq', vendor, profile, tag_num), pos + 6
  if tag_ctrl == 7:  # Fully-qualified 8-byte (vendor u16, profile u16, tag u32)
    if pos + 8 > len(data):
      raise TlvError('truncated fq-8 tag')
    vendor, profile, tag_num = struct.unpack_from('<HHI', data, pos)
    return ('fq', vendor, profile, tag_num), pos + 8
  raise TlvError(f'invalid tag control {tag_ctrl}')


def _read_element(
    data: bytes, pos: int, depth: int, budget: List[int]
) -> Tuple[Any, Any, int]:
  """Reads one TLV element at `pos`; returns (tag, value, next_pos)."""
  if depth > _MAX_TLV_DEPTH:
    raise TlvError('max TLV nesting depth exceeded')
  if budget[0] <= 0:
    raise TlvError('max TLV element count exceeded')
  budget[0] -= 1
  if pos >= len(data):
    raise TlvError('truncated TLV control byte')

  control = data[pos]
  pos += 1
  tag_ctrl = control >> 5
  etype = control & 0x1F

  if etype == 0x18:  # End-of-container (must have anonymous tag)
    if tag_ctrl != 0:
      raise TlvError('non-anonymous end-of-container')
    return None, _END_OF_CONTAINER, pos

  tag, pos = _read_tag(data, pos, tag_ctrl)

  if etype <= 0x07:  # Signed (0x00..0x03) or Unsigned (0x04..0x07) integer
    size = _TLV_INT_SIZES[etype & 0x03]
    if pos + size > len(data):
      raise TlvError('truncated TLV integer')
    val = int.from_bytes(
        data[pos : pos + size], 'little', signed=(etype <= 0x03)
    )
    return tag, val, pos + size

  if etype in (0x08, 0x09):  # Boolean False / True
    return tag, etype == 0x09, pos

  if etype == 0x0A:  # Single-precision float
    if pos + 4 > len(data):
      raise TlvError('truncated TLV float32')
    return tag, struct.unpack_from('<f', data, pos)[0], pos + 4

  if etype == 0x0B:  # Double-precision float
    if pos + 8 > len(data):
      raise TlvError('truncated TLV float64')
    return tag, struct.unpack_from('<d', data, pos)[0], pos + 8

  if 0x0C <= etype <= 0x13:  # UTF-8 string (0x0C..0x0F) or Byte string (0x10..0x13)
    len_size = _TLV_INT_SIZES[etype & 0x03]
    if pos + len_size > len(data):
      raise TlvError('truncated TLV string length')
    length = int.from_bytes(data[pos : pos + len_size], 'little')
    pos += len_size
    if pos + length > len(data):
      raise TlvError('truncated TLV string body')
    raw = data[pos : pos + length]
    if etype <= 0x0F:
      val = raw.decode('utf-8', errors='replace')
    else:
      val = bytes(raw)
    return tag, val, pos + length

  if etype == 0x14:  # Null
    return tag, None, pos

  if etype in _TLV_CONTAINER_KINDS:  # Structure, Array, or List
    items: List[Tuple[Any, Any]] = []
    while True:
      sub_tag, sub_val, pos = _read_element(data, pos, depth + 1, budget)
      if sub_val is _END_OF_CONTAINER:
        return tag, TlvContainer(_TLV_CONTAINER_KINDS[etype], tuple(items)), pos
      items.append((sub_tag, sub_val))

  raise TlvError(f'unknown TLV element type 0x{etype:02x}')


def read_tlv(data: bytes) -> Optional[Any]:
  """Safely decodes the root TLV element from `data`, or None on error."""
  if not data or not isinstance(data, (bytes, bytearray, memoryview)):
    return None
  raw = bytes(data)
  try:
    _, value, _ = _read_element(raw, 0, 0, [_MAX_TLV_ELEMENTS])
    if value is _END_OF_CONTAINER:
      return None
    return value
  except (TlvError, struct.error, ValueError, IndexError):
    return None


def _tag_key(tag: Any) -> str:
  """Converts a decoded TLV tag into a clean JSON dictionary key."""
  if tag is None:
    return '_'
  if isinstance(tag, int):
    return str(tag)
  if isinstance(tag, tuple):
    kind = tag[0]
    if kind in ('common', 'implicit'):
      return f'{kind}:0x{tag[1]:X}'
    if kind == 'fq':
      return f'0x{tag[1]:04X}:0x{tag[2]:04X}:0x{tag[3]:X}'
  return str(tag)


def tlv_to_json(value: Any) -> Any:
  """Converts a decoded TLV tree into a clean JSON-serializable object."""
  if value is None or isinstance(value, (bool, int, str)):
    return value
  if isinstance(value, float):
    if math.isnan(value) or math.isinf(value):
      return str(value)
    return value
  if isinstance(value, (bytes, bytearray)):
    if len(value) <= 64:
      return f'0x{value.hex()}'
    return f'0x{value[:64].hex()}...({len(value)}B)'
  if isinstance(value, TlvContainer):
    if value.kind == 'array':
      return [tlv_to_json(v) for _, v in value.items]
    if value.kind == 'structure':
      out: Dict[str, Any] = {}
      for idx, (tag, v) in enumerate(value.items):
        key = _tag_key(tag) if tag is not None else f'_{idx}'
        if key in out:
          # Preserve duplicate keys without losing data.
          if not isinstance(out[key], list):
            out[key] = [out[key]]
          out[key].append(tlv_to_json(v))
        else:
          out[key] = tlv_to_json(v)
      return out
    # List: may mix anonymous and tagged items.
    if all(tag is None for tag, _ in value.items):
      return [tlv_to_json(v) for _, v in value.items]
    return [
        {_tag_key(tag): tlv_to_json(v)} if tag is not None else tlv_to_json(v)
        for tag, v in value.items
    ]
  return str(value)


def _format_scalar_preview(value: Any, max_len: int = 32) -> str:
  """Formats a TLV scalar value concisely for single-line summaries."""
  if value is None:
    return 'null'
  if isinstance(value, bool):
    return 'true' if value else 'false'
  if isinstance(value, int):
    return str(value)
  if isinstance(value, float):
    return f'{value:.4g}'
  if isinstance(value, str):
    if len(value) > max_len:
      return f'"{value[: max_len - 3]}..."'
    return f'"{value}"'
  if isinstance(value, (bytes, bytearray)):
    hx = value.hex()
    if len(hx) > 16:
      return f'bytes({len(value)}B)'
    return f'0x{hx}'
  if isinstance(value, TlvContainer):
    n = len(value.items)
    return f'[{n}]' if value.kind in ('array', 'list') else f'{{{n}}}'
  return str(value)


# -----------------------------------------------------------------------------
# Matter Interaction Model (IM) Message Decoders
# -----------------------------------------------------------------------------


def _is_int(val: Any) -> bool:
  """Returns True for ints while excluding booleans."""
  return isinstance(val, int) and not isinstance(val, bool)


def _as_container(val: Any) -> Optional[TlvContainer]:
  return val if isinstance(val, TlvContainer) else None


def _decode_status_ib(val: Any) -> Optional[Dict[str, Any]]:
  """Decodes StatusIB {0: Status, 1: ClusterStatus}."""
  c = _as_container(val)
  if c is None:
    return None
  code = c.get(0)
  cluster_status = c.get(1)
  if _is_int(code):
    out: Dict[str, Any] = {
        'status_code': code,
        'status_name': status_name(code),
        'is_error': code != 0,
    }
    if _is_int(cluster_status):
      out['cluster_status'] = cluster_status
    return out
  if _is_int(cluster_status):
    return {
        'status_code': None,
        'status_name': f'CLUSTER_STATUS_0x{cluster_status:02X}',
        'cluster_status': cluster_status,
        'is_error': cluster_status != 0,
    }
  return None


def _decode_attribute_path(val: Any) -> Optional[Dict[str, Any]]:
  """Decodes AttributePathIB [0: EnableTagCompression, 1: Node, 2: Endpoint, 3: Cluster, 4: Attribute, 5: ListIndex]."""
  c = _as_container(val)
  if c is None:
    return None
  ep = c.get(2)
  cluster = c.get(3)
  attr = c.get(4)
  list_idx = c.get(5)
  out: Dict[str, Any] = {
      'endpoint': ep if _is_int(ep) else None,
      'cluster_id': cluster if _is_int(cluster) else None,
      'cluster_name': cluster_name(cluster) if _is_int(cluster) else '*',
      'attribute_id': attr if _is_int(attr) else None,
      'attribute_name': attribute_name(
          cluster if _is_int(cluster) else None,
          attr if _is_int(attr) else None,
      ),
  }
  if _is_int(list_idx):
    out['list_index'] = list_idx
  return out


def _decode_event_path(val: Any) -> Optional[Dict[str, Any]]:
  """Decodes EventPathIB [0: Node, 1: Endpoint, 2: Cluster, 3: Event, 4: IsUrgent]."""
  c = _as_container(val)
  if c is None:
    return None
  ep = c.get(1)
  cluster = c.get(2)
  event_id = c.get(3)
  return {
      'endpoint': ep if _is_int(ep) else None,
      'cluster_id': cluster if _is_int(cluster) else None,
      'cluster_name': cluster_name(cluster) if _is_int(cluster) else '*',
      'event_id': event_id if _is_int(event_id) else None,
  }


def _decode_command_path(val: Any) -> Optional[Dict[str, Any]]:
  """Decodes CommandPathIB [0: Endpoint, 1: Cluster, 2: Command]."""
  c = _as_container(val)
  if c is None:
    return None
  ep = c.get(0)
  cluster = c.get(1)
  cmd = c.get(2)
  return {
      'endpoint': ep if _is_int(ep) else None,
      'cluster_id': cluster if _is_int(cluster) else None,
      'cluster_name': cluster_name(cluster) if _is_int(cluster) else '*',
      'command_id': cmd if _is_int(cmd) else None,
      'command_name': command_name(
          cluster if _is_int(cluster) else None,
          cmd if _is_int(cmd) else None,
      ),
  }


def _fmt_ep(ep: Optional[int]) -> str:
  return f'ep={ep}' if ep is not None else 'ep=*'


def _fmt_attr_path(p: Dict[str, Any]) -> str:
  return f'{_fmt_ep(p.get("endpoint"))} {p["cluster_name"]}.{p["attribute_name"]}'


def _fmt_cmd_path(p: Dict[str, Any]) -> str:
  return f'{_fmt_ep(p.get("endpoint"))} {p["cluster_name"]}.{p["command_name"]}'


def _fmt_event_path(p: Dict[str, Any]) -> str:
  ev_id = p.get('event_id')
  ev_str = f'0x{ev_id:02X}' if ev_id is not None else '*'
  return f'{_fmt_ep(p.get("endpoint"))} {p["cluster_name"]}.{ev_str}'


def _fmt_status_ib(st: Dict[str, Any]) -> str:
  code = st.get('status_code')
  if _is_int(code):
    return f'{st["status_name"]} (0x{code:02X})'
  return str(st.get('status_name') or 'UNKNOWN')


def _collect_status(
    entries: List[Dict[str, Any]],
) -> Tuple[Optional[int], Optional[str], bool]:
  """Extracts overall (status_code, status_name, is_error) from a list of entries."""
  first_status: Optional[int] = None
  first_name: Optional[str] = None
  for entry in entries:
    st = entry.get('status')
    if not isinstance(st, dict):
      continue
    code = st.get('status_code')
    if _is_int(code):
      if first_status is None and first_name is None:
        first_status = code
        first_name = status_name(code)
      if code != 0:
        return code, status_name(code), True
    elif _is_int(st.get('cluster_status')):
      cs = st['cluster_status']
      cs_name = st.get('status_name') or f'CLUSTER_STATUS_0x{cs:02X}'
      if first_status is None and first_name is None:
        first_name = cs_name
      if cs != 0:
        return None, cs_name, True
  if first_status is not None:
    return first_status, first_name, first_status != 0
  if first_name is not None:
    return None, first_name, False
  return None, None, False


def decode_im_message(opcode: int, payload: bytes) -> Optional[Dict[str, Any]]:
  """Decodes a Matter Interaction Model (IM) message TLV payload.

  Never raises unhandled exceptions; returns None if `opcode` is unrecognized
  or `payload` cannot be parsed as a TLV structure.
  """
  msg_type = IM_OPCODES.get(opcode)
  if not msg_type or not payload:
    return None

  root = read_tlv(payload)
  body = _as_container(root)
  if body is None or body.kind != 'structure':
    return None

  tlv_tree = tlv_to_json(body)
  result: Dict[str, Any] = {
      'message_type': msg_type,
      'status_code': None,
      'status_name': None,
      'is_error': False,
      'summary': msg_type,
      'tlv': tlv_tree,
  }

  if opcode == 0x01:  # StatusResponse {0: Status}
    code = body.get(0)
    if _is_int(code):
      sname = status_name(code)
      result['status'] = {'status_code': code, 'status_name': sname}
      result['status_code'] = code
      result['status_name'] = sname
      result['is_error'] = code != 0
      result['summary'] = f'StatusResponse {sname} (0x{code:02X})'
    return result

  if opcode == 0x02:  # ReadRequest {0: AttributeRequests, 1: EventRequests, 3: FabricFiltered}
    attr_reqs = _as_container(body.get(0))
    paths = [
        p
        for p in (_decode_attribute_path(v) for v in (attr_reqs.values() if attr_reqs else []))
        if p is not None
    ]
    event_reqs = _as_container(body.get(1))
    event_paths = [
        p
        for p in (_decode_event_path(v) for v in (event_reqs.values() if event_reqs else []))
        if p is not None
    ]
    result['paths'] = paths
    if event_paths:
      result['event_paths'] = event_paths
    if isinstance(body.get(3), bool):
      result['fabric_filtered'] = body.get(3)
    if paths:
      extra = f' +{len(paths) - 1}' if len(paths) > 1 else ''
      result['summary'] = f'Read {_fmt_attr_path(paths[0])}{extra}'
    elif event_paths:
      ep0 = event_paths[0]
      ev_id = ep0.get('event_id')
      ev_str = f'0x{ev_id:02X}' if ev_id is not None else '*'
      extra = f' +{len(event_paths) - 1}' if len(event_paths) > 1 else ''
      result['summary'] = (
          f'ReadEvent {_fmt_ep(ep0.get("endpoint"))} {ep0["cluster_name"]}.{ev_str}{extra}'
      )
    return result

  if opcode == 0x03:  # SubscribeRequest {0: KeepSubscriptions, 1: MinInterval, 2: MaxInterval, 3: AttributeRequests, 4: EventRequests}
    attr_reqs = _as_container(body.get(3))
    paths = [
        p
        for p in (_decode_attribute_path(v) for v in (attr_reqs.values() if attr_reqs else []))
        if p is not None
    ]
    min_iv = body.get(1)
    max_iv = body.get(2)
    result['paths'] = paths
    if isinstance(body.get(0), bool):
      result['keep_subscriptions'] = body.get(0)
    if _is_int(min_iv):
      result['min_interval_floor'] = min_iv
    if _is_int(max_iv):
      result['max_interval_ceiling'] = max_iv
    iv_str = ''
    if _is_int(min_iv) and _is_int(max_iv):
      iv_str = f' ({min_iv}s..{max_iv}s)'
    if paths:
      extra = f' +{len(paths) - 1}' if len(paths) > 1 else ''
      result['summary'] = f'Subscribe {_fmt_attr_path(paths[0])}{extra}{iv_str}'
    else:
      result['summary'] = f'Subscribe{iv_str}'
    return result

  if opcode == 0x04:  # SubscribeResponse {0: SubscriptionId, 2: MaxInterval}
    sub_id = body.get(0)
    max_iv = body.get(2)
    if _is_int(sub_id):
      result['subscription_id'] = sub_id
    if _is_int(max_iv):
      result['max_interval'] = max_iv
    parts = ['SubscribeResp']
    if _is_int(sub_id):
      parts.append(f'sub=0x{sub_id:X}')
    if _is_int(max_iv):
      parts.append(f'max={max_iv}s')
    result['summary'] = ' '.join(parts)
    return result

  if opcode == 0x05:  # ReportData {0: SubscriptionId, 1: AttributeReports, 2: EventReports, 3: MoreChunked, 4: SuppressResponse}
    if _is_int(body.get(0)):
      result['subscription_id'] = body.get(0)
    if isinstance(body.get(3), bool):
      result['more_chunked_messages'] = body.get(3)
    reports_c = _as_container(body.get(1))
    reports: List[Dict[str, Any]] = []
    for item in reports_c.values() if reports_c else []:
      rep = _as_container(item)
      if rep is None:
        continue
      status_ib_c = _as_container(rep.get(0))
      data_ib_c = _as_container(rep.get(1))
      if data_ib_c is not None:
        path = _decode_attribute_path(data_ib_c.get(1))
        if path is not None:
          raw_val = data_ib_c.get(2)
          entry: Dict[str, Any] = {
              'path': path,
              'value': tlv_to_json(raw_val),
              'value_preview': _format_scalar_preview(raw_val),
          }
          if _is_int(data_ib_c.get(0)):
            entry['data_version'] = data_ib_c.get(0)
          reports.append(entry)
      elif status_ib_c is not None:
        path = _decode_attribute_path(status_ib_c.get(0))
        st = _decode_status_ib(status_ib_c.get(1))
        if path is not None:
          reports.append({'path': path, 'status': st})

    event_reports_c = _as_container(body.get(2))
    event_reports: List[Dict[str, Any]] = []
    for item in event_reports_c.values() if event_reports_c else []:
      rep = _as_container(item)
      if rep is None:
        continue
      ev_status_c = _as_container(rep.get(0))
      ev_data_c = _as_container(rep.get(1))
      if ev_data_c is not None:
        path = _decode_event_path(ev_data_c.get(0))
        if path is not None:
          ev_entry: Dict[str, Any] = {'path': path}
          if _is_int(ev_data_c.get(1)):
            ev_entry['event_number'] = ev_data_c.get(1)
          if _is_int(ev_data_c.get(2)):
            ev_entry['priority'] = ev_data_c.get(2)
          if ev_data_c.get(6) is not None:
            raw_ev_val = ev_data_c.get(6)
            ev_entry['data'] = tlv_to_json(raw_ev_val)
            ev_entry['value_preview'] = _format_scalar_preview(raw_ev_val)
          event_reports.append(ev_entry)
      elif ev_status_c is not None:
        path = _decode_event_path(ev_status_c.get(0))
        st = _decode_status_ib(ev_status_c.get(1))
        if path is not None:
          event_reports.append({'path': path, 'status': st})

    result['reports'] = reports
    result['paths'] = [r['path'] for r in reports]
    if event_reports:
      result['event_reports'] = event_reports
    st_code, st_name, is_err = _collect_status(reports + event_reports)
    result['status_code'] = st_code
    result['status_name'] = st_name
    result['is_error'] = is_err
    if reports:
      first = reports[0]
      extra = f' +{len(reports) - 1}' if len(reports) > 1 else ''
      if 'status' in first and isinstance(first['status'], dict):
        result['summary'] = (
            f'ReportData {_fmt_attr_path(first["path"])}'
            f' -> {_fmt_status_ib(first["status"])}{extra}'
        )
      else:
        result['summary'] = (
            f'ReportData {_fmt_attr_path(first["path"])}'
            f'={first.get("value_preview", "")}{extra}'
        )
    elif event_reports:
      first_ev = event_reports[0]
      extra = f' +{len(event_reports) - 1}' if len(event_reports) > 1 else ''
      if 'status' in first_ev and isinstance(first_ev['status'], dict):
        result['summary'] = (
            f'ReportData Event {_fmt_event_path(first_ev["path"])}'
            f' -> {_fmt_status_ib(first_ev["status"])}{extra}'
        )
      else:
        result['summary'] = (
            f'ReportData Event {_fmt_event_path(first_ev["path"])}{extra}'
        )
    return result

  if opcode == 0x06:  # WriteRequest {0: SuppressResponse, 1: TimedRequest, 2: WriteRequests}
    if isinstance(body.get(1), bool):
      result['timed_request'] = body.get(1)
    reqs_c = _as_container(body.get(2))
    requests: List[Dict[str, Any]] = []
    for item in reqs_c.values() if reqs_c else []:
      data_ib = _as_container(item)
      if data_ib is None:
        continue
      path = _decode_attribute_path(data_ib.get(1))
      if path is None:
        continue
      raw_val = data_ib.get(2)
      requests.append({
          'path': path,
          'value': tlv_to_json(raw_val),
          'value_preview': _format_scalar_preview(raw_val),
      })
    result['requests'] = requests
    result['paths'] = [r['path'] for r in requests]
    if requests:
      first = requests[0]
      extra = f' +{len(requests) - 1}' if len(requests) > 1 else ''
      result['summary'] = (
          f'Write {_fmt_attr_path(first["path"])}'
          f'={first.get("value_preview", "")}{extra}'
      )
    return result

  if opcode == 0x07:  # WriteResponse {0: WriteResponses}
    resps_c = _as_container(body.get(0))
    responses: List[Dict[str, Any]] = []
    for item in resps_c.values() if resps_c else []:
      st_ib = _as_container(item)
      if st_ib is None:
        continue
      path = _decode_attribute_path(st_ib.get(0))
      st = _decode_status_ib(st_ib.get(1))
      if path is not None:
        responses.append({'path': path, 'status': st})
    result['responses'] = responses
    result['paths'] = [r['path'] for r in responses]
    st_code, st_name, is_err = _collect_status(responses)
    result['status_code'] = st_code
    result['status_name'] = st_name
    result['is_error'] = is_err
    if responses:
      first = responses[0]
      extra = f' +{len(responses) - 1}' if len(responses) > 1 else ''
      st = first.get('status')
      if isinstance(st, dict):
        result['summary'] = (
            f'WriteResp {_fmt_attr_path(first["path"])}'
            f' -> {_fmt_status_ib(st)}{extra}'
        )
      else:
        result['summary'] = f'WriteResp {_fmt_attr_path(first["path"])}{extra}'
    return result

  if opcode == 0x08:  # InvokeRequest {0: SuppressResponse, 1: TimedRequest, 2: InvokeRequests}
    if isinstance(body.get(1), bool):
      result['timed_request'] = body.get(1)
    reqs_c = _as_container(body.get(2))
    requests = []
    for item in reqs_c.values() if reqs_c else []:
      cmd_ib = _as_container(item)
      if cmd_ib is None:
        continue
      path = _decode_command_path(cmd_ib.get(0))
      if path is None:
        continue
      fields = cmd_ib.get(1)
      entry = {'path': path}
      if fields is not None:
        entry['fields'] = tlv_to_json(fields)
      requests.append(entry)
    result['requests'] = requests
    result['paths'] = [r['path'] for r in requests]
    if requests:
      extra = f' +{len(requests) - 1}' if len(requests) > 1 else ''
      result['summary'] = f'Invoke {_fmt_cmd_path(requests[0]["path"])}{extra}'
    return result

  if opcode == 0x09:  # InvokeResponse {0: SuppressResponse, 1: InvokeResponses, 2: MoreChunked}
    resps_c = _as_container(body.get(1))
    responses = []
    for item in resps_c.values() if resps_c else []:
      resp_ib = _as_container(item)
      if resp_ib is None:
        continue
      cmd_data = _as_container(resp_ib.get(0))
      cmd_status = _as_container(resp_ib.get(1))
      if cmd_data is not None:
        path = _decode_command_path(cmd_data.get(0))
        if path is not None:
          entry = {'path': path}
          fields = cmd_data.get(1)
          if fields is not None:
            entry['fields'] = tlv_to_json(fields)
          responses.append(entry)
      elif cmd_status is not None:
        path = _decode_command_path(cmd_status.get(0))
        st = _decode_status_ib(cmd_status.get(1))
        if path is not None:
          responses.append({'path': path, 'status': st})
    result['responses'] = responses
    result['paths'] = [r['path'] for r in responses]
    st_code, st_name, is_err = _collect_status(responses)
    result['status_code'] = st_code
    result['status_name'] = st_name
    result['is_error'] = is_err
    if responses:
      first = responses[0]
      extra = f' +{len(responses) - 1}' if len(responses) > 1 else ''
      st = first.get('status')
      if isinstance(st, dict):
        result['summary'] = (
            f'InvokeResp {_fmt_cmd_path(first["path"])}'
            f' -> {_fmt_status_ib(st)}{extra}'
        )
      else:
        result['summary'] = f'InvokeResp {_fmt_cmd_path(first["path"])}{extra}'
    return result

  if opcode == 0x0A:  # TimedRequest {0: Timeout}
    timeout_ms = body.get(0)
    if _is_int(timeout_ms):
      result['timeout_ms'] = timeout_ms
      result['summary'] = f'TimedRequest timeout={timeout_ms}ms'
    return result

  return result
