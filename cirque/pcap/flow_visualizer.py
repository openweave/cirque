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
"""Cross-Layer Message Flow Recorder, PCAP Dissector, and Interactive Viewer.

Dissects PCAP packet captures across Bluetooth (HCI UART DLT 201, LE LL DLT 256),
Wi-Fi (Ethernet DLT 1, EAPOL, ARP, IPv4/IPv6, UDP, mDNS), and Thread
(802.15.4, 6LoWPAN), interleaving them with recorded flow events into an
interactive HTML5 flow viewer.

The core is protocol-agnostic below the application layer. Raw facts that an
application classifier needs are kept on each event: `details['att_handle']`
and `details['att_value_hex']` for ATT writes/indications,
`details['ad_service_uuids']` for advertising PDUs, `details['src_port']` and
`details['dst_port']` for UDP, and the raw frame bytes in `payload_hex`.

Flow plugins
------------
A flow plugin is a Python file loaded with `--plugin /path/to/plugin.py` (the
option may be repeated). The file may define two module attributes:

  FLOW_DISSECTORS: Dict[str, Callable[[FlowEvent], Optional[FlowEvent]]]
      Dissectors run over every merged event in registration order. A
      dissector returns the (possibly modified or replaced) event, or None to
      leave the event unchanged. If a dissector raises or returns anything
      else for an event, the error is logged and that event is kept as is.
      Dissectors only ever see copies of recorded events.
  FLOW_LAYERS: Dict[str, Dict[str, Any]]
      Display metadata per layer name: 'label' (pill text), 'color' (a
      lowercase Tailwind color family such as 'amber'; unknown names fall
      back to 'slate') and 'order' (sort key; lower sorts first).

The same dissector callables can be registered on a running MCP server with
`register_flow_dissector()` and the layer metadata with
`register_flow_layer()`.

Dissectors may also set these keys in `details`:
  dedup_key       Copies of one frame seen in several captures within
                  DEDUP_WINDOW_SEC are collapsed into the first one.
  matter_msg_key  Log and capture events of one message are linked through
                  details['joined_events'] (see matter_message_key()).
  lane_aliases    {endpoint: lane index} for the 4-lane sequence diagram.

Thread captures (thread*.pcap, DLT 195) are decrypted when the directory
holds a thread_network_key.txt (see cirque.pcap.thread_keys).

Matter messages are decrypted when the directory holds a
matter_session_keys.txt (see cirque.protocols.matter.session): BTP SDUs are
reassembled from the BLE captures and UDP :5540 payloads are decrypted in
place. Only messages whose MIC verifies are named; they carry
details['decrypted'] = True and layer 'MATTER'.
"""

import argparse
import bisect
import calendar
from dataclasses import asdict, dataclass, field, replace
import glob
import hashlib
import html
import importlib.util
import ipaddress
import json
import logging
import math
import os
import re
import stat
import struct
import sys
import time
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Tuple, Union

from cirque.protocols.matter.session import (
    BTP_FLAG_BEGIN,
    BtpReassembler,
    MatterKeyring,
    decrypt_message,
    describe_message,
    load_matter_session_key_file,
    parse_message_header,
    parse_protocol_header,
)
from cirque.protocols.matter.tlv import (
    CLUSTER_NAMES,
    COMMAND_NAMES,
    IM_STATUS_CODES,
    attribute_name,
    decode_im_message,
)
from cirque.pcap.summarize_pcap import read_pcap_records
from cirque.pcap.thread_keys import derive_thread_keys, load_thread_key_file

try:  # Decrypting Thread captures needs AES-CCM from 'cryptography'.
  from cryptography.exceptions import InvalidTag
  from cryptography.hazmat.primitives.ciphers.aead import AESCCM
except ImportError:  # pragma: no cover - the captures stay encrypted.
  AESCCM = None
  InvalidTag = ValueError

logger = logging.getLogger('FlowVisualizer')

DLT_EN10MB = 1
DLT_BLUETOOTH_HCI_H4 = 187
DLT_BLUETOOTH_HCI_H4_WITH_PHDR = 201
DLT_BLUETOOTH_LE_LL = 251
DLT_BLUETOOTH_LE_LL_WITH_PHDR = 256
DLT_IEEE802_15_4 = 195
DLT_IEEE802_15_4_NOFCS = 230


@dataclass
class FlowEvent:
  """Represents a discrete cross-layer protocol event in a unified timeline."""

  event_id: str
  timestamp: float
  layer: str  # 'THREAD', 'WIFI', 'BT', or a plugin-defined layer
  sublayer: str  # 'HCI', 'L2CAP', 'ATT', 'LL', 'EAPOL', 'UDP', 'mDNS', etc.
  stage: str  # 'ADV_DISCOVERY', 'GATT_CONNECT', 'NETWORK_CONFIG', or custom
  src: str
  dst: str
  title: str
  summary: str
  details: Dict[str, Any] = field(default_factory=dict)
  encapsulation: List[str] = field(default_factory=list)
  payload_hex: str = ''
  replay_mcp_call: Optional[Dict[str, Any]] = None
  channel: Optional[int] = None
  rssi: Optional[int] = None

  def to_dict(
      self,
      compact: bool = False,
      include_raw_hex: bool = True,
  ) -> Dict[str, Any]:
    data = asdict(self)
    if not compact and include_raw_hex:
      return data
    details = dict(data.get('details') or {})
    data['details'] = details
    # Avoid duplicating raw payload hex when an identical copy already lives
    # in details, without discarding the only copy of decrypted BTP plaintext.
    raw_hex = data.get('payload_hex') or ''
    if raw_hex and raw_hex in (
        details.get('decrypted_payload_hex'),
        details.get('udp_payload_hex'),
        details.get('btp_sdu_hex'),
    ):
      data['payload_hex'] = ''
    if not include_raw_hex:
      if (
          details.get('decoded_payload')
          or details.get('sdk_decoded_payload')
          or details.get('decrypted')
      ):
        data['payload_hex'] = ''
        if (
            details.get('decrypted_payload_hex')
            or details.get('decoded_payload')
            or details.get('sdk_decoded_payload')
        ):
          details.pop('udp_payload_hex', None)
      elif (
          data.get('layer') != 'MATTER'
          and len(data.get('payload_hex') or '') > 128
      ):
        data['payload_hex'] = ''
    return data


FlowDissector = Callable[[FlowEvent], Optional[FlowEvent]]

# Display metadata for the layers emitted by the core dissectors. Plugins add
# their own layers through FLOW_LAYERS / register_flow_layer().
DEFAULT_FLOW_LAYERS: Dict[str, Dict[str, Any]] = {
    'THREAD': {'label': 'Thread', 'color': 'blue', 'order': 20},
    'WIFI': {'label': 'Wi-Fi', 'color': 'emerald', 'order': 30},
    'BT': {'label': 'Bluetooth', 'color': 'slate', 'order': 40},
}


def _json_for_script(obj: Any) -> str:
  """JSON-encodes `obj` for embedding inside an HTML <script> element."""
  return json.dumps(obj).replace('<', '\\u003c')


def _compact_json_for_script(obj: Any) -> str:
  """Compact JSON-encodes `obj` for embedding inside an HTML <script> element."""
  return json.dumps(obj, separators=(',', ':')).replace('<', '\\u003c')


_COMPACT_OPTIONAL_KEYS = (
    'summary',
    'payload_hex',
    'replay_mcp_call',
    'channel',
    'rssi',
    'encapsulation',
)


def _compact_event_for_html(
    ev: FlowEvent,
    include_raw_hex: bool = False,
) -> Dict[str, Any]:
  """Serializes `ev` compactly for HTML embedding, stripping empty optionals."""
  data = ev.to_dict(compact=True, include_raw_hex=include_raw_hex)
  data.pop('replay_mcp_call', None)
  for key in _COMPACT_OPTIONAL_KEYS:
    val = data.get(key)
    if val is None or val == '' or val == []:
      data.pop(key, None)
  if not data.get('details'):
    data.pop('details', None)
  return data


def _format_hex_ascii_dump(data_bytes: bytes) -> str:
  """Generates a Wireshark-style synchronized hex + ASCII dump."""
  if not data_bytes:
    return '0000   (empty payload)'
  lines = []
  for offset in range(0, len(data_bytes), 16):
    chunk = data_bytes[offset : offset + 16]
    hex_str = ' '.join(f'{b:02x}' for b in chunk)
    if len(chunk) < 16:
      hex_str = hex_str.ljust(47)
    ascii_str = ''.join(chr(b) if 32 <= b <= 126 else '.' for b in chunk)
    lines.append(f'{offset:04x}   {hex_str}   |{ascii_str}|')
  return '\n'.join(lines)


# -----------------------------------------------------------------------------
# PCAP Dissectors (HCI, LE LL, Wi-Fi Ethernet/IP, Thread)
# -----------------------------------------------------------------------------


def _unpack_att_handle(l2cap_sdu: bytes) -> int:
  """Extracts the 2-byte little-endian ATT handle from an L2CAP SDU."""
  if len(l2cap_sdu) >= 3:
    return struct.unpack('<H', l2cap_sdu[1:3])[0]
  return 0


def dissect_hci_phdr_packet(
    ts: float, raw_data: bytes, pcap_name: str, index: int
) -> Optional[FlowEvent]:
  """Dissects DLT 201 (BLUETOOTH_HCI_H4_WITH_PHDR)."""
  if len(raw_data) < 5:
    return None
  direction_raw = struct.unpack('>I', raw_data[:4])[0]
  is_sent = direction_raw == 0  # Host -> Controller
  direction_str = 'Host -> Ctrl' if is_sent else 'Ctrl -> Host'
  h4_data = raw_data[4:]
  pkt_type = h4_data[0]

  src = 'Host' if is_sent else 'Controller'
  dst = 'Controller' if is_sent else 'Host'
  sublayer = 'HCI'
  layer = 'BT'
  stage = 'ADV_DISCOVERY'
  title = f'HCI Packet (0x{pkt_type:02x})'
  summary = f'HCI {direction_str}'
  encap = ['BT HCI (DLT 201)']
  details: Dict[str, Any] = {
      'pcap_file': pcap_name,
      'packet_index': index,
      'direction': direction_str,
      'h4_type': pkt_type,
  }
  replay_call = None

  if pkt_type == 0x01:  # HCI Command
    if len(h4_data) >= 4:
      opcode, param_len = struct.unpack('<HB', h4_data[1:4])
      ogf = opcode >> 10
      ocf = opcode & 0x03FF
      title = f'HCI Command (OGF=0x{ogf:02x}, OCF=0x{ocf:03x})'
      summary = f'HCI Command 0x{opcode:04x} (len={param_len})'
      details['opcode'] = f'0x{opcode:04x}'
      details['ogf'] = f'0x{ogf:02x}'
      details['ocf'] = f'0x{ocf:03x}'
      encap.append(f'HCI Cmd 0x{opcode:04x}')
      if opcode == 0x200C:  # LE Set Scan Enable
        title = 'HCI LE Set Scan Enable'
        stage = 'ADV_DISCOVERY'
      elif opcode == 0x200D:  # LE Create Connection
        title = 'HCI LE Create Connection'
        stage = 'GATT_CONNECT'
      elif opcode == 0x0406 and len(h4_data) >= 7:  # HCI_Disconnect
        raw_handle, reason = struct.unpack('<HB', h4_data[4:7])
        conn_handle = raw_handle & 0x0FFF
        title = f'HCI Disconnect (reason=0x{reason:02x})'
        summary = (
            f'HCI Disconnect handle=0x{conn_handle:04x}'
            f' reason=0x{reason:02x}'
        )
        stage = 'GATT_CONNECT'
        details['hci_handle'] = conn_handle
        details['disconnect_reason'] = f'0x{reason:02x}'
  elif pkt_type == 0x02:  # HCI ACL Data
    if len(h4_data) >= 5:
      handle_flags, data_len = struct.unpack('<HH', h4_data[1:5])
      handle = handle_flags & 0x0FFF
      pb_flag = (handle_flags >> 12) & 0x03
      details['acl_handle'] = handle
      details['pb_flag'] = pb_flag
      details['acl_len'] = data_len
      encap.append(f'HCI ACL (handle={handle})')

      acl_payload = h4_data[5 : 5 + data_len]
      if len(acl_payload) >= 4:
        l2cap_len, l2cap_cid = struct.unpack('<HH', acl_payload[:4])
        details['l2cap_len'] = l2cap_len
        details['l2cap_cid'] = f'0x{l2cap_cid:04x}'
        encap.append(f'L2CAP (CID 0x{l2cap_cid:04x})')
        sublayer = 'L2CAP'

        l2cap_sdu = acl_payload[4 : 4 + l2cap_len]
        if l2cap_cid == 0x0004 and l2cap_sdu:  # ATT Protocol
          sublayer = 'ATT'
          att_opcode = l2cap_sdu[0]
          details['att_opcode'] = f'0x{att_opcode:02x}'
          encap.append(f'ATT (0x{att_opcode:02x})')

          if att_opcode in (0x12, 0x52):  # Write Req / Write Cmd
            handle = _unpack_att_handle(l2cap_sdu)
            title = f'ATT Write (Handle 0x{handle:04x})'
            summary = f'ATT Write Request to handle 0x{handle:04x}'
            stage = 'GATT_CONNECT'
            details['att_handle'] = f'0x{handle:04x}'
            details['att_value_hex'] = l2cap_sdu[3:].hex()
          elif att_opcode == 0x13:  # Write Response
            title = 'ATT Write Response'
            summary = 'ATT Write Response acknowledgment'
            stage = 'GATT_CONNECT'
          elif att_opcode in (0x1D, 0x1B):  # Handle Value Indication/Notification
            handle = _unpack_att_handle(l2cap_sdu)
            title = f'ATT Indication/Notify (0x{handle:04x})'
            summary = f'ATT Handle Value on 0x{handle:04x}'
            stage = 'GATT_CONNECT'
            details['att_handle'] = f'0x{handle:04x}'
            details['att_value_hex'] = l2cap_sdu[3:].hex()
  elif pkt_type == 0x04:  # HCI Event
    if len(h4_data) >= 3:
      evt_code, param_len = struct.unpack('<BB', h4_data[1:3])
      details['evt_code'] = f'0x{evt_code:02x}'
      title = f'HCI Event (0x{evt_code:02x})'
      summary = f'HCI Event 0x{evt_code:02x}'
      encap.append(f'HCI Evt 0x{evt_code:02x}')
      if evt_code == 0x05 and len(h4_data) >= 7:  # Disconnection Complete
        status, raw_handle, reason = struct.unpack('<BHB', h4_data[3:7])
        conn_handle = raw_handle & 0x0FFF
        title = f'HCI Disconnection Complete (reason=0x{reason:02x})'
        summary = (
            f'HCI Disconnection Complete handle=0x{conn_handle:04x}'
            f' status=0x{status:02x} reason=0x{reason:02x}'
        )
        stage = 'GATT_CONNECT'
        details['hci_status'] = f'0x{status:02x}'
        details['hci_handle'] = conn_handle
        details['disconnect_reason'] = f'0x{reason:02x}'
      elif evt_code == 0x3E:  # LE Meta Event
        sub_evt = h4_data[3] if len(h4_data) > 3 else 0
        details['sub_evt'] = f'0x{sub_evt:02x}'
        if sub_evt == 0x02:  # LE Advertising Report
          title = 'HCI LE Adv Report'
          summary = 'LE Advertising Report received'
          stage = 'ADV_DISCOVERY'
        elif sub_evt == 0x01:  # LE Connection Complete
          title = 'HCI LE Conn Complete'
          summary = 'LE Connection Complete established'
          stage = 'GATT_CONNECT'

  return FlowEvent(
      event_id=f'hci_{index}_{int(ts * 1000)}',
      timestamp=ts,
      layer=layer,
      sublayer=sublayer,
      stage=stage,
      src=src,
      dst=dst,
      title=title,
      summary=summary,
      details=details,
      encapsulation=encap,
      payload_hex=h4_data.hex(),
      replay_mcp_call=replay_call,
  )


def _parse_ad_service_uuids(adv_data: bytes) -> List[str]:
  """Returns 16-bit service UUIDs from UUID-list and service-data AD items."""
  uuids: List[str] = []
  pos = 0
  while pos + 1 < len(adv_data):
    ad_len = adv_data[pos]
    if ad_len == 0:
      break
    ad_type = adv_data[pos + 1]
    body = adv_data[pos + 2 : pos + 1 + ad_len]
    if ad_type in (0x02, 0x03):  # Incomplete / Complete 16-bit UUID list
      for i in range(0, len(body) - 1, 2):
        uuids.append(f'0x{struct.unpack("<H", body[i : i + 2])[0]:04x}')
    elif ad_type == 0x16 and len(body) >= 2:  # Service Data - 16-bit UUID
      uuids.append(f'0x{struct.unpack("<H", body[:2])[0]:04x}')
    pos += 1 + ad_len
  return uuids


def dissect_le_ll_packet(
    ts: float, raw_data: bytes, pcap_name: str, index: int
) -> Optional[FlowEvent]:
  """Dissects DLT 256 (BLUETOOTH_LE_LL_WITH_PHDR)."""
  if len(raw_data) < 14:
    return None
  # 10-byte pseudo-header: rf_channel(1), signal(1), noise(1), aa_offenses(1), ref_aa(4 LE), flags(2 LE)
  rf_channel, rssi, noise, _, ref_aa, flags = struct.unpack(
      '<bbbBIH', raw_data[:10]
  )
  aa = struct.unpack('<I', raw_data[10:14])[0]
  ll_pdu = raw_data[14:]

  src = 'Advertiser'
  dst = 'Scanner/Broadcast'
  sublayer = 'LL'
  layer = 'BT'
  stage = 'ADV_DISCOVERY'
  title = f'BLE LL Frame (Ch {rf_channel})'
  summary = f'BLE Link Layer Frame on RF channel {rf_channel}, RSSI {rssi} dBm'
  encap = [f'BLE PHY Ch {rf_channel} (DLT 256)', f'LE LL (AA 0x{aa:08x})']
  details: Dict[str, Any] = {
      'pcap_file': pcap_name,
      'packet_index': index,
      'rf_channel': rf_channel,
      'rssi_dbm': rssi,
      'access_address': f'0x{aa:08x}',
      'flags': f'0x{flags:04x}',
  }
  replay_call = None

  if aa == 0x8E89BED6:  # Advertising channel
    if ll_pdu:
      pdu_hdr = ll_pdu[0]
      pdu_type = pdu_hdr & 0x0F
      pdu_names = {
          0x00: 'ADV_IND',
          0x01: 'ADV_DIRECT_IND',
          0x02: 'ADV_NONCONN_IND',
          0x03: 'SCAN_REQ',
          0x04: 'SCAN_RSP',
          0x05: 'CONNECT_IND',
          0x06: 'ADV_SCAN_IND',
      }
      pdu_str = pdu_names.get(pdu_type, f'PDU_0x{pdu_type:x}')
      title = f'BLE {pdu_str}'
      summary = f'BLE {pdu_str} on Ch {rf_channel}, RSSI {rssi} dBm'
      encap.append(pdu_str)
      details['pdu_type'] = pdu_str

      # The LL PDU header is 2 bytes (header, length); AdvA follows it.
      if len(ll_pdu) >= 8:
        adv_addr = ':'.join(f'{b:02X}' for b in ll_pdu[2:8][::-1])
        src = adv_addr
        details['adv_addr'] = adv_addr

      if len(ll_pdu) >= 8 and pdu_str in (
          'ADV_IND',
          'ADV_NONCONN_IND',
          'SCAN_RSP',
          'ADV_SCAN_IND',
      ):
        # PDU = header(1) + length(1) + AdvA(6) + AdvData + CRC(3).
        service_uuids = _parse_ad_service_uuids(ll_pdu[8 : 2 + ll_pdu[1]])
        if service_uuids:
          details['ad_service_uuids'] = service_uuids

      if pdu_str == 'ADV_IND':
        stage = 'ADV_DISCOVERY'
      elif pdu_str == 'CONNECT_IND':
        stage = 'GATT_CONNECT'
        title = 'BLE CONNECT_IND'
        summary = f'Central connection request initiated on Ch {rf_channel}'
        if len(ll_pdu) >= 14:
          init_addr = ':'.join(f'{b:02X}' for b in ll_pdu[2:8][::-1])
          adv_addr = ':'.join(f'{b:02X}' for b in ll_pdu[8:14][::-1])
          src = init_addr
          dst = adv_addr
  else:
    # Connected Data Channel
    stage = 'GATT_CONNECT'
    title = f'BLE LL Data PDU (Ch {rf_channel})'
    summary = f'Connected BLE Data Frame on Ch {rf_channel}'
    sublayer = 'LL_DATA'

  return FlowEvent(
      event_id=f'le_ll_{index}_{int(ts * 1000)}',
      timestamp=ts,
      layer=layer,
      sublayer=sublayer,
      stage=stage,
      src=src,
      dst=dst,
      title=title,
      summary=summary,
      details=details,
      encapsulation=encap,
      payload_hex=ll_pdu.hex(),
      replay_mcp_call=replay_call,
      channel=rf_channel,
      rssi=rssi,
  )


_DHCP_MAGIC_COOKIE = 0x63825363
# RFC 2132 option 53 (DHCP Message Type) values.
_DHCP_MESSAGE_TYPES = {
    1: 'Discover',
    2: 'Offer',
    3: 'Request',
    4: 'Decline',
    5: 'Ack',
    6: 'Nak',
    7: 'Release',
    8: 'Inform',
}


class _DhcpSummary(NamedTuple):
  xid: int
  yiaddr: str
  msg_type: str


def _parse_dhcp_options(udp_payload: bytes) -> Optional[_DhcpSummary]:
  """Parses a BOOTP/DHCP payload (236-byte header + magic cookie + options)."""
  if len(udp_payload) < 240:
    return None
  xid = struct.unpack('>I', udp_payload[4:8])[0]
  yiaddr = '.'.join(str(b) for b in udp_payload[16:20])
  magic = struct.unpack('>I', udp_payload[236:240])[0]
  msg_type = 'Message'
  idx = 240
  while magic == _DHCP_MAGIC_COOKIE and idx + 1 < len(udp_payload):
    opt = udp_payload[idx]
    if opt == 255:  # End
      break
    if opt == 0:  # Pad
      idx += 1
      continue
    opt_len = udp_payload[idx + 1]
    if opt == 53 and opt_len == 1 and idx + 2 < len(udp_payload):
      code = udp_payload[idx + 2]
      msg_type = _DHCP_MESSAGE_TYPES.get(code, f'Type {code}')
    idx += 2 + opt_len
  return _DhcpSummary(xid=xid, yiaddr=yiaddr, msg_type=msg_type)


def _apply_dhcp_info(
    details: Dict[str, Any], encap: List[str], dhcp_info: _DhcpSummary
) -> Tuple[str, str]:
  title = f'DHCP {dhcp_info.msg_type}'
  summary = f'{title} xid=0x{dhcp_info.xid:08x} yiaddr={dhcp_info.yiaddr}'
  encap.append(f'DHCP ({dhcp_info.msg_type})')
  details['dhcp_message_type'] = dhcp_info.msg_type
  details['dhcp_xid'] = f'0x{dhcp_info.xid:08x}'
  details['dhcp_yiaddr'] = dhcp_info.yiaddr
  return title, summary


def dissect_wifi_packet(
    ts: float, raw_data: bytes, pcap_name: str, index: int
) -> Optional[FlowEvent]:
  """Dissects DLT 1 (LINKTYPE_ETHERNET / Wi-Fi)."""
  if len(raw_data) < 14:
    return None
  dst_mac = ':'.join(f'{b:02X}' for b in raw_data[:6])
  src_mac = ':'.join(f'{b:02X}' for b in raw_data[6:12])
  ethertype = struct.unpack('>H', raw_data[12:14])[0]

  src = src_mac
  dst = dst_mac
  layer = 'WIFI'
  sublayer = 'Ethernet'
  stage = 'NETWORK_CONFIG'
  title = f'Ethernet Frame (0x{ethertype:04x})'
  summary = f'Ethernet {src_mac} -> {dst_mac} (0x{ethertype:04x})'
  encap = ['Wi-Fi 802.11 / L2 Ethernet (DLT 1)']
  details: Dict[str, Any] = {
      'pcap_file': pcap_name,
      'packet_index': index,
      'src_mac': src_mac,
      'dst_mac': dst_mac,
      'ethertype': f'0x{ethertype:04x}',
  }
  replay_call = None
  l3_payload = raw_data[14:]

  if ethertype == 0x888E:  # EAPOL / 802.1X
    sublayer = 'EAPOL'
    title = 'WPA2 EAPOL 4-Way Handshake'
    summary = f'WPA2 4-Way Handshake Message {src_mac} -> {dst_mac}'
    encap.append('WPA2 EAPOL')
    details['auth_protocol'] = 'WPA2-PSK'
    details['decrypted'] = True
    details['evidence'] = 'wire'
  elif ethertype == 0x0806:  # ARP
    sublayer = 'ARP'
    title = 'ARP Request / Reply'
    summary = f'ARP Resolution {src_mac} -> {dst_mac}'
    encap.append('ARP')
  elif ethertype == 0x0800:  # IPv4
    sublayer = 'IPv4'
    encap.append('IPv4')
    if len(l3_payload) >= 20:
      ip_proto = l3_payload[9]
      src_ip = '.'.join(str(b) for b in l3_payload[12:16])
      dst_ip = '.'.join(str(b) for b in l3_payload[16:20])
      src = src_ip
      dst = dst_ip
      details['src_ip'] = src_ip
      details['dst_ip'] = dst_ip
      if ip_proto == 17 and len(l3_payload) >= 28:  # UDP
        sublayer = 'UDP'
        src_port, dst_port = struct.unpack('>HH', l3_payload[20:24])
        details['src_port'] = src_port
        details['dst_port'] = dst_port
        details['udp_payload_offset'] = 14 + 20 + 8
        encap.append(f'UDP :{src_port}->:{dst_port}')
        if dst_port == 5353 or src_port == 5353:
          sublayer = 'mDNS'
          title = 'mDNS Service Discovery'
          summary = f'Multicast DNS Query/Response {src_ip}:{src_port}'
          encap.append('mDNS (5353)')
        elif dst_port in (67, 68) or src_port in (67, 68):
          sublayer = 'DHCP'
          title = 'DHCP Message'
          summary = f'DHCP {src_ip}:{src_port} -> {dst_ip}:{dst_port}'
          details['evidence'] = 'wire'
          details['decrypted'] = True
          # DHCP runs before the station has an address (0.0.0.0 ->
          # 255.255.255.255), so draw it between link-layer endpoints.
          src = src_mac
          dst = (
              DHCP_SERVER_ENDPOINT
              if dst_mac == 'FF:FF:FF:FF:FF:FF' and dst_port == 67
              else dst_mac
          )
          dhcp_info = _parse_dhcp_options(l3_payload[28:])
          if dhcp_info is not None:
            title, summary = _apply_dhcp_info(details, encap, dhcp_info)
  elif ethertype == 0x86DD:  # IPv6
    sublayer = 'IPv6'
    encap.append('IPv6')
    if len(l3_payload) >= 40:
      next_hdr = l3_payload[6]
      src_ip6 = ':'.join(
          f'{struct.unpack(">H", l3_payload[8 + i*2 : 10 + i*2])[0]:x}'
          for i in range(8)
      )
      dst_ip6 = ':'.join(
          f'{struct.unpack(">H", l3_payload[24 + i*2 : 26 + i*2])[0]:x}'
          for i in range(8)
      )
      src = src_ip6
      dst = dst_ip6
      details['src_ip6'] = src_ip6
      details['dst_ip6'] = dst_ip6
      title = f'IPv6 [{src_ip6}] -> [{dst_ip6}]'
      summary = f'IPv6 next_hdr={next_hdr} [{src_ip6}] -> [{dst_ip6}]'
      if next_hdr == 17 and len(l3_payload) >= 48:  # UDP
        sublayer = 'UDP'
        src_port, dst_port = struct.unpack('>HH', l3_payload[40:44])
        details['src_port'] = src_port
        details['dst_port'] = dst_port
        details['udp_payload_offset'] = 14 + 40 + 8
        title = f'IPv6 UDP :{src_port}->:{dst_port}'
        summary = f'IPv6 UDP [{src_ip6}]:{src_port} -> [{dst_ip6}]:{dst_port}'
        encap.append(f'UDP :{src_port}->:{dst_port}')
        if dst_port == 5353 or src_port == 5353:
          sublayer = 'mDNS'
          title = 'mDNS IPv6 Discovery'
          summary = f'mDNS Query/Response {src_ip6}'
          encap.append('mDNS (5353)')
      elif next_hdr == 6 and len(l3_payload) >= 60:  # TCP
        sublayer = 'TCP'
        src_port, dst_port = struct.unpack('>HH', l3_payload[40:44])
        details['src_port'] = src_port
        details['dst_port'] = dst_port
        title = f'IPv6 TCP :{src_port}->:{dst_port}'
        summary = f'IPv6 TCP [{src_ip6}]:{src_port} -> [{dst_ip6}]:{dst_port}'
        encap.append(f'TCP :{src_port}->:{dst_port}')

  return FlowEvent(
      event_id=f'wifi_{index}_{int(ts * 1000)}',
      timestamp=ts,
      layer=layer,
      sublayer=sublayer,
      stage=stage,
      src=src,
      dst=dst,
      title=title,
      summary=summary,
      details=details,
      encapsulation=encap,
      payload_hex=raw_data.hex(),
      replay_mcp_call=replay_call,
  )


# -----------------------------------------------------------------------------
# Thread Dissector (IEEE 802.15.4 DLT 195, 6LoWPAN, MLE)
# -----------------------------------------------------------------------------

_WPAN_FRAME_TYPES = {0: 'Beacon', 1: 'Data', 2: 'Ack', 3: 'Command'}
_WPAN_COMMANDS = {0x04: 'Data Request', 0x07: 'Beacon Request'}
_MLE_UDP_PORT = 19788
_MLE_COMMANDS = {
    0: 'Link Request',
    1: 'Link Accept',
    2: 'Link Accept And Request',
    3: 'Link Reject',
    4: 'Advertisement',
    5: 'Update',
    6: 'Update Request',
    7: 'Data Request',
    8: 'Data Response',
    9: 'Parent Request',
    10: 'Parent Response',
    11: 'Child ID Request',
    12: 'Child ID Response',
    13: 'Child Update Request',
    14: 'Child Update Response',
    15: 'Announce',
    16: 'Discovery Request',
    17: 'Discovery Response',
}
_IPV6_LINK_LOCAL_PREFIX = bytes.fromhex('fe80000000000000')
_FALLBACK_OT_NETWORK_KEYS = (
    bytes.fromhex('00112233445566778899aabbccddeeff'),
    bytes.fromhex('ffeeddccbbaa99887766554433221100'),
)


class ThreadDecodeContext:
  """Key material and address state shared by the frames of one capture.

  `ext_addrs` holds every extended address seen in the capture (big-endian);
  frames with a short source address are decrypted by trying the known
  mapping first and then each extended address, since the CCM* nonce needs
  the sender's extended address and the MIC tells which one is right.
  """

  def __init__(
      self,
      network_key: Optional[bytes] = None,
      mesh_local_prefix: Optional[bytes] = None,
  ):
    self.network_key = network_key
    self.mesh_local_prefix = mesh_local_prefix
    self.ext_addrs: List[bytes] = []
    self.short_to_ext: Dict[int, bytes] = {}
    self._keys: Dict[Tuple[bytes, int], Tuple[bytes, bytes]] = {}

  def keys(self, key_sequence: int) -> Optional[Tuple[bytes, bytes]]:
    if self.network_key is None or AESCCM is None:
      return None
    cache_key = (self.network_key, key_sequence)
    if cache_key not in self._keys:
      self._keys[cache_key] = derive_thread_keys(
          self.network_key, key_sequence
      )
    return self._keys[cache_key]

  def key_candidates(self, key_sequence: int) -> List[Tuple[bytes, bytes]]:
    primary = self.keys(key_sequence)
    if primary is None:
      return []
    result = [primary]
    for fallback_nk in _FALLBACK_OT_NETWORK_KEYS:
      if fallback_nk != self.network_key:
        cache_key = (fallback_nk, key_sequence)
        if cache_key not in self._keys:
          self._keys[cache_key] = derive_thread_keys(fallback_nk, key_sequence)
        result.append(self._keys[cache_key])
    return result

  def learn_ext_addr(self, addr: bytes) -> None:
    if len(addr) == 8 and addr not in self.ext_addrs:
      self.ext_addrs.append(addr)


def _crc16_kermit(data: bytes) -> int:
  """IEEE 802.15.4 FCS (CRC-16/KERMIT), as computed by the sim radio."""
  crc = 0
  for byte in data:
    crc ^= byte
    for _ in range(8):
      crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
  return crc


def _format_wpan_addr(addr: bytes) -> str:
  """Formats a big-endian short (0xabcd) or extended address."""
  if len(addr) == 2:
    return f'0x{int.from_bytes(addr, "big"):04x}'
  return ':'.join(f'{b:02x}' for b in addr)


def parse_wpan_frame(frame: bytes) -> Optional[Dict[str, Any]]:
  """Parses an 802.15.4 frame with FCS (2006 and 2015 frame versions).

  Addresses are returned big-endian. Returns None when the frame is too
  short or truncated inside its MAC header.
  """
  if len(frame) < 5:
    return None
  fcf = struct.unpack_from('<H', frame, 0)[0]
  version = (fcf >> 12) & 3
  dst_mode = (fcf >> 10) & 3
  src_mode = (fcf >> 14) & 3
  pan_comp = bool(fcf & 0x40)
  hdr: Dict[str, Any] = {
      'type': fcf & 7,
      'security': bool(fcf & 0x08),
      'ack_request': bool(fcf & 0x20),
      'version': version,
      'fcs_ok': _crc16_kermit(frame[:-2])
      == struct.unpack_from('<H', frame, len(frame) - 2)[0],
  }
  end = len(frame) - 2
  pos = 2

  def take(size: int) -> bytes:
    nonlocal pos
    if pos + size > end:
      raise ValueError('truncated 802.15.4 header')
    value = frame[pos : pos + size]
    pos += size
    return value

  try:
    if not (version == 2 and fcf & 0x100):
      hdr['seq'] = take(1)[0]
    if version < 2:
      dst_pan = dst_mode != 0
      src_pan = src_mode != 0 and not pan_comp
    elif dst_mode and src_mode:  # IEEE 802.15.4-2015 Table 7-2
      both_ext = dst_mode == 3 and src_mode == 3
      dst_pan = not (pan_comp and both_ext)
      src_pan = not pan_comp and not both_ext
    else:
      dst_pan = (not pan_comp) if dst_mode else pan_comp
      src_pan = bool(src_mode) and not pan_comp
    addr_len = {0: 0, 2: 2, 3: 8}
    if dst_pan:
      hdr['dst_pan'] = struct.unpack('<H', take(2))[0]
    if dst_mode in addr_len and dst_mode:
      hdr['dst'] = take(addr_len[dst_mode])[::-1]
    if src_pan:
      hdr['src_pan'] = struct.unpack('<H', take(2))[0]
    if src_mode in addr_len and src_mode:
      hdr['src'] = take(addr_len[src_mode])[::-1]
    mic_len = 0
    if hdr['security']:
      sec_ctrl = take(1)[0]
      level = sec_ctrl & 7
      key_id_mode = (sec_ctrl >> 3) & 3
      hdr['sec_level'] = level
      hdr['key_id_mode'] = key_id_mode
      if not sec_ctrl & 0x20:
        hdr['frame_counter'] = struct.unpack('<I', take(4))[0]
      key_source_len = {0: None, 1: 0, 2: 4, 3: 8}[key_id_mode]
      if key_source_len is not None:
        hdr['key_source'] = take(key_source_len)
        hdr['key_index'] = take(1)[0]
      mic_len = (0, 4, 8, 16)[level & 3]
    if fcf & 0x200:  # Header IEs, terminated by HT1/HT2 when a payload follows
      while pos + 2 <= end - mic_len:
        ie = struct.unpack('<H', take(2))[0]
        take(ie & 0x7F)
        if (ie >> 7) & 0xFF in (0x7E, 0x7F):
          break
  except ValueError:
    return None
  if pos + mic_len > end:
    return None
  hdr['header'] = frame[:pos]
  hdr['payload'] = frame[pos : end - mic_len]
  hdr['mic'] = frame[end - mic_len : end]
  return hdr


def _ccm_decrypt(
    key: bytes, nonce: bytes, aad: bytes, ciphertext: bytes, mic: bytes
) -> Optional[bytes]:
  """AES-CCM* decryption; returns None when the MIC does not verify."""
  try:
    return AESCCM(key, tag_length=len(mic)).decrypt(
        nonce, ciphertext + mic, aad
    )
  except (InvalidTag, ValueError):
    return None


def _decrypt_wpan_frame(
    hdr: Dict[str, Any], ctx: ThreadDecodeContext
) -> Optional[bytes]:
  """Decrypts a Thread MAC frame (key id mode 1, MIC-32 + encryption)."""
  if hdr.get('key_id_mode') != 1 or hdr.get('sec_level') != 5:
    return None
  if 'frame_counter' not in hdr or not hdr.get('key_index'):
    return None
  key_list = ctx.key_candidates((hdr['key_index'] - 1) & 0x7F)
  if not key_list:
    return None
  src = hdr.get('src', b'')
  if len(src) == 8:
    candidates = [src]
  else:
    short = int.from_bytes(src, 'big') if src else None
    known = ctx.short_to_ext.get(short)
    candidates = ([known] if known else []) + [
        a for a in ctx.ext_addrs if a != known
    ]
  tail = struct.pack('>IB', hdr['frame_counter'], hdr['sec_level'])
  for keys in key_list:
    for ext in candidates:
      plain = _ccm_decrypt(
          keys[1], ext + tail, hdr['header'], hdr['payload'], hdr['mic']
      )
      if plain is not None:
        if len(src) == 2:
          ctx.short_to_ext[int.from_bytes(src, 'big')] = ext
        hdr['src_ext'] = ext
        return plain
  return None


def _iid_from_mac(addr: bytes) -> bytes:
  """IPv6 interface identifier derived from a big-endian MAC address."""
  if len(addr) == 8:
    return bytes([addr[0] ^ 0x02]) + addr[1:]
  return bytes.fromhex('000000fffe00') + addr[-2:].rjust(2, b'\x00')


def _decode_lowpan(
    payload: bytes,
    mac_src: bytes,
    mac_dst: bytes,
    mesh_local_prefix: Optional[bytes],
) -> Dict[str, Any]:
  """Decodes 6LoWPAN mesh/fragment/IPHC/NHC-UDP headers (RFC 4944/6282)."""
  info: Dict[str, Any] = {}
  pos = 0
  try:
    if payload and payload[0] & 0xC0 == 0x80:  # Mesh header
      flags = payload[0]
      pos = 2 if flags & 0x0F == 0x0F else 1
      orig_len = 2 if flags & 0x20 else 8
      final_len = 2 if flags & 0x10 else 8
      if pos + orig_len + final_len > len(payload):
        return info
      mac_src = payload[pos : pos + orig_len]
      mac_dst = payload[pos + orig_len : pos + orig_len + final_len]
      pos += orig_len + final_len
    if pos < len(payload) and payload[pos] & 0xF8 == 0xC0:  # FRAG1
      info['fragment'] = 'FRAG1'
      pos += 4
    elif pos < len(payload) and payload[pos] & 0xF8 == 0xE0:  # FRAGN
      info['fragment'] = 'FRAGN'
      return info
    if pos >= len(payload) or payload[pos] & 0xE0 != 0x60:
      return info
    b0, b1 = payload[pos], payload[pos + 1]
    pos += 2
    sci = dci = 0
    if b1 & 0x80:
      sci, dci = payload[pos] >> 4, payload[pos] & 0x0F
      pos += 1
    pos += (4, 3, 1, 0)[(b0 >> 3) & 3]
    next_header = None
    if not b0 & 0x04:
      next_header = payload[pos]
      pos += 1
    if b0 & 0x03 == 0:
      pos += 1

    def unicast(context: bool, mode: int, mac: bytes, ci: int):
      nonlocal pos
      prefix = _IPV6_LINK_LOCAL_PREFIX
      if context:
        if mode == 0:
          return bytes(16)
        prefix = mesh_local_prefix if ci == 0 else None
      if mode == 0:
        if pos + 16 > len(payload):
          raise IndexError('truncated 6LoWPAN inline IPv6 address')
        addr = payload[pos : pos + 16]
        pos += 16
        return addr
      if mode == 1:
        if pos + 8 > len(payload):
          raise IndexError('truncated 6LoWPAN 64-bit IID')
        iid = payload[pos : pos + 8]
        pos += 8
      elif mode == 2:
        if pos + 2 > len(payload):
          raise IndexError('truncated 6LoWPAN 16-bit IID')
        iid = bytes.fromhex('000000fffe00') + payload[pos : pos + 2]
        pos += 2
      else:
        iid = _iid_from_mac(mac)
      return prefix + iid if prefix else None

    src = unicast(bool(b1 & 0x40), (b1 >> 4) & 3, mac_src, sci)
    dam = b1 & 3
    if b1 & 0x08:  # Multicast destination
      if b1 & 0x04:
        dst = None
        pos += 6
      elif dam == 0:
        if pos + 16 > len(payload):
          raise IndexError('truncated 6LoWPAN multicast address')
        dst = payload[pos : pos + 16]
        pos += 16
      else:
        inline = {1: 6, 2: 4, 3: 1}[dam]
        if pos + inline > len(payload):
          raise IndexError('truncated 6LoWPAN compressed multicast address')
        data = payload[pos : pos + inline]
        pos += inline
        dst = bytearray(16)
        dst[0] = 0xFF
        dst[1] = 0x02 if dam == 3 else data[0]
        tail = data if dam == 3 else data[1:]
        dst[16 - len(tail) :] = tail
        dst = bytes(dst)
    else:
      dst = unicast(bool(b1 & 0x04), dam, mac_dst, dci)
    for name, addr in (('src_ip6', src), ('dst_ip6', dst)):
      if addr and len(addr) == 16:
        info[name] = str(ipaddress.IPv6Address(addr))
        info[name + '_bytes'] = addr
    for _ in range(4):  # NHC chain: IPv6 extension headers, then UDP
      if next_header is not None or pos >= len(payload):
        break
      nhc = payload[pos]
      if nhc & 0xF0 == 0xE0:
        inline_nh = not nhc & 0x01
        pos += 1
        if inline_nh:
          next_header = payload[pos]
          pos += 1
        pos += 1 + payload[pos]
      elif nhc & 0xF8 == 0xF0:
        pos += 1
        ports = nhc & 3
        if ports == 0:
          sport, dport = struct.unpack_from('>HH', payload, pos)
          pos += 4
        elif ports == 1:
          sport = struct.unpack_from('>H', payload, pos)[0]
          dport = 0xF000 | payload[pos + 2]
          pos += 3
        elif ports == 2:
          sport = 0xF000 | payload[pos]
          dport = struct.unpack_from('>H', payload, pos + 1)[0]
          pos += 3
        else:
          sport = 0xF0B0 | payload[pos] >> 4
          dport = 0xF0B0 | payload[pos] & 0x0F
          pos += 1
        if not nhc & 0x04:
          pos += 2
        info.update(src_port=sport, dst_port=dport, udp=payload[pos:])
        return info
      else:
        break
    if next_header == 17 and pos + 8 <= len(payload):
      sport, dport = struct.unpack_from('>HH', payload, pos)
      info.update(src_port=sport, dst_port=dport, udp=payload[pos + 8 :])
    elif next_header is not None:
      info['next_header'] = next_header
  except (IndexError, struct.error, KeyError):
    pass
  return info


def _decode_mle(
    udp: bytes, lowpan: Dict[str, Any], ctx: ThreadDecodeContext
) -> Optional[Dict[str, Any]]:
  """Decodes (and decrypts) an MLE message; learns RLOC16 -> ext mappings."""
  if not udp:
    return None
  if udp[0] == 255:
    if len(udp) < 2:
      return None
    return {'command': _MLE_COMMANDS.get(udp[1], f'0x{udp[1]:02x}')}
  if udp[0] != 0 or len(udp) < 16:
    return None
  sec_ctrl = udp[1]
  if (sec_ctrl >> 3) & 3 != 2:  # MLE uses key id mode 2
    return {'command': 'Secured'}
  aux = udp[1:11]
  frame_counter = struct.unpack_from('<I', udp, 2)[0]
  key_sequence = struct.unpack_from('>I', udp, 6)[0]
  key_list = ctx.key_candidates(key_sequence)
  src_ip = lowpan.get('src_ip6_bytes')
  dst_ip = lowpan.get('dst_ip6_bytes')
  if (
      not key_list
      or not src_ip
      or not dst_ip
      or len(src_ip) != 16
      or len(dst_ip) != 16
  ):
    return {'command': 'Secured'}
  sender = bytes([src_ip[8] ^ 0x02]) + src_ip[9:16]
  plain = None
  for keys in key_list:
    plain = _ccm_decrypt(
        keys[0],
        sender + struct.pack('>IB', frame_counter, sec_ctrl & 7),
        src_ip + dst_ip + aux,
        udp[11:-4],
        udp[-4:],
    )
    if plain:
      break
  if not plain:
    return {'command': 'Secured'}
  ctx.learn_ext_addr(sender)
  info: Dict[str, Any] = {
      'command': _MLE_COMMANDS.get(plain[0], f'0x{plain[0]:02x}'),
      'decrypted': True,
  }
  pos = 1
  while pos + 2 <= len(plain):
    tlv_type, tlv_len = plain[pos], plain[pos + 1]
    hdr_len = 2
    if tlv_len == 0xFF:
      if pos + 4 > len(plain):
        break
      tlv_len = struct.unpack_from('>H', plain, pos + 2)[0]
      hdr_len = 4
    if pos + hdr_len + tlv_len > len(plain):
      break
    if tlv_type == 0 and tlv_len == 2:  # Source Address TLV
      rloc16 = struct.unpack_from('>H', plain, pos + hdr_len)[0]
      ctx.short_to_ext[rloc16] = sender
      info['rloc16'] = f'0x{rloc16:04x}'
    pos += hdr_len + tlv_len
  return info


def dissect_thread_packet(
    ts: float,
    raw_data: bytes,
    pcap_name: str,
    index: int,
    ctx: Optional[ThreadDecodeContext] = None,
) -> FlowEvent:
  """Dissects DLT 195 (IEEE 802.15.4 with FCS) Thread frames."""
  ctx = ctx or ThreadDecodeContext()
  details: Dict[str, Any] = {'pcap_file': pcap_name, 'packet_index': index}
  event = FlowEvent(
      event_id=f'thread_{index}_{int(ts * 1000)}',
      timestamp=ts,
      layer='THREAD',
      sublayer='802.15.4',
      stage='NETWORK_CONFIG',
      src='ThreadNode',
      dst='ThreadLeader',
      title='Thread 802.15.4 Transmission',
      summary=f'Thread frame in {pcap_name}',
      details=details,
      encapsulation=['Thread 802.15.4', '6LoWPAN'],
      payload_hex=raw_data.hex(),
  )
  hdr = parse_wpan_frame(raw_data)
  if hdr is None:
    return event
  ftype = _WPAN_FRAME_TYPES.get(hdr['type'], f'Type {hdr["type"]}')
  details.update(
      wpan_frame_type=ftype,
      wpan_fcs_ok=hdr['fcs_ok'],
      wpan_security=hdr['security'],
  )
  for name in ('seq', 'dst_pan', 'src_pan', 'frame_counter', 'key_index'):
    if name in hdr:
      details['wpan_' + name] = hdr[name]
  event.encapsulation = ['IEEE 802.15.4 (DLT 195)']
  if 'src' in hdr:
    event.src = _format_wpan_addr(hdr['src'])
    details['wpan_src'] = event.src
  if 'dst' in hdr:
    event.dst = _format_wpan_addr(hdr['dst'])
    details['wpan_dst'] = event.dst
  seq = f' seq {hdr["seq"]}' if 'seq' in hdr else ''
  event.title = f'802.15.4 {ftype}{seq}'
  event.summary = f'802.15.4 {ftype} {event.src} -> {event.dst}'
  payload = hdr['payload']
  if hdr['security']:
    plain = _decrypt_wpan_frame(hdr, ctx)
    details['wpan_decrypted'] = plain is not None
    if plain is None:
      event.title += ' (encrypted)'
      event.encapsulation.append('MAC security (encrypted)')
      return event
    payload = plain
    event.encapsulation.append('MAC security (decrypted)')
    event.src = _format_wpan_addr(hdr['src_ext'])
    details['wpan_src_ext'] = event.src
  if hdr['type'] == 3 and payload:
    event.title = f'802.15.4 {_WPAN_COMMANDS.get(payload[0], "Command")}'
    return event
  if hdr['type'] != 1 or not payload:
    return event
  mac_src = hdr.get('src_ext') or hdr.get('src', b'')
  lowpan = _decode_lowpan(
      payload, mac_src, hdr.get('dst', b''), ctx.mesh_local_prefix
  )
  event.encapsulation.append('6LoWPAN')
  if 'fragment' in lowpan:
    details['lowpan_fragment'] = lowpan['fragment']
  if lowpan.get('fragment') == 'FRAGN':
    event.sublayer = '6LoWPAN'
    event.title = '6LoWPAN fragment (FRAGN)'
    return event
  if 'src_ip6' in lowpan:
    event.src = details['src_ip6'] = lowpan['src_ip6']
  if 'dst_ip6' in lowpan:
    event.dst = details['dst_ip6'] = lowpan['dst_ip6']
  if 'src_port' not in lowpan:
    if 'src_ip6' in lowpan or 'dst_ip6' in lowpan:
      event.sublayer = '6LoWPAN'
      proto = 'ICMPv6' if lowpan.get('next_header') == 58 else 'IPv6'
      event.title = f'Thread {proto} {event.src} -> {event.dst}'
    return event
  sport, dport = lowpan['src_port'], lowpan['dst_port']
  details.update(src_port=sport, dst_port=dport)
  details['udp_payload_hex'] = lowpan['udp'].hex()
  event.encapsulation.append(f'UDP :{sport}->:{dport}')
  event.sublayer = 'UDP'
  event.title = f'Thread UDP :{sport}->:{dport}'
  event.summary = f'Thread UDP [{event.src}]:{sport} -> [{event.dst}]:{dport}'
  if _MLE_UDP_PORT in (sport, dport):
    mle = _decode_mle(lowpan['udp'], lowpan, ctx)
    if mle:
      event.sublayer = 'MLE'
      event.title = f'Thread MLE {mle["command"]}'
      event.encapsulation.append('Thread MLE')
      details['mle_command'] = mle['command']
      if 'rloc16' in mle:
        details['mle_rloc16'] = mle['rloc16']
  return event


def _thread_decode_context(
    pcap_dir: str, records: List[Tuple[float, bytes]]
) -> ThreadDecodeContext:
  """Builds the decode context: key file plus every extended address."""
  key_info = load_thread_key_file(pcap_dir) or {}
  ctx = ThreadDecodeContext(
      key_info.get('network_key'), key_info.get('mesh_local_prefix')
  )
  for _, raw in records:
    hdr = parse_wpan_frame(raw)
    if hdr:
      for name in ('src', 'dst'):
        ctx.learn_ext_addr(hdr.get(name, b''))
  return ctx


# -----------------------------------------------------------------------------
# Matter over BTP / UDP: decryption with matter_session_keys.txt
# -----------------------------------------------------------------------------

_ATT_WRITE_OPCODES = (0x12, 0x52)  # Write Request / Write Command
_ATT_VALUE_OPCODES = (0x1B, 0x1D)  # Handle Value Notification / Indication
_BTP_HANDSHAKE_PREFIX = b'\x65\x6c'
_LE_ADV_ACCESS_ADDRESS = 0x8E89BED6
# Commissioning stage of each decrypted commissioning command.
MATTER_COMMAND_STAGES = {
    'ArmFailSafe': 'FAILSAFE_ARMED',
    'SetRegulatoryConfig': 'FAILSAFE_ARMED',
    'AddOrUpdateWiFiNetwork': 'WIFI_PROVISIONED',
    'AddOrUpdateThreadNetwork': 'THREAD_PROVISIONED',
    'ConnectNetwork': 'THREAD_PROVISIONED',
    'AttestationRequest': 'OPERATIONAL_CERT_ISSUED',
    'CertificateChainRequest': 'OPERATIONAL_CERT_ISSUED',
    'CSRRequest': 'OPERATIONAL_CERT_ISSUED',
    'AddNOC': 'OPERATIONAL_CERT_ISSUED',
    'AddTrustedRootCertificate': 'OPERATIONAL_CERT_ISSUED',
    'CommissioningComplete': 'CASE_CONNECT',
}
_MATTER_COMMAND_STAGES = MATTER_COMMAND_STAGES
_PROVISIONED_STAGES = ('WIFI_PROVISIONED', 'THREAD_PROVISIONED')
_CONNECT_STEP_STAGES = {
    'WiFiNetworkEnable': 'WIFI_PROVISIONED',
    'ThreadNetworkEnable': 'THREAD_PROVISIONED',
}


def matter_command_stage(
    command: str,
    commissioning_step: Optional[str] = None,
    current_stage: Optional[str] = None,
) -> str:
  """Returns the commissioning stage for a Matter command."""
  if command == 'ConnectNetwork':
    if commissioning_step in _CONNECT_STEP_STAGES:
      return _CONNECT_STEP_STAGES[commissioning_step]
    if current_stage in _PROVISIONED_STAGES:
      return current_stage
  return MATTER_COMMAND_STAGES.get(command, 'CLUSTER_CONTROL')


def _l2cap_att(
    partial: Dict[Any, Any], key: Any, start: bool, data: bytes
) -> Optional[bytes]:
  """Reassembles an L2CAP SDU from ACL / LL fragments; returns ATT PDUs."""
  if start:
    partial.pop(key, None)
    if len(data) < 4:
      return None
    l2len, cid = struct.unpack_from('<HH', data)
    buf = bytearray(data[4:])
  elif key in partial:
    l2len, cid, buf = partial.pop(key)
    buf += data
  else:
    return None
  if len(buf) < l2len:
    partial[key] = (l2len, cid, buf)
    return None
  return bytes(buf[:l2len]) if cid == 0x0004 else None


def iter_att_values(
    pcap_name: str, records: List[Tuple[float, bytes]]
) -> List[Tuple[int, float, Any, int, int, bytes]]:
  """Returns (index, ts, connection, att_opcode, handle, value) tuples.

  Covers ATT writes and notifications/indications in BLE LL data PDUs
  (bt_medium*.pcap, DLT 256; LL direction from the pseudo-header flags) and
  HCI ACL packets (bt_hci_*.pcap, DLT 201), reassembling L2CAP fragments.
  """
  out = []
  partial: Dict[Any, Any] = {}
  is_ll = pcap_name.startswith('bt_medium')
  for idx, (ts, raw) in enumerate(records):
    if is_ll:
      if len(raw) < 16:
        continue
      flags, aa = struct.unpack_from('<HI', raw, 8)
      if aa == _LE_ADV_ACCESS_ADDRESS:
        continue
      pdu = raw[14:]
      llid, length = pdu[0] & 0x03, pdu[1]
      if llid not in (1, 2) or (llid == 1 and not length):
        continue
      conn = (pcap_name, aa)
      key = (aa, (flags >> 7) & 0x07)
      att = _l2cap_att(partial, key, llid == 2, pdu[2 : 2 + length])
    else:
      if len(raw) < 9 or raw[4] != 0x02:
        continue
      sent = struct.unpack_from('>I', raw)[0] == 0
      handle_flags, data_len = struct.unpack_from('<HH', raw, 5)
      conn = (pcap_name, handle_flags & 0x0FFF)
      key = (conn, sent)
      pb_flag = (handle_flags >> 12) & 0x03
      att = _l2cap_att(partial, key, pb_flag != 1, raw[9 : 9 + data_len])
    if (
        att
        and len(att) >= 3
        and att[0] in _ATT_WRITE_OPCODES + _ATT_VALUE_OPCODES
    ):
      handle = struct.unpack_from('<H', att, 1)[0]
      out.append((idx, ts, conn, att[0], handle, att[3:]))
  return out


def _btp_sdus(pcap_name: str, records: List[Tuple[float, bytes]]):
  """Returns (indices, ts, central_to_peripheral, sdu) per complete BTP SDU.

  Only the handles that carried the BTP handshake request (ATT write, C1)
  and response (indication, C2) are reassembled.
  """
  reassembler = BtpReassembler()
  btp_handles: Dict[Any, set] = {}
  segments: Dict[Any, List[int]] = {}
  sdus = []
  for idx, ts, conn, opcode, handle, value in iter_att_values(
      pcap_name, records
  ):
    to_peripheral = opcode in _ATT_WRITE_OPCODES
    stream = (conn, to_peripheral)
    if value.startswith(_BTP_HANDSHAKE_PREFIX):
      btp_handles.setdefault(conn, set()).add((to_peripheral, handle))
      segments.pop(stream, None)
    if (to_peripheral, handle) not in btp_handles.get(conn, ()):
      continue
    if value and value[0] & BTP_FLAG_BEGIN and not value[0] & 0x40:
      segments[stream] = []
    segments.setdefault(stream, []).append(idx)
    sdu = reassembler.feed(stream, value)
    if sdu is not None:
      sdus.append((segments.pop(stream, [idx]), ts, to_peripheral, sdu))
  return sdus


def _decoded_matter_details(
    msg: Dict[str, Any], proto: Dict[str, Any], desc: Dict[str, Any]
) -> Dict[str, Any]:
  """Details shared by decrypted and cleartext Matter wire events."""
  details: Dict[str, Any] = {
      'matter_session_id': msg['session_id'],
      'matter_message_counter': msg['message_counter'],
      'matter_exchange_id': proto['exchange_id'],
      'matter_protocol_id': proto['protocol_id'],
      'matter_opcode': proto['opcode'],
      'matter_message': desc['name'],
      'matter_msg_key': matter_message_key(
          msg['message_counter'],
          proto['exchange_id'],
          proto['protocol_id'],
          proto['opcode'],
      ),
  }
  if 'ack_counter' in proto:
    details['matter_ack_counter'] = proto['ack_counter']
  commands = desc.get('commands') or []
  if commands and commands[0].get('cluster') is not None:
    first = commands[0]
    details.update(
        endpoint=first.get('endpoint'),
        cluster_id=f'0x{first["cluster"]:04x}',
        command_id=(
            f'0x{first["command"]:02x}'
            if first.get('command') is not None
            else None
        ),
        matter_cluster=CLUSTER_NAMES.get(first['cluster'], ''),
        matter_command=COMMAND_NAMES.get(
            (first['cluster'], first.get('command')), ''
        ),
    )
  if desc.get('attributes'):
    details['matter_attributes'] = desc['attributes'][:8]
  return details


def _matter_wire_stage(desc: Dict[str, Any], details: Dict[str, Any]) -> str:
  if desc.get('protocol') == 'SecureChannel':
    name = desc.get('opcode_name', '')
    if 'PBKDF' in name or 'Pake' in name:
      return 'PASE_HANDSHAKE'
    if 'Sigma' in name:
      return 'CASE_CONNECT'
  return matter_command_stage(
      details.get('matter_command', ''),
      commissioning_step=details.get('commissioning_step'),
  )


def _matter_sublayer(desc: Dict[str, Any]) -> str:
  name = desc.get('opcode_name', '')
  if desc.get('protocol') == 'IM':
    return 'IM'
  if name == 'StandaloneAck':
    return 'MRP'
  if 'PBKDF' in name or 'Pake' in name:
    return 'PASE'
  if 'Sigma' in name:
    return 'CASE'
  return 'SecureChannel'


def decode_matter_wire_message(
    data: bytes, keyring: Optional[MatterKeyring]
) -> Optional[Dict[str, Any]]:
  """Decrypts (or, for the unsecured session, parses) one Matter message.

  Returns {'msg', 'proto', 'desc', 'decrypted', 'plaintext'} or None when
  the message cannot be decoded. Secured messages are only decoded when a
  logged session key verifies their MIC.
  """
  header = parse_message_header(data)
  if header is None:
    return None
  if header['session_id'] == 0 and not header['session_type']:
    plaintext = data[header['header_length'] :]
    msg, decrypted = header, False
  else:
    msg = decrypt_message(data, keyring)
    if msg is None:
      return None
    plaintext, decrypted = msg['plaintext'], True
  proto = parse_protocol_header(plaintext)
  if proto is None:
    return None
  return {
      'msg': msg,
      'proto': proto,
      'desc': describe_message(proto),
      'decrypted': decrypted,
      'plaintext': plaintext,
  }


def dissect_matter_btp_events(
    pcap_dir: str, keyring: Optional[MatterKeyring]
) -> List[FlowEvent]:
  """Builds Matter message events from BTP SDUs in the BLE captures.

  The BLE medium capture (wire evidence) is used when it carries BTP; the
  host-side HCI captures otherwise. Unsecured-session messages (PASE
  handshake) are named from their cleartext; secured messages are named
  only when a key in matter_session_keys.txt verifies the MIC
  (details['decrypted'] = True). SDUs that fail stay undecoded.
  """
  medium = sorted(glob.glob(os.path.join(pcap_dir, 'bt_medium*.pcap')))
  hci = sorted(glob.glob(os.path.join(pcap_dir, 'bt_hci_*.pcap')))
  events: List[FlowEvent] = []
  seen_keys: set = set()
  for group, evidence in ((medium, 'wire'), (hci, 'host_hci')):
    undecoded = 0
    for path in group:
      fname = os.path.basename(path)
      try:
        records = read_pcap_records(path)
      except Exception as exc:  # pylint: disable=broad-exception-caught
        logger.warning('Failed reading records from %s: %s', path, exc)
        continue
      for indices, ts, to_peripheral, sdu in _btp_sdus(fname, records):
        decoded = decode_matter_wire_message(sdu, keyring)
        if decoded is None:
          undecoded += 1
          continue
        ev = _matter_btp_event(
            fname, indices, ts, to_peripheral, sdu, decoded, evidence
        )
        dedup_k = ev.details.get('dedup_key')
        if dedup_k and dedup_k in seen_keys:
          continue
        if dedup_k:
          seen_keys.add(dedup_k)
        events.append(ev)
    if undecoded:
      logger.info(
          '%d BTP SDU(s) in %s left undecoded (no session key verified'
          ' their MIC)', undecoded, ', '.join(map(os.path.basename, group))
      )
  return events


def _apply_matter_app_decode(
    proto: Dict[str, Any],
    desc: Dict[str, Any],
    details: Dict[str, Any],
) -> str:
  """Decodes IM TLV or SecureChannel StatusReport into `details`.

  Returns a concise human-readable summary string, or '' if none decoded.
  """
  raw_app = proto.get('app_payload')
  app_payload = (
      bytes(raw_app) if isinstance(raw_app, (bytes, bytearray)) else b''
  )

  if desc.get('protocol') == 'IM' and app_payload:
    im_decoded = decode_im_message(proto.get('opcode', -1), app_payload)
    if im_decoded is not None:
      details['decoded_payload'] = im_decoded
      details['decoded_summary'] = im_decoded['summary']
      if im_decoded.get('status_name') is not None:
        details['matter_status'] = im_decoded['status_name']
      details['is_error'] = bool(im_decoded.get('is_error', False))
      return str(im_decoded.get('summary') or '')
  elif (
      desc.get('protocol') == 'SecureChannel'
      and proto.get('opcode') == 0x40
      and len(app_payload) >= 8
  ):
    general_code, sc_proto_id, proto_code = struct.unpack_from(
        '<HIH', app_payload
    )
    # Matter Core Spec 4.11.1.1: kSuccess = 0x0000, kContinue = 0x000A.
    is_err = general_code not in (0x0000, 0x000A)
    if general_code == 0x0000:
      sc_status = 'SUCCESS'
    elif general_code == 0x000A:
      sc_status = 'CONTINUE'
    else:
      sc_status = f'GENERAL_0x{general_code:04X}'
    details['status_report_general_code'] = general_code
    details['status_report_protocol_id'] = sc_proto_id
    details['status_report_protocol_code'] = proto_code
    details['matter_status'] = sc_status
    details['is_error'] = is_err
    summary_str = (
        f'StatusReport {sc_status}'
        f' (proto=0x{sc_proto_id:04X}:0x{proto_code:04X})'
    )
    details['decoded_summary'] = summary_str
    return summary_str
  return ''


def _append_decoded_title(
    base_title: str,
    decoded_summary: str,
    desc: Dict[str, Any],
    details: Dict[str, Any],
) -> str:
  """Appends a concise decoded summary to `base_title` when it adds new info."""
  if not decoded_summary:
    return base_title
  # InvokeRequest/InvokeResponse titles from describe_message() already include
  # cluster + command names; only append summary on errors to keep them concise
  # and backward-compatible.
  if desc.get('commands') and not details.get('is_error'):
    return base_title
  combined = f'{base_title} — {decoded_summary}'
  if len(combined) > 128:
    return combined[:125] + '...'
  return combined


def _matter_btp_event(
    fname: str,
    indices: List[int],
    ts: float,
    to_peripheral: bool,
    sdu: bytes,
    decoded: Dict[str, Any],
    evidence: str,
) -> FlowEvent:
  msg, proto, desc = decoded['msg'], decoded['proto'], decoded['desc']
  central, peripheral = 'BLE central (commissioner)', 'BLE peripheral (device)'
  src, dst = (central, peripheral) if to_peripheral else (peripheral, central)
  details = _decoded_matter_details(msg, proto, desc)
  details.update(
      pcap_file=fname,
      packet_index=indices[-1],
      btp_segments=indices,
      transport='BTP',
      evidence=evidence,
      decrypted=decoded['decrypted'],
      btp_sdu_hex=sdu.hex(),
      lane_aliases={central: LANE_CONTROLLER, peripheral: LANE_ACCESSORY},
  )
  decoded_summary = _apply_matter_app_decode(proto, desc, details)
  encap = [
      'BLE LL (DLT 256)' if evidence == 'wire' else 'BT HCI (DLT 201)',
      'L2CAP ATT ' + ('Write (C1)' if to_peripheral else 'Indication (C2)'),
      f'Matter BTP ({len(indices)} segment{"s" if len(indices) > 1 else ""})',
  ]
  sid, ctr = msg['session_id'], msg['message_counter']
  if decoded['decrypted']:
    session = msg['session']
    details.update(
        matter_session_type=session.session_type,
        matter_key_direction=msg['direction'],
        matter_nonce_node_id=f'{msg["nonce_node_id"]:016X}',
        decrypted_payload_hex=decoded['plaintext'].hex(),
    )
    encap.append(
        f'Matter {session.session_type} session S:{sid}'
        f' (AES-128-CCM {msg["direction"]}, MIC verified)'
    )
    how = f'decrypted with {session.session_type} {msg["direction"]} key'
  else:
    encap.append('Matter unsecured session (cleartext)')
    how = 'unsecured session'
  if desc.get('protocol') == 'IM':
    encap.append('Matter Interaction Model')
  details['dedup_key'] = f'MATTER:btp:{sid}:{ctr}:{int(to_peripheral)}'
  title = _append_decoded_title(desc['name'], decoded_summary, desc, details)
  summary = (
      f'{desc["name"]} E:{proto["exchange_id"]} S:{sid} M:{ctr}'
      f' over BTP ({how})'
  )
  if decoded_summary:
    summary = f'{summary} | {decoded_summary}'
  return FlowEvent(
      event_id=f'matter_btp_{fname}_{indices[-1]}_{int(ts * 1000)}',
      timestamp=ts,
      layer='MATTER',
      sublayer=_matter_sublayer(desc),
      stage=_matter_wire_stage(desc, details),
      src=src,
      dst=dst,
      title=title,
      summary=summary,
      details=details,
      encapsulation=encap,
      payload_hex=decoded['plaintext'].hex(),
  )


def decrypt_matter_udp_event(
    event: FlowEvent, keyring: Optional[MatterKeyring]
) -> bool:
  """Decrypts a captured UDP :5540 Matter message in place.

  Returns True and relabels the event (layer MATTER, details['decrypted'])
  only when a logged session key verifies the MIC.
  """
  details = event.details
  ports = (details.get('src_port'), details.get('dst_port'))
  if not keyring or 5540 not in ports:
    return False
  if 'udp_payload_hex' in details:
    payload = bytes.fromhex(details['udp_payload_hex'])
  elif isinstance(details.get('udp_payload_offset'), int):
    payload = bytes.fromhex(event.payload_hex)[details['udp_payload_offset'] :]
  else:
    return False
  header = parse_message_header(payload)
  if header is None or header['session_id'] == 0:
    return False
  decoded = decode_matter_wire_message(payload, keyring)
  if decoded is None:
    return False
  msg, proto, desc = decoded['msg'], decoded['proto'], decoded['desc']
  session = msg['session']
  hop = event.layer
  details.update(_decoded_matter_details(msg, proto, desc))
  details.update(
      transport=f'{hop} UDP',
      decrypted=True,
      matter_session_type=session.session_type,
      matter_key_direction=msg['direction'],
      matter_nonce_node_id=f'{msg["nonce_node_id"]:016X}',
      dedup_key=f'MATTER:{hop}:{msg["session_id"]}:{msg["message_counter"]}',
  )
  decoded_summary = _apply_matter_app_decode(proto, desc, details)
  event.layer = 'MATTER'
  event.sublayer = _matter_sublayer(desc)
  event.stage = _matter_wire_stage(desc, details)
  base_title = desc['name'] + (' (Thread)' if hop == 'THREAD' else '')
  event.title = _append_decoded_title(
      base_title, decoded_summary, desc, details
  )
  event.summary = (
      f'{desc["name"]} E:{proto["exchange_id"]} S:{msg["session_id"]}'
      f' M:{msg["message_counter"]} {event.src} -> {event.dst} (decrypted'
      f' with {session.session_type} {msg["direction"]} key)'
  )
  if decoded_summary:
    event.summary = f'{event.summary} | {decoded_summary}'
  event.encapsulation.append(
      f'Matter {session.session_type} session S:{msg["session_id"]}'
      f' (AES-128-CCM {msg["direction"]}, MIC verified)'
  )
  if desc.get('protocol') == 'IM':
    event.encapsulation.append('Matter Interaction Model')
  details['decrypted_payload_hex'] = decoded['plaintext'].hex()
  return True


# -----------------------------------------------------------------------------
# PCAP Directory Collector & Multi-Layer Interleaving Engine
# -----------------------------------------------------------------------------


_ANSI_ESCAPE_RE = re.compile(r'\x1b\[[0-9;]*[a-zA-Z]')
_FILENAME_EPOCH_RE = re.compile(r'-(\d{9,10})-')
_HELPER_TS_RE = re.compile(
    r'^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),(\d{3})\s+\[([^\]]+)\]\s+\[?(\w+)\]?\s+(.*)$'
)
_OTBR_LINE_RE = re.compile(
    r'^(?:otbr-agent\[\d+\]:\s+)?(?:(\d{2}):(\d{2}):(\d{2})\.(\d{3})\s+\[([A-Z])\]\s+([^:]+):\s+(.*)|\[([A-Z]+)\]-([^:]+):\s+(.*))$'
)
_CHIP_LINE_RE = re.compile(
    r'^\[(\d+\.\d+)\]\s*\[\d+:\d+\]\s*(?:\[([A-Z0-9_-]+)\]|CHIP:([A-Z0-9_-]+):)\s+(.*)$'
)
# Android logcat (threadtime): 'MM-DD HH:MM:SS.mmm  PID  TID L TAG     : msg'.
_LOGCAT_LINE_RE = re.compile(
    r'^(\d{2})-(\d{2})\s+(\d{2}):(\d{2}):(\d{2})\.(\d{3})\s+\d+\s+\d+\s+'
    r'[VDIWEFS]\s+([^\s:]+)\s*:\s?(.*)$'
)
_LOGCAT_META_RE = re.compile(
    r'^(\d{2})-(\d{2})\s+(\d{2}):(\d{2}):(\d{2})\.(\d{3})\s+(\d+)\s+(\d+)\s+'
    r'([VDIWEFS])\s+([^\s:]+)\s*:\s?(.*)$'
)
_FATAL_SIGNAL_RE = re.compile(
    r'Fatal signal\s+(\d+)\s+\((SIG[A-Z0-9_]+)\)'
    r'(?:,\s*code\s+\S+(?:\s+\([^)]+\))?)?'
    r'(?:,\s*fault addr\s+(\S+))?'
    r'(?:.*?tid\s+(\d+)(?:\s+\([^)]+\))?)?'
    r'(?:.*?pid\s+(\d+)(?:\s+\(([^)]+)\))?)?'
)
_TOMBSTONE_PID_RE = re.compile(
    r'pid:\s*(\d+),\s*tid:\s*(\d+),\s*name:\s*(.+?)\s+>>>\s*([^<\s]+)\s*<<<'
)
_TOMBSTONE_SIGNAL_RE = re.compile(
    r'signal\s+(\d+)\s+\((SIG[A-Z0-9_]+)\)'
    r'(?:.*?fault addr\s+(\S+))?'
)
_TOMBSTONE_CAUSE_RE = re.compile(r'^Cause:\s*(.+)$')
_TOMBSTONE_FRAME_RE = re.compile(r'^#(\d{2})\s+pc\s+([0-9a-fA-F]+)\s+(.*)$')
_CHIP_ERROR_RE = re.compile(r'CHIP Error\s+(0x[0-9A-Fa-f]+)')
_COMMISSIONING_FAILED_RE = re.compile(r'Commissioning failed', re.IGNORECASE)
_BENIGN_CHIP_ERROR_HINTS = (
    'Value not found in the persisted storage',
    'Failed to read stored attribute',
    'Cannot load binding table',
    'GetClock_RealTimeMS',
    'Wi-Fi PAF publish',
)
_MAX_TOMBSTONE_FRAMES = 8
# Message grammar of src/messaging/ExchangeMgr.cpp and
# src/transport/SessionManager.cpp, e.g. '>>> [E:5440r S:0 M:241328648
# (Ack:180170359)] (U) Msg RX from 0:2211CF9734962C6F [0000] to ...
# [UDP:[fd11:33::1]:5542] --- Type 0000:32 (SecureChannel:CASE_Sigma3)'.
_EM_EXCHANGE_RE = re.compile(
    r'(>>>|<<<)\s+\[E:([^\s\]]+)(?:\s+S:(\d+))?(?:\s+M:(\d+))?'
    r'(?:\s+\(Ack:\s*(\d+)\))?\]\s+\(([A-Z])\)\s+Msg\s+(RX|TX)\s+from\s+(\S+)'
    r'(?:\s+\[[^\]]*\])?\s+to\s+(\S+)(?:\s+\[[^\]]*\])?'
    r'(?:\s+\[(BLE|UDP|TCP)(?::(\[[^\]]+\]:\d+|[^\]\s]+))?\])?'
    r'\s+---\s+Type\s+([0-9a-fA-F]+:[0-9a-fA-F]+)\s+\(([^:)]+):([^)]+)\)'
    r'(?:\s+\(B:(\d+)\))?'
)
_DMG_COMMAND_RE = re.compile(
    r'Received command for Endpoint=(\d+) Cluster=0x([0-9a-fA-F_]+)'
    r' Command=0x([0-9a-fA-F_]+)'
)
_CTL_STEP_RE = re.compile(r"Performing next commissioning step '([^']+)'")

# Commissioning commands of the GeneralCommissioning (0x30),
# NetworkCommissioning (0x31) and OperationalCredentials (0x3E) clusters.
COMMISSIONING_COMMANDS: Dict[Tuple[int, int], Tuple[str, str]] = {
    (0x30, 0x00): ('GeneralCommissioning', 'ArmFailSafe'),
    (0x30, 0x02): ('GeneralCommissioning', 'SetRegulatoryConfig'),
    (0x30, 0x04): ('GeneralCommissioning', 'CommissioningComplete'),
    (0x31, 0x02): ('NetworkCommissioning', 'AddOrUpdateWiFiNetwork'),
    (0x31, 0x03): ('NetworkCommissioning', 'AddOrUpdateThreadNetwork'),
    (0x31, 0x06): ('NetworkCommissioning', 'ConnectNetwork'),
    (0x3E, 0x00): ('OperationalCredentials', 'AttestationRequest'),
    (0x3E, 0x02): ('OperationalCredentials', 'CertificateChainRequest'),
    (0x3E, 0x04): ('OperationalCredentials', 'CSRRequest'),
    (0x3E, 0x06): ('OperationalCredentials', 'AddNOC'),
    (0x3E, 0x0B): ('OperationalCredentials', 'AddTrustedRootCertificate'),
}
# Controller commissioning steps (CommissioningDelegate.h) that send one of
# the commands above.
COMMISSIONING_STEP_COMMANDS: Dict[str, Tuple[int, int]] = {
    'ArmFailSafe': (0x30, 0x00),
    'ConfigRegulatory': (0x30, 0x02),
    'SendPAICertificateRequest': (0x3E, 0x02),
    'SendDACCertificateRequest': (0x3E, 0x02),
    'SendAttestationRequest': (0x3E, 0x00),
    'SendOpCertSigningRequest': (0x3E, 0x04),
    'SendTrustedRootCert': (0x3E, 0x0B),
    'SendNOC': (0x3E, 0x06),
    'WiFiNetworkSetup': (0x31, 0x02),
    'ThreadNetworkSetup': (0x31, 0x03),
    'WiFiNetworkEnable': (0x31, 0x06),
    'ThreadNetworkEnable': (0x31, 0x06),
    'SendComplete': (0x30, 0x04),
}
_CONTROLLER_NAME_HINTS = (
    'android',
    'controller',
    'chip-tool',
    'chiptool',
    'mobile',
    'commissioner',
)


def matter_message_key(
    counter: int, exchange_id: int, protocol_id: int, opcode: int
) -> str:
  """Identifies one Matter message across logs and captures."""
  return f'{counter}:{exchange_id}:{protocol_id:04x}:{opcode:02x}'


def _is_controller_name(name: str) -> bool:
  lower = str(name or '').lower()
  return any(hint in lower for hint in _CONTROLLER_NAME_HINTS)


def _logcat_timestamp(fields: Tuple[str, ...], ref_ts: float) -> float:
  """Converts logcat 'MM-DD HH:MM:SS.mmm' (UTC) using the year of `ref_ts`.

  `ref_ts` is the epoch in the log file name, written when the log was
  saved, so a line that would land after it belongs to the previous year.
  """
  month, day, hour, minute, sec, msec = (int(v) for v in fields)
  year = time.gmtime(ref_ts).tm_year
  ts = calendar.timegm((year, month, day, hour, minute, sec, 0, 0, 0))
  if ts > ref_ts + 86400:
    ts = calendar.timegm((year - 1, month, day, hour, minute, sec, 0, 0, 0))
  return ts + msec / 1000.0


class _ChipLogLine(NamedTuple):
  timestamp: float
  tag: str
  body: str


def _match_chip_line(
    line: str, ref_ts: float
) -> Optional[_ChipLogLine]:
  """Returns (timestamp, tag, body) of a POSIX CHIP or Android logcat line."""
  m_chip = _CHIP_LINE_RE.match(line)
  if m_chip:
    ts_str, tag_bracket, tag_colon, body = m_chip.groups()
    return _ChipLogLine(float(ts_str), tag_bracket or tag_colon, body)
  m_logcat = _LOGCAT_LINE_RE.match(line)
  if m_logcat:
    groups = m_logcat.groups()
    return _ChipLogLine(
        _logcat_timestamp(groups[:6], ref_ts), groups[6], groups[7]
    )
  return None


def _split_transport_addr(addr: Optional[str]) -> Tuple[str, Optional[int]]:
  """Splits '[fd11:33::1]:5542' or '10.0.1.20:5540' into (address, port)."""
  if not addr:
    return '', None
  m = re.match(r'^\[([^\]]+)\]:(\d+)$', addr) or re.match(
      r'^([^:]+):(\d+)$', addr
  )
  if m:
    return m.group(1), int(m.group(2))
  return addr, None


def _infer_node_name_from_log(filename: str) -> str:
  base = os.path.splitext(os.path.basename(filename))[0]
  m = _FILENAME_EPOCH_RE.search(base)
  if m:
    prefix = base[: m.start()]
    suffix = base[m.end() :]
    if '-' in suffix:
      extra = suffix.split('-', 1)[1]
      return f'{prefix} ({extra})'
    return prefix
  return base


def _coerce_flow_event(item: Union[FlowEvent, Dict[str, Any]], idx: int = 0) -> Optional[FlowEvent]:
  if isinstance(item, FlowEvent):
    return item
  if isinstance(item, dict):
    ts = float(item.get('timestamp', time.time()))
    return FlowEvent(
        event_id=str(item.get('event_id', f'log_{idx}_{int(ts * 1000)}')),
        timestamp=ts,
        layer=str(item.get('layer') or 'GENERAL'),
        sublayer=str(item.get('sublayer') or 'GENERAL'),
        stage=str(item.get('stage') or 'GENERAL'),
        src=str(item.get('src') or 'Controller'),
        dst=str(item.get('dst') or 'Device'),
        title=str(item.get('title') or 'Log Event'),
        summary=str(item.get('summary') or ''),
        details=dict(item.get('details') or {}),
        encapsulation=list(item.get('encapsulation') or []),
        payload_hex=str(item.get('payload_hex') or ''),
        replay_mcp_call=item.get('replay_mcp_call'),
        channel=item.get('channel'),
        rssi=item.get('rssi'),
    )
  return None


def _dissect_otbr_log_line(
    m_otbr: re.Match,
    otbr_base_ts: float,
    fname: str,
    line_no: int,
    node_name: str,
) -> Optional[FlowEvent]:
  """Extracts a FlowEvent from an OpenThread / otbr-agent log line."""
  hh, mm, ss, ms, _, comp, msg, _, note_comp, note_msg = m_otbr.groups()
  if hh is not None:
    rel_sec = int(hh) * 3600 + int(mm) * 60 + int(ss) + int(ms) / 1000.0
    ts = otbr_base_ts + rel_sec
    comp_clean = comp.strip('- ')
    body = msg.strip()
  else:
    ts = otbr_base_ts
    comp_clean = (note_comp or 'AGENT').strip('- ')
    body = (note_msg or '').strip()

  if comp_clean == 'Mle' and (
      'Role ' in body
      or 'AttachState ' in body
      or 'Send Advertisement' in body
      or 'Send Data Response' in body
  ):
    title = (
        f'Thread MLE {body.split("(")[0].strip()}'
        if 'Send ' in body
        else f'Thread MLE {body}'
    )
    return FlowEvent(
        event_id=f'otbr_{fname}_{line_no}_{int(ts * 1000)}',
        timestamp=ts,
        layer='THREAD',
        sublayer='MLE',
        stage='NETWORK_CONFIG',
        src=node_name,
        dst='ThreadMesh',
        title=title[:80],
        summary=f'{node_name}: {body}',
        details={
            'log_file': fname,
            'line_number': line_no,
            'component': comp_clean,
            'node': node_name,
        },
        encapsulation=['IEEE 802.15.4', '6LoWPAN', 'Thread MLE'],
    )
  if comp_clean == 'MeshForwarder' and (
      'Sent IPv6' in body or 'Received IPv6' in body
  ):
    is_tx = body.startswith('Sent ')
    peer_match = re.search(r'(?:to|from):(0x[0-9a-fA-F]+)', body)
    peer = peer_match.group(1) if peer_match else 'ThreadMesh'
    len_match = re.search(r'len:(\d+)', body)
    pkt_len = int(len_match.group(1)) if len_match else 0
    direction = 'TX' if is_tx else 'RX'
    return FlowEvent(
        event_id=f'otbr_{fname}_{line_no}_{int(ts * 1000)}',
        timestamp=ts,
        layer='THREAD',
        sublayer='6LoWPAN',
        stage='NETWORK_CONFIG',
        src=node_name if is_tx else peer,
        dst=peer if is_tx else node_name,
        title=f'Thread IPv6 UDP {direction} ({pkt_len}B)',
        summary=f'{node_name}: {body}',
        details={
            'log_file': fname,
            'line_number': line_no,
            'component': comp_clean,
            'direction': direction,
            'length': pkt_len,
        },
        encapsulation=['IEEE 802.15.4', '6LoWPAN', 'IPv6 UDP'],
    )
  if comp_clean in (
      'DatasetManager',
      'Settings',
      'BorderAgent',
      'BorderRouting',
      'Nat64',
      'NetworkData',
      'TrelDiscoverer',
  ) and any(
      kw in body
      for kw in (
          'Active dataset set',
          'Saved ActiveDataset',
          'Registering service',
          'Local on-link prefix:',
          'State: NotRunning -> Active',
          'Received ServerData',
          'DNS-SD service registered',
      )
  ):
    return FlowEvent(
        event_id=f'otbr_{fname}_{line_no}_{int(ts * 1000)}',
        timestamp=ts,
        layer='THREAD',
        sublayer=comp_clean,
        stage='NETWORK_CONFIG',
        src=node_name,
        dst='ThreadMesh',
        title=f'{comp_clean}: {body[:64]}',
        summary=f'{node_name} [{comp_clean}] {body}',
        details={
            'log_file': fname,
            'line_number': line_no,
            'component': comp_clean,
            'node': node_name,
        },
        encapsulation=['Thread Border Router', comp_clean],
    )
  return None


def _dissect_chip_em_line(
    m_em: re.Match,
    ts: float,
    tag: str,
    body: str,
    fname: str,
    line_no: int,
    node_name: str,
) -> FlowEvent:
  """Extracts a FlowEvent from a CHIP ExchangeManager [EM] line."""
  (
      _,
      exch_id,
      sess_id,
      msg_cnt,
      ack_cnt,
      sec_flag,
      direction,
      peer_from,
      peer_to,
      transport_hint,
      transport_addr,
      type_code,
      proto_name,
      msg_name,
      byte_len,
  ) = m_em.groups()
  is_ble = transport_hint == 'BLE' or 'BLE' in body
  layer = 'BT' if is_ble else 'WIFI'
  peer_addr, peer_port = _split_transport_addr(transport_addr)
  src = peer_from if direction == 'RX' else node_name
  dst = node_name if direction == 'RX' else peer_to
  if peer_addr:
    if direction == 'RX':
      src = peer_addr
    else:
      dst = peer_addr
  details = {
      'log_file': fname,
      'line_number': line_no,
      'chip_tag': tag,
      'node': node_name,
      'exchange_id': exch_id,
      'session_id': sess_id or '0',
      'message_counter': msg_cnt or '',
      'session_type': sec_flag,
      'direction': direction,
      'peer_from': peer_from,
      'peer_to': peer_to,
      'type_code': type_code,
      'matter_protocol': proto_name,
      'matter_msg_type': msg_name,
      'transport': 'BLE' if is_ble else 'IP',
      'bytes': int(byte_len or 0),
  }
  if ack_cnt:
    details['ack_counter'] = ack_cnt
  if peer_addr:
    details['peer_addr'] = peer_addr
    details['peer_port'] = peer_port
  m_exch = re.match(r'\d+', exch_id)
  if msg_cnt and m_exch:
    proto_id, opcode = (int(v, 16) for v in type_code.split(':'))
    details['matter_msg_key'] = matter_message_key(
        int(msg_cnt), int(m_exch.group(0)), proto_id, opcode
    )
  return FlowEvent(
      event_id=f'chip_em_{fname}_{line_no}_{int(ts * 1000)}',
      timestamp=ts,
      layer=layer,
      sublayer=proto_name,
      stage='GATT_CONNECT' if is_ble else 'NETWORK_CONFIG',
      src=src,
      dst=dst,
      title=f'{proto_name}:{msg_name} ({direction})',
      summary=f'{node_name} {body}',
      details=details,
      encapsulation=[
          'BLE BTP' if is_ble else 'IPv6/UDP',
          f'Exchange {exch_id}',
          f'{proto_name}:{msg_name}',
      ],
  )


def _dissect_chip_log_line(
    chip_line: _ChipLogLine,
    fname: str,
    line_no: int,
    node_name: str,
) -> Optional[FlowEvent]:
  """Extracts a FlowEvent from a parsed CHIP/Matter SDK log line."""
  ts, tag, body = chip_line
  m_em = _EM_EXCHANGE_RE.search(body) if tag == 'EM' else None
  if m_em:
    return _dissect_chip_em_line(
        m_em, ts, tag, body, fname, line_no, node_name
    )
  if tag in ('DMG', 'CTL') and (
      _DMG_COMMAND_RE.search(body) or _CTL_STEP_RE.search(body)
  ):
    m_dmg = _DMG_COMMAND_RE.search(body)
    if m_dmg:
      endpoint = int(m_dmg.group(1))
      ids = tuple(int(g.replace('_', ''), 16) for g in m_dmg.group(2, 3))
      direction, src, dst = 'RX', 'Controller', node_name
      step = None
    else:
      step = _CTL_STEP_RE.search(body).group(1)
      ids = COMMISSIONING_STEP_COMMANDS.get(step)
      endpoint = 0
      direction, src, dst = 'TX', node_name, 'Device'
    if ids is None:
      return None
    cluster, command = COMMISSIONING_COMMANDS.get(
        ids, (f'Cluster 0x{ids[0]:04x}', f'Command 0x{ids[1]:02x}')
    )
    details = {
        'log_file': fname,
        'line_number': line_no,
        'chip_tag': tag,
        'node': node_name,
        'direction': direction,
        'endpoint': endpoint,
        'cluster_id': f'0x{ids[0]:04x}',
        'command_id': f'0x{ids[1]:02x}',
        'matter_cluster': cluster,
        'matter_command': command,
        'evidence': 'controller_intent' if step else 'device_log',
    }
    if step:
      details['commissioning_step'] = step
    return FlowEvent(
        event_id=f'chip_cmd_{fname}_{line_no}_{int(ts * 1000)}',
        timestamp=ts,
        layer='GENERAL',
        sublayer='IM',
        stage='NETWORK_CONFIG',
        src=src,
        dst=dst,
        title=f'{cluster}:{command} ({direction})',
        summary=f'{node_name} [{tag}] {body}',
        details=details,
        encapsulation=['Interaction Model', f'{cluster}:{command}'],
    )
  if tag in ('BLE', 'DL') and any(
      kw in body
      for kw in (
          'BLE advertisement started',
          'New BLE connection',
          'CHIPoBLE subscribe received',
          'Receive kCHIPoBLEConnectionEstablished',
          'Write request received',
          'Received SendWriteRequest',
          'Received SubscribeCharacteristic',
          'Indication confirmation',
          'CHIPoBLE advertising stopped',
          'GATT application registered',
          'wpa_supplicant: Start WiFi management',
          'wpa_supplicant: connected to interface proxy',
      )
  ):
    is_wifi = 'wpa_supplicant' in body
    is_gatt = any(
        kw in body
        for kw in ('GATT', 'Write', 'Indication', 'subscribe', 'Subscribe')
    )
    sublayer = 'WPA' if is_wifi else ('GATT' if is_gatt else 'BLE_LL')
    stage = (
        'NETWORK_CONFIG'
        if is_wifi
        else (
            'ADV_DISCOVERY'
            if 'advertisement' in body.lower()
            else 'GATT_CONNECT'
        )
    )
    return FlowEvent(
        event_id=f'chip_dl_{fname}_{line_no}_{int(ts * 1000)}',
        timestamp=ts,
        layer='WIFI' if is_wifi else 'BT',
        sublayer=sublayer,
        stage=stage,
        src=node_name,
        dst='WiFiMedium' if is_wifi else 'BLEPeer',
        title=f'{tag}: {body[:68]}',
        summary=f'{node_name} [{tag}] {body}',
        details={
            'log_file': fname,
            'line_number': line_no,
            'chip_tag': tag,
            'node': node_name,
        },
        encapsulation=['Wi-Fi WPA2' if is_wifi else 'BLE GATT/LL', tag],
    )
  if tag == 'DIS' and any(
      kw in body
      for kw in (
          'mDNS service published:',
          'Updating services using commissioning mode',
          'Commission SRV for instance',
          'IP address ',
      )
  ):
    return FlowEvent(
        event_id=f'chip_dis_{fname}_{line_no}_{int(ts * 1000)}',
        timestamp=ts,
        layer='WIFI',
        sublayer='mDNS',
        stage='NETWORK_CONFIG',
        src=node_name,
        dst='mDNSMulticast',
        title=f'mDNS: {body[:68]}',
        summary=f'{node_name} [DIS] {body}',
        details={
            'log_file': fname,
            'line_number': line_no,
            'chip_tag': tag,
            'node': node_name,
        },
        encapsulation=['IPv6 UDP :5353', 'mDNS / DNS-SD'],
    )
  if tag in ('SC', 'PAS', 'CAS', 'IN', 'SVR') and any(
      kw in body
      for kw in (
          'Received PBKDF param request',
          'Sent PBKDF param response',
          'Received spake2p msg',
          'Sent spake2p msg',
          "State change 'kEstablishing' --> 'kActive'",
          'New secure session activated',
          'Waiting for Sigma1 msg',
          'Received Sigma',
          'Sent Sigma',
          'Commissioning session establishment step started',
          'Commissioning completed session establishment step',
          'Device completed Rendezvous process',
          'Server Listening...',
      )
  ):
    peer = 'Device' if _is_controller_name(node_name) else 'Controller'
    inbound = body.startswith(('Received', 'Waiting'))
    return FlowEvent(
        event_id=f'chip_sc_{fname}_{line_no}_{int(ts * 1000)}',
        timestamp=ts,
        layer='GENERAL',
        sublayer=tag,
        stage='NETWORK_CONFIG',
        src=peer if inbound else node_name,
        dst=node_name if inbound else peer,
        title=f'{tag}: {body[:68]}',
        summary=f'{node_name} [{tag}] {body}',
        details={
            'log_file': fname,
            'line_number': line_no,
            'chip_tag': tag,
            'node': node_name,
        },
        encapsulation=['Secure Session', tag],
    )
  m_err = _CHIP_ERROR_RE.search(body)
  is_comm_fail = bool(_COMMISSIONING_FAILED_RE.search(body))
  if m_err or is_comm_fail:
    if is_comm_fail or not any(
        hint in body for hint in _BENIGN_CHIP_ERROR_HINTS
    ):
      err_code = None
      if m_err:
        raw_code = m_err.group(1)
        if int(raw_code, 16) != 0 and 'NO_ERROR' not in body:
          err_code = f'0x{raw_code[2:].upper()}'
      if err_code or is_comm_fail:
        code_label = err_code or 'COMMISSIONING_FAILED'
        return FlowEvent(
            event_id=f'chip_err_{fname}_{line_no}_{int(ts * 1000)}',
            timestamp=ts,
            layer='GENERAL',
            sublayer=tag,
            stage='NETWORK_CONFIG',
            src=node_name,
            dst=node_name,
            title=f'{tag} Error {code_label}: {body[:56]}',
            summary=f'{node_name} [{tag}] {body}',
            details={
                'log_file': fname,
                'line_number': line_no,
                'chip_tag': tag,
                'node': node_name,
                'is_error': True,
                'error_severity': 'error',
                'error_code': code_label,
            },
            encapsulation=['CHIP Error', tag],
        )
  return None


def _backfill_exchange_peers(events: List[FlowEvent]) -> None:
  """Backfills missing RX/TX peer addresses from matching exchange lines."""
  exchange_peers: Dict[str, str] = {}
  for ev in events:
    if ev.details.get('chip_tag') == 'EM' and ev.details.get('peer_addr'):
      exchange_peers.setdefault(
          ev.details['exchange_id'], ev.details['peer_addr']
      )
  for ev in events:
    details = ev.details
    peer = exchange_peers.get(details.get('exchange_id', ''))
    if (
        details.get('chip_tag') == 'EM'
        and details.get('transport') == 'IP'
        and not details.get('peer_addr')
        and peer
    ):
      details['peer_addr'] = peer
      details['peer_addr_from_exchange'] = True
      if details['direction'] == 'RX':
        ev.src = peer
      else:
        ev.dst = peer


_DMG_BLOCK_START_RE = re.compile(
    r'^(ReadRequestMessage|ReportDataMessage|SubscribeRequestMessage|'
    r'SubscribeResponseMessage|WriteRequestMessage|WriteResponseMessage|'
    r'InvokeRequestMessage|InvokeResponseMessage|StatusResponseMessage|'
    r'TimedRequestMessage)\s*='
)
_DMG_ENDPOINT_RE = re.compile(r'\bEndpoint(?:Id)?\s*=\s*(0x[0-9a-fA-F_]+|\d+)')
_DMG_CLUSTER_RE = re.compile(r'\bCluster(?:Id)?\s*=\s*(0x[0-9a-fA-F_]+|\d+)')
_DMG_ATTRIBUTE_RE = re.compile(
    r'\bAttribute(?:Id)?\s*=\s*(0x[0-9a-fA-F_]+|\d+)'
)
_DMG_COMMAND_ID_RE = re.compile(
    r'\bCommand(?:Id)?\s*=\s*(0x[0-9a-fA-F_]+|\d+)'
)
_DMG_STATUS_RE = re.compile(
    r'\bstatus\s*=\s*(0x[0-9a-fA-F_]+|\d+)(?:\s*\(([^)]+)\))?', re.IGNORECASE
)
_DMG_ERR_KEYWORD_RE = re.compile(
    r'\b(FAILURE|UNSUPPORTED_\w+|CONSTRAINT_ERROR|INVALID_\w+|TIMEOUT|'
    r'FAILSAFE_REQUIRED|NOT_FOUND)\b'
)
_MAX_DMG_BLOCK_LINES = 200
_MAX_DMG_BLOCK_BYTES = 32768
_DMG_ATTACH_WINDOW_SEC = 2.0
_MAX_TRACE_FILE_BYTES = 64 * 1024 * 1024
_MAX_LOG_FILE_BYTES = 128 * 1024 * 1024


def _is_int(val: Any) -> bool:
  """Returns True for ints while excluding booleans."""
  return isinstance(val, int) and not isinstance(val, bool)


def _is_safe_regular_file(
    path: str, base_dir: Optional[str] = None
) -> bool:
  """Rejects symlinks, non-regular files, and paths escaping `base_dir`."""
  if os.path.islink(path):
    logger.warning('Skipping symlink %s', path)
    return False
  try:
    st = os.lstat(path)
  except OSError:
    return False
  if not stat.S_ISREG(st.st_mode):
    logger.warning('Skipping non-regular file %s', path)
    return False
  if base_dir is not None:
    real_base = os.path.realpath(base_dir)
    real_path = os.path.realpath(path)
    if real_path != real_base and not real_path.startswith(real_base + os.sep):
      logger.warning('Skipping path outside base directory: %s', path)
      return False
  return True


def _brace_delta(text: str) -> Tuple[int, bool]:
  """Counts `{` minus `}` outside double-quoted string literals."""
  opens = 0
  closes = 0
  in_string = False
  escaped = False
  for ch in text:
    if escaped:
      escaped = False
      continue
    if in_string:
      if ch == '\\':
        escaped = True
      elif ch == '"':
        in_string = False
      continue
    if ch == '"':
      in_string = True
    elif ch == '{':
      opens += 1
    elif ch == '}':
      closes += 1
  return opens - closes, opens > 0


def _parse_hex_or_int(token: str) -> Optional[int]:
  try:
    cleaned = token.replace('_', '')
    return int(cleaned, 16) if cleaned.lower().startswith('0x') else int(cleaned)
  except ValueError:
    return None


def _summarize_dmg_block(
    msg_type: str, block_text: str
) -> Tuple[str, Optional[str], bool]:
  """Extracts (summary, matter_status, is_error) from a pretty-printed [DMG] block."""
  m_ep = _DMG_ENDPOINT_RE.search(block_text)
  m_cl = _DMG_CLUSTER_RE.search(block_text)
  m_attr = _DMG_ATTRIBUTE_RE.search(block_text)
  m_cmd = _DMG_COMMAND_ID_RE.search(block_text)

  ep_val = _parse_hex_or_int(m_ep.group(1)) if m_ep else None
  cl_val = _parse_hex_or_int(m_cl.group(1)) if m_cl else None
  attr_val = _parse_hex_or_int(m_attr.group(1)) if m_attr else None
  cmd_val = _parse_hex_or_int(m_cmd.group(1)) if m_cmd else None

  matter_status: Optional[str] = None
  is_error = False
  saw_explicit_status = False
  for m_st in _DMG_STATUS_RE.finditer(block_text):
    code = _parse_hex_or_int(m_st.group(1))
    label = (m_st.group(2) or '').strip()
    if code is None:
      continue
    saw_explicit_status = True
    resolved = label or IM_STATUS_CODES.get(code, f'STATUS_0x{code:02X}')
    if matter_status is None:
      matter_status = resolved
    if code != 0:
      matter_status = resolved
      is_error = True
      break

  if not saw_explicit_status:
    m_err = _DMG_ERR_KEYWORD_RE.search(block_text)
    if m_err:
      matter_status = m_err.group(1)
      is_error = True

  parts = [msg_type]
  if ep_val is not None:
    parts.append(f'ep={ep_val}')
  if cl_val is not None:
    cl_name = CLUSTER_NAMES.get(cl_val, f'0x{cl_val:04X}')
    if cmd_val is not None:
      cmd_name = COMMAND_NAMES.get((cl_val, cmd_val), f'0x{cmd_val:02X}')
      parts.append(f'{cl_name}.{cmd_name}')
    elif attr_val is not None:
      parts.append(f'{cl_name}.{attribute_name(cl_val, attr_val)}')
    else:
      parts.append(cl_name)
  if matter_status:
    parts.append(f'-> {matter_status}')
  return ' '.join(parts), matter_status, is_error


def _attach_dmg_blocks(
    events: List[FlowEvent],
    dmg_blocks: List[Tuple[float, str, str]],
    node_name: str,
) -> None:
  """Attaches captured multi-line [DMG] blocks to the nearest matching [EM] event."""
  indexed: Dict[Tuple[str, str], List[FlowEvent]] = {}
  for ev in events:
    d = ev.details
    if (
        d.get('chip_tag') == 'EM'
        and d.get('node') == node_name
        and d.get('matter_protocol') == 'IM'
        and d.get('matter_msg_type')
    ):
      indexed.setdefault((node_name, d['matter_msg_type']), []).append(ev)

  by_key: Dict[Tuple[str, str], Tuple[List[float], List[FlowEvent]]] = {}
  for key, ev_list in indexed.items():
    ev_list.sort(key=lambda e: e.timestamp)
    by_key[key] = ([e.timestamp for e in ev_list], ev_list)

  for block_ts, expected_msg_type, block_text in dmg_blocks:
    bucket = by_key.get((node_name, expected_msg_type))
    if not bucket:
      continue
    ts_list, ev_list = bucket
    lo = bisect.bisect_left(ts_list, block_ts - _DMG_ATTACH_WINDOW_SEC)
    hi = bisect.bisect_right(ts_list, block_ts + _DMG_ATTACH_WINDOW_SEC)

    best_ev: Optional[FlowEvent] = None
    best_key = (2, _DMG_ATTACH_WINDOW_SEC + 1.0)
    for idx in range(lo, hi):
      ev = ev_list[idx]
      d = ev.details
      if 'dmg_payload' in d:
        continue
      delta = abs(ev.timestamp - block_ts)
      if delta > _DMG_ATTACH_WINDOW_SEC:
        continue
      direction = d.get('direction')
      if direction == 'RX':
        order_penalty = 0 if block_ts >= ev.timestamp - 1e-6 else 1
      elif direction == 'TX':
        order_penalty = 0 if block_ts <= ev.timestamp + 1e-6 else 1
      else:
        order_penalty = 0
      key = (order_penalty, delta)
      if key < best_key:
        best_key = key
        best_ev = ev
    if best_ev is None:
      continue
    best_ev.details['dmg_payload'] = block_text
    summary_str, matter_status, is_error = _summarize_dmg_block(
        expected_msg_type, block_text
    )
    if summary_str and not best_ev.details.get('decoded_summary'):
      best_ev.details['decoded_summary'] = summary_str
    if matter_status and not best_ev.details.get('matter_status'):
      best_ev.details['matter_status'] = matter_status
    if is_error:
      best_ev.details['is_error'] = True


def dissect_log_file(
    log_path: str, base_dir: Optional[str] = None
) -> List[FlowEvent]:
  """Extracts cross-layer protocol milestones from a Cirque device .log file."""
  events: List[FlowEvent] = []
  if not _is_safe_regular_file(log_path, base_dir=base_dir):
    return events

  fname = os.path.basename(log_path)
  if fname.endswith('-emulator-state.log') or fname.endswith('-emulator.log'):
    return events

  node_name = _infer_node_name_from_log(fname)
  m_epoch = _FILENAME_EPOCH_RE.search(fname)
  try:
    fallback_ts = (
        float(m_epoch.group(1))
        if m_epoch
        else float(os.path.getmtime(log_path))
    )
  except OSError:
    fallback_ts = time.time()

  otbr_base_ts = fallback_ts
  last_ts = fallback_ts
  dmg_blocks: List[Tuple[float, str, str]] = []
  # Active DMG block:
  # [start_ts, expected_msg_type, lines, brace_depth, saw_open, byte_count, truncated]
  active_dmg: Optional[List[Any]] = None
  active_tombstones: Dict[int, Dict[str, Any]] = {}

  def _flush_active_dmg() -> None:
    nonlocal active_dmg
    if active_dmg is not None:
      text = '\n'.join(active_dmg[2])
      if active_dmg[6]:
        text += '\n... [truncated]'
      dmg_blocks.append((active_dmg[0], active_dmg[1], text))
      active_dmg = None

  def _flush_tombstone(crash_pid: Optional[int] = None) -> None:
    if crash_pid is None:
      for pid_key in list(active_tombstones.keys()):
        _flush_tombstone(pid_key)
      return
    tb = active_tombstones.pop(crash_pid, None)
    if tb is None:
      return
    frames = tb.get('frames') or []
    tb_pid = tb.get('pid')
    matched_ev: Optional[FlowEvent] = None
    if tb_pid is not None:
      for ev in reversed(events):
        d = ev.details or {}
        if (
            ev.sublayer == 'CRASH'
            and d.get('error_severity') == 'fatal'
            and d.get('pid') == tb_pid
            and d.get('log_file') == fname
        ):
          matched_ev = ev
          break
    if matched_ev is not None:
      if frames:
        matched_ev.details['backtrace'] = frames[:_MAX_TOMBSTONE_FRAMES]
      if tb.get('tombstone_line'):
        matched_ev.details['tombstone_line'] = tb['tombstone_line']
      if tb.get('cause'):
        matched_ev.details['crash_cause'] = tb['cause']
      if tb.get('process'):
        matched_ev.details['process'] = tb['process']
      if tb.get('fault_addr') and not matched_ev.details.get('fault_addr'):
        matched_ev.details['fault_addr'] = tb['fault_addr']
      return
    if not (frames or tb.get('signal') or tb.get('process')):
      return
    sig_name = tb.get('signal') or 'CRASH'
    proc = tb.get('process') or node_name
    line_idx = tb.get('tombstone_line') or 1
    ts_val = tb.get('timestamp', fallback_ts)
    tb_details: Dict[str, Any] = {
        'log_file': fname,
        'line_number': line_idx,
        'node': node_name,
        'is_error': True,
        'error_severity': 'fatal',
        'error_code': sig_name,
        'tombstone_line': line_idx,
    }
    if tb_pid is not None:
      tb_details['pid'] = tb_pid
    if tb.get('tid') is not None:
      tb_details['tid'] = tb['tid']
    if proc:
      tb_details['process'] = proc
    if tb.get('fault_addr'):
      tb_details['fault_addr'] = tb['fault_addr']
    if tb.get('cause'):
      tb_details['crash_cause'] = tb['cause']
    if frames:
      tb_details['backtrace'] = frames[:_MAX_TOMBSTONE_FRAMES]
    summary_parts = [f'{node_name} tombstone {sig_name} in {proc}']
    if tb.get('cause'):
      summary_parts.append(tb['cause'])
    events.append(
        FlowEvent(
            event_id=f'crash_tb_{fname}_{line_idx}_{int(ts_val * 1000)}',
            timestamp=ts_val,
            layer='GENERAL',
            sublayer='CRASH',
            stage='CRASH',
            src=node_name,
            dst=node_name,
            title=f'Fatal Crash {sig_name} ({proc})',
            summary=' | '.join(summary_parts),
            details=tb_details,
            encapsulation=['Process Crash', sig_name],
        )
    )

  bytes_read = 0
  try:
    with open(
        log_path, 'r', encoding='utf-8', errors='replace', newline='\n'
    ) as f:
      for line_no, raw_line in enumerate(f, start=1):
        bytes_read += len(raw_line.encode('utf-8', errors='ignore'))
        if bytes_read > _MAX_LOG_FILE_BYTES:
          logger.warning(
              'Log file %s exceeded %d bytes; stopping read at line %d',
              log_path,
              _MAX_LOG_FILE_BYTES,
              line_no,
          )
          break
        clean = _ANSI_ESCAPE_RE.sub('', raw_line.replace('\r', '')).strip()
        if not clean:
          continue

        m_lc = _LOGCAT_META_RE.match(clean)
        if m_lc:
          lc_groups = m_lc.groups()
          lc_ts = _logcat_timestamp(lc_groups[:6], fallback_ts)
          last_ts = lc_ts
          lc_pid = int(lc_groups[6])
          lc_tid = int(lc_groups[7])
          lc_level = lc_groups[8]
          lc_tag = lc_groups[9]
          lc_msg = lc_groups[10]
          if lc_level == 'F' and lc_tag == 'DEBUG':
            if active_tombstones:
              for pid_key in [
                  k for k, tb in active_tombstones.items()
                  if abs(lc_ts - tb['last_ts']) > 5.0
              ]:
                _flush_tombstone(pid_key)
            stripped_msg = lc_msg.strip()
            if stripped_msg.startswith('*** *** ***'):
              _flush_tombstone(lc_pid)
              active_tombstones[lc_pid] = {
                  'timestamp': lc_ts,
                  'last_ts': lc_ts,
                  'tombstone_line': line_no,
                  'frames': [],
              }
              continue
            active_tombstone = active_tombstones.get(lc_pid)
            if active_tombstone is None:
              active_tombstone = {
                  'timestamp': lc_ts,
                  'last_ts': lc_ts,
                  'tombstone_line': line_no,
                  'frames': [],
              }
              active_tombstones[lc_pid] = active_tombstone
            else:
              active_tombstone['last_ts'] = lc_ts
            m_tb_pid = _TOMBSTONE_PID_RE.search(stripped_msg)
            if m_tb_pid:
              active_tombstone['pid'] = int(m_tb_pid.group(1))
              active_tombstone['tid'] = int(m_tb_pid.group(2))
              active_tombstone['process'] = m_tb_pid.group(4)
              continue
            m_tb_sig = _TOMBSTONE_SIGNAL_RE.search(stripped_msg)
            if m_tb_sig and 'signal' not in active_tombstone:
              active_tombstone['signal'] = m_tb_sig.group(2)
              if m_tb_sig.group(3):
                active_tombstone['fault_addr'] = m_tb_sig.group(3)
              continue
            m_tb_cause = _TOMBSTONE_CAUSE_RE.match(stripped_msg)
            if m_tb_cause:
              active_tombstone['cause'] = m_tb_cause.group(1).strip()
              continue
            m_tb_frame = _TOMBSTONE_FRAME_RE.match(stripped_msg)
            if (
                m_tb_frame
                and len(active_tombstone['frames']) < _MAX_TOMBSTONE_FRAMES
            ):
              rest = m_tb_frame.group(3).strip()
              head, sep, tail = rest.partition(' ')
              if len(head) > 32 and '/' in head:
                short_head = os.path.basename(head) or head
                rest = f'{short_head}{sep}{tail}'
              frame_str = f'#{m_tb_frame.group(1)} {rest}'
              active_tombstone['frames'].append(frame_str[:180])
            continue

          if lc_level == 'F' and (
              lc_tag == 'libc' or 'Fatal signal' in lc_msg
          ):
            m_sig = _FATAL_SIGNAL_RE.search(lc_msg)
            if m_sig:
              sig_num = int(m_sig.group(1))
              sig_name = m_sig.group(2)
              fault_addr = m_sig.group(3) or ''
              tid_val = int(m_sig.group(4)) if m_sig.group(4) else lc_tid
              pid_val = int(m_sig.group(5)) if m_sig.group(5) else lc_pid
              proc_name = (m_sig.group(6) or '').strip() or node_name
              crash_details: Dict[str, Any] = {
                  'log_file': fname,
                  'line_number': line_no,
                  'node': node_name,
                  'is_error': True,
                  'error_severity': 'fatal',
                  'error_code': sig_name,
                  'signal_num': sig_num,
                  'pid': pid_val,
                  'tid': tid_val,
                  'process': proc_name,
              }
              if fault_addr:
                crash_details['fault_addr'] = fault_addr
              events.append(
                  FlowEvent(
                      event_id=f'crash_{fname}_{line_no}_{int(lc_ts * 1000)}',
                      timestamp=lc_ts,
                      layer='GENERAL',
                      sublayer='CRASH',
                      stage='CRASH',
                      src=node_name,
                      dst=node_name,
                      title=f'Fatal Signal {sig_name} ({proc_name})',
                      summary=f'{node_name} [{lc_tag}] {lc_msg[:180]}',
                      details=crash_details,
                      encapsulation=['Process Crash', sig_name],
                  )
              )
              continue
          if lc_tag == 'AndroidRuntime' and 'FATAL EXCEPTION' in lc_msg:
            events.append(
                FlowEvent(
                    event_id=f'crash_{fname}_{line_no}_{int(lc_ts * 1000)}',
                    timestamp=lc_ts,
                    layer='GENERAL',
                    sublayer='CRASH',
                    stage='CRASH',
                    src=node_name,
                    dst=node_name,
                    title=f'AndroidRuntime {lc_msg[:64]}',
                    summary=f'{node_name} [AndroidRuntime] {lc_msg[:180]}',
                    details={
                        'log_file': fname,
                        'line_number': line_no,
                        'node': node_name,
                        'is_error': True,
                        'error_severity': 'fatal',
                        'error_code': 'FATAL_EXCEPTION',
                        'pid': lc_pid,
                        'tid': lc_tid,
                    },
                    encapsulation=['Process Crash', 'AndroidRuntime'],
                )
            )
            continue
        else:
          if (
              'ERROR: AddressSanitizer' in clean
              or 'ERROR: UndefinedBehaviorSanitizer' in clean
              or 'Segmentation fault' in clean
          ):
            if 'AddressSanitizer' in clean:
              err_code = 'ASAN'
            elif 'UndefinedBehaviorSanitizer' in clean:
              err_code = 'UBSAN'
            else:
              err_code = 'SIGSEGV'
            events.append(
                FlowEvent(
                    event_id=f'crash_{fname}_{line_no}_{int(last_ts * 1000)}',
                    timestamp=last_ts,
                    layer='GENERAL',
                    sublayer='CRASH',
                    stage='CRASH',
                    src=node_name,
                    dst=node_name,
                    title=f'Fatal Crash {err_code}: {clean[:60]}',
                    summary=f'{node_name} {clean[:180]}',
                    details={
                        'log_file': fname,
                        'line_number': line_no,
                        'node': node_name,
                        'is_error': True,
                        'error_severity': 'fatal',
                        'error_code': err_code,
                    },
                    encapsulation=['Process Crash', err_code],
                )
            )
            continue

        m_helper = _HELPER_TS_RE.match(clean)
        if m_helper:
          dt_str, ms_str, _, _, msg = m_helper.groups()
          try:
            parsed_ts = (
                float(
                    calendar.timegm(time.strptime(dt_str, '%Y-%m-%d %H:%M:%S'))
                )
                + int(ms_str) / 1000.0
            )
            otbr_base_ts = parsed_ts
          except ValueError:
            parsed_ts = otbr_base_ts
          last_ts = parsed_ts

          if 'Will run command:' in msg:
            events.append(
                FlowEvent(
                    event_id=f'log_{fname}_{line_no}_{int(parsed_ts * 1000)}',
                    timestamp=parsed_ts,
                    layer='THREAD' if 'otbr-agent' in msg else 'GENERAL',
                    sublayer='PROCESS',
                    stage='NETWORK_CONFIG',
                    src='CirqueHelper',
                    dst=node_name,
                    title=f'{node_name}: Launch Daemon',
                    summary=msg[:160],
                    details={
                        'log_file': fname,
                        'line_number': line_no,
                        'node': node_name,
                    },
                    encapsulation=['Container Runtime', node_name],
                )
            )
          continue

        m_otbr = _OTBR_LINE_RE.match(clean)
        if m_otbr:
          otbr_event = _dissect_otbr_log_line(
              m_otbr, otbr_base_ts, fname, line_no, node_name
          )
          if otbr_event:
            events.append(otbr_event)
          continue

        chip_line = _match_chip_line(clean, fallback_ts)
        if chip_line:
          last_ts = chip_line.timestamp
          if chip_line.tag == 'DMG':
            m_start = _DMG_BLOCK_START_RE.match(chip_line.body.strip())
            if m_start:
              _flush_active_dmg()
              expected_msg_type = m_start.group(1)[: -len('Message')]
              delta, saw_open = _brace_delta(chip_line.body)
              body_line = chip_line.body
              line_bytes = len(body_line.encode('utf-8', errors='ignore'))
              truncated = False
              if line_bytes > _MAX_DMG_BLOCK_BYTES:
                body_line = body_line[:_MAX_DMG_BLOCK_BYTES]
                line_bytes = _MAX_DMG_BLOCK_BYTES
                truncated = True
              active_dmg = [
                  chip_line.timestamp,
                  expected_msg_type,
                  [body_line],
                  delta,
                  saw_open,
                  line_bytes,
                  truncated,
              ]
              if active_dmg[4] and active_dmg[3] <= 0:
                _flush_active_dmg()
              continue
            if active_dmg is not None:
              if (
                  _DMG_COMMAND_RE.search(chip_line.body)
                  or abs(chip_line.timestamp - active_dmg[0])
                  > _DMG_ATTACH_WINDOW_SEC
              ):
                _flush_active_dmg()
              else:
                delta, saw_open = _brace_delta(chip_line.body)
                if not active_dmg[6]:
                  line_bytes = (
                      len(chip_line.body.encode('utf-8', errors='ignore')) + 1
                  )
                  if active_dmg[5] + line_bytes > _MAX_DMG_BLOCK_BYTES:
                    active_dmg[6] = True
                  else:
                    active_dmg[2].append(chip_line.body)
                    active_dmg[5] += line_bytes
                if saw_open:
                  active_dmg[4] = True
                active_dmg[3] += delta
                if (
                    (active_dmg[4] and active_dmg[3] <= 0)
                    or len(active_dmg[2]) >= _MAX_DMG_BLOCK_LINES
                ):
                  _flush_active_dmg()
                continue
          chip_event = _dissect_chip_log_line(
              chip_line, fname, line_no, node_name
          )
          if chip_event:
            events.append(chip_event)
  except OSError as exc:
    logger.warning('Failed reading log file %s: %s', log_path, exc)
    return events

  _flush_active_dmg()
  _flush_tombstone()
  _backfill_exchange_peers(events)
  if dmg_blocks:
    _attach_dmg_blocks(events, dmg_blocks, node_name)
  return events


def dissect_log_directory(log_dir: str) -> List[FlowEvent]:
  """Scans all .log files in `log_dir` and extracts protocol FlowEvents.

  An Android '-logcat-full.log' is skipped when its '-logcat.log' excerpt is
  present, since every line of the excerpt is also in the full dump.
  """
  events: List[FlowEvent] = []
  if not os.path.isdir(log_dir):
    return events
  for log_path in list_log_files(log_dir):
    events.extend(dissect_log_file(log_path, base_dir=log_dir))
  return events


def list_log_files(log_dir: str) -> List[str]:
  """Returns the .log files of `log_dir` without redundant logcat dumps."""
  paths = sorted(glob.glob(os.path.join(log_dir, '*.log')))
  present = set(paths)
  return [
      p
      for p in paths
      if not (
          p.endswith('-logcat-full.log')
          and p[: -len('-logcat-full.log')] + '-logcat.log' in present
      )
  ]


def _parse_int_prefix(value: Any) -> Optional[int]:
  """Parses an integer or leading digits (e.g. '5440r' -> 5440)."""
  if isinstance(value, bool):
    return None
  if isinstance(value, int):
    return value
  if isinstance(value, str):
    m = re.match(r'\s*(\d+)', value)
    if m:
      return int(m.group(1))
  return None


def _normalize_trace_ts(
    obj: Dict[str, Any],
    fallback_ts: float,
    monotonic_anchor: Optional[List[Optional[float]]] = None,
    base_epoch: Optional[float] = None,
) -> float:
  """Extracts a float timestamp in seconds from an SDK JSON trace record."""
  for key in ('timestamp', 'ts', 'time_s', 'time_ms', 'time_us', 'time_ns'):
    val = obj.get(key)
    if isinstance(val, bool) or not isinstance(val, (int, float)):
      continue
    fval = float(val)
    if not math.isfinite(fval):
      continue
    if key == 'time_ns' or fval > 1e17:
      ts_sec = fval / 1e9
    elif key == 'time_us' or fval > 1e14:
      ts_sec = fval / 1e6
    elif key == 'time_ms' or fval > 1e11:
      ts_sec = fval / 1e3
    else:
      ts_sec = fval
    if abs(ts_sec) < 1e8:
      anchor_base = base_epoch if base_epoch is not None else fallback_ts
      if monotonic_anchor is not None:
        if monotonic_anchor[0] is None:
          monotonic_anchor[0] = ts_sec
        return anchor_base + (ts_sec - monotonic_anchor[0])
      return anchor_base + ts_sec
    return ts_sec
  return fallback_ts


def _summarize_sdk_decoded(
    decoded: Any, proto_name: str, opcode: Any
) -> Tuple[str, Optional[str], bool]:
  """Builds a concise single-line summary and error flag from SDK decoded JSON."""
  is_error = False
  matter_status: Optional[str] = None
  if isinstance(decoded, dict):
    # Check common status fields recursively (bounded depth).
    def _find_status(node: Any, depth: int = 0) -> None:
      nonlocal is_error, matter_status
      if depth > 6:
        return
      if isinstance(node, dict):
        for k, v in node.items():
          kl = str(k).lower()
          if kl in ('status', 'statuscode', 'status_code', 'imstatus'):
            if _is_int(v):
              sname = IM_STATUS_CODES.get(v, f'STATUS_0x{v:02X}')
              if matter_status is None or v != 0:
                matter_status = sname
              if v != 0:
                is_error = True
            elif isinstance(v, str) and v.upper() not in (
                'SUCCESS',
                'OK',
                '0',
                '0X00',
            ):
              matter_status = v
              is_error = True
          else:
            _find_status(v, depth + 1)
      elif isinstance(node, list):
        for item in node[:16]:
          _find_status(item, depth + 1)

    _find_status(decoded)
    msg_type = decoded.get('messageType') or decoded.get('type') or ''
    summary = str(msg_type or f'{proto_name}:{opcode}')
    if matter_status:
      summary = f'{summary} -> {matter_status}'
    return summary, matter_status, is_error
  if isinstance(decoded, str):
    first_line = decoded.strip().splitlines()[0][:100] if decoded.strip() else ''
    return first_line or f'{proto_name}:{opcode}', None, False
  return f'{proto_name}:{opcode}', None, False


def _load_json_trace_records(
    path: str, base_dir: Optional[str] = None
) -> List[Dict[str, Any]]:
  """Reads JSONL (or JSON array) trace records from `path` safely."""
  records: List[Dict[str, Any]] = []
  if not _is_safe_regular_file(path, base_dir=base_dir):
    return records
  try:
    st = os.lstat(path)
    with open(
        path, 'r', encoding='utf-8', errors='replace', newline='\n'
    ) as f:
      first_chunk = f.read(1024)
      stripped_head = first_chunk.lstrip()
      if not stripped_head:
        return records
      if stripped_head.startswith('['):
        if st.st_size > _MAX_TRACE_FILE_BYTES:
          logger.warning(
              'JSON array trace %s exceeds %d bytes; skipping',
              path,
              _MAX_TRACE_FILE_BYTES,
          )
          return records
        f.seek(0)
        try:
          arr = json.loads(
              f.read(_MAX_TRACE_FILE_BYTES + 1), parse_constant=lambda _: None
          )
          if isinstance(arr, list):
            return [
                {k: v for k, v in item.items() if k != '_cirque_trace_line'}
                for item in arr if isinstance(item, dict)
            ]
        except json.JSONDecodeError:
          return records
        return records

      f.seek(0)
      bytes_read = 0
      for line_no, line in enumerate(f, start=1):
        bytes_read += len(line.encode('utf-8', errors='ignore'))
        if bytes_read > _MAX_TRACE_FILE_BYTES:
          logger.warning(
              'JSONL trace %s exceeded %d bytes; stopping read',
              path,
              _MAX_TRACE_FILE_BYTES,
          )
          break
        line = line.strip()
        if not line:
          continue
        try:
          obj = json.loads(line, parse_constant=lambda _: None)
        except json.JSONDecodeError:
          continue
        if isinstance(obj, dict):
          obj['_cirque_trace_line'] = line_no
          records.append(obj)
  except OSError as exc:
    logger.warning('Failed reading JSON trace %s: %s', path, exc)
    return records
  return records


def dissect_json_trace_directory(
    pcap_dir: str,
    existing_events: Optional[List[FlowEvent]] = None,
) -> List[FlowEvent]:
  """Ingests Matter SDK src/tracing/json (*trace*.json / *trace*.jsonl) files.

  When `existing_events` is provided, trace records matching an existing [EM]
  or wire event by (exchange_id, message_counter) attach
  `details['sdk_decoded_payload']` (and `decoded_summary` if unset) in place.
  Unmatched records are returned as new FlowEvents.
  """
  if not os.path.isdir(pcap_dir):
    return []
  candidates = sorted(
      set(glob.glob(os.path.join(pcap_dir, '*trace*.json')))
      | set(glob.glob(os.path.join(pcap_dir, '*trace*.jsonl')))
  )
  trace_files = [
      p for p in candidates if os.path.basename(p) != 'cirque_flow_trace.json'
  ]
  if not trace_files:
    return []

  # Build lookup index over existing events by (exchange_id, message_counter).
  by_exch_ctr: Dict[Tuple[int, int], List[FlowEvent]] = {}
  epoch_timestamps: List[float] = []
  for ev in existing_events or []:
    if isinstance(ev.timestamp, (int, float)) and ev.timestamp >= 1e8:
      epoch_timestamps.append(float(ev.timestamp))
    d = ev.details or {}
    exch = _parse_int_prefix(
        d.get('matter_exchange_id')
        if d.get('matter_exchange_id') is not None
        else d.get('exchange_id')
    )
    ctr = _parse_int_prefix(
        d.get('matter_message_counter')
        if d.get('matter_message_counter') is not None
        else d.get('message_counter')
    )
    if exch is not None and ctr is not None:
      by_exch_ctr.setdefault((exch, ctr), []).append(ev)
  base_epoch = min(epoch_timestamps) if epoch_timestamps else None

  unmatched_events: List[FlowEvent] = []
  for path in trace_files:
    fname = os.path.basename(path)
    try:
      fallback_ts = float(os.path.getmtime(path))
    except OSError:
      fallback_ts = time.time()
    records = _load_json_trace_records(path, base_dir=pcap_dir)
    monotonic_anchor: List[Optional[float]] = [None]
    for idx, obj in enumerate(records):
      trace_line = obj.pop('_cirque_trace_line', None)
      if not (_is_int(trace_line) and trace_line > 0):
        trace_line = None
      ev_name = obj.get('event')
      if ev_name not in ('MessageSend', 'MessageReceived'):
        continue
      direction = 'TX' if ev_name == 'MessageSend' else 'RX'
      raw_pkt_hdr = obj.get('packetHeader')
      pkt_hdr = raw_pkt_hdr if isinstance(raw_pkt_hdr, dict) else {}
      raw_pl_hdr = obj.get('payloadHeader')
      pl_hdr = raw_pl_hdr if isinstance(raw_pl_hdr, dict) else {}
      pl_obj = obj.get('payload')
      decoded = (
          pl_obj.get('decoded')
          if isinstance(pl_obj, dict) and 'decoded' in pl_obj
          else obj.get('decoded')
      )
      exch_id = _parse_int_prefix(pl_hdr.get('exchangeId'))
      raw_msg_ctr = (
          pkt_hdr.get('msgCounter')
          if pkt_hdr.get('msgCounter') is not None
          else pkt_hdr.get('messageCounter')
      )
      msg_ctr = _parse_int_prefix(raw_msg_ctr)
      proto_id = _parse_int_prefix(pl_hdr.get('protocolId'))
      raw_opcode = (
          pl_hdr.get('messageType')
          if pl_hdr.get('messageType') is not None
          else pl_hdr.get('protocolOpcode')
      )
      opcode = _parse_int_prefix(raw_opcode)
      proto_name = (
          'IM'
          if proto_id == 1
          else ('SecureChannel' if proto_id == 0 else f'0x{proto_id or 0:04X}')
      )
      summary_str, matter_status, is_err = _summarize_sdk_decoded(
          decoded, proto_name, opcode if opcode is not None else ''
      )

      matched = (
          by_exch_ctr.get((exch_id, msg_ctr))
          if exch_id is not None and msg_ctr is not None
          else None
      )
      if matched:
        for ev in matched:
          if decoded is not None:
            ev.details['sdk_decoded_payload'] = decoded
          if summary_str and not ev.details.get('decoded_summary'):
            ev.details['decoded_summary'] = summary_str
          if matter_status and not ev.details.get('matter_status'):
            ev.details['matter_status'] = matter_status
          if is_err:
            ev.details['is_error'] = True
        continue

      ts = _normalize_trace_ts(
          obj,
          fallback_ts,
          monotonic_anchor=monotonic_anchor,
          base_epoch=base_epoch,
      )
      node = str(obj.get('node') or _infer_node_name_from_log(fname))
      raw_peer = (
          pkt_hdr.get('destinationNodeId')
          if direction == 'TX'
          else pkt_hdr.get('sourceNodeId')
      )
      peer = str(raw_peer) if raw_peer is not None else 'Peer'
      details: Dict[str, Any] = {
          'trace_file': fname,
          'trace_index': idx,
          'trace_event': ev_name,
          'direction': direction,
          'evidence': 'sdk_trace',
          'node': node,
      }
      if trace_line is not None:
        details['trace_line'] = trace_line
      sess_id = _parse_int_prefix(pkt_hdr.get('sessionId'))
      if sess_id is not None:
        details['session_id'] = sess_id
        details['matter_session_id'] = sess_id
      if exch_id is not None:
        details['matter_exchange_id'] = exch_id
      if msg_ctr is not None:
        details['matter_message_counter'] = msg_ctr
      if proto_id is not None:
        details['matter_protocol_id'] = proto_id
      if opcode is not None:
        details['matter_opcode'] = opcode
      if (
          msg_ctr is not None
          and exch_id is not None
          and proto_id is not None
          and opcode is not None
      ):
        details['matter_msg_key'] = matter_message_key(
            msg_ctr, exch_id, proto_id, opcode
        )
      if decoded is not None:
        details['sdk_decoded_payload'] = decoded
      if summary_str:
        details['decoded_summary'] = summary_str
      if matter_status:
        details['matter_status'] = matter_status
      if is_err:
        details['is_error'] = True

      unmatched_events.append(
          FlowEvent(
              event_id=f'sdk_trace_{fname}_{idx}_{int(ts * 1000)}',
              timestamp=ts,
              layer='MATTER',
              sublayer=proto_name,
              stage='CLUSTER_CONTROL' if proto_id == 1 else 'NETWORK_CONFIG',
              src=node if direction == 'TX' else peer,
              dst=peer if direction == 'TX' else node,
              title=f'{summary_str} ({direction})',
              summary=f'SDK Trace {ev_name} {summary_str}',
              details=details,
              encapsulation=['Matter SDK Trace', proto_name],
          )
      )
  return unmatched_events


_BLE_NOISE_PDU_TYPES = frozenset({
    'ADV_IND',
    'ADV_NONCONN_IND',
    'SCAN_REQ',
    'SCAN_RSP',
})


def _is_empty_ble_ll_data_pdu(payload_hex: str) -> bool:
  """Returns True when `payload_hex` is an empty/poll BLE LL Data PDU."""
  if not payload_hex:
    return True
  try:
    raw = bytes.fromhex(payload_hex)
  except ValueError:
    return False
  return len(raw) <= 2 or raw[1] == 0


def _noise_collapse_key(ev: FlowEvent) -> Optional[Tuple[Any, ...]]:
  """Returns a grouping key for collapsible low-value noise frames, else None."""
  d = ev.details or {}
  if ev.layer == 'BT':
    pdu_type = d.get('pdu_type')
    if pdu_type in _BLE_NOISE_PDU_TYPES:
      base_title = re.sub(r'\s+\(x\d+\)$', '', ev.title)
      ad_uuids = tuple(d.get('ad_service_uuids') or ())
      payload_digest = (
          hashlib.sha256(
              (ev.payload_hex or '').encode('ascii', 'ignore')
          ).hexdigest()[:16]
          if ad_uuids
          else ''
      )
      return (
          'BLE_ADV',
          pdu_type,
          ev.src,
          ev.dst,
          ad_uuids,
          payload_digest,
          base_title,
      )
    if ev.sublayer == 'LL_DATA' and _is_empty_ble_ll_data_pdu(ev.payload_hex):
      return ('BLE_LL_EMPTY', d.get('access_address', ''), ev.src, ev.dst)
  elif ev.layer == 'WIFI':
    if ev.sublayer == 'Beacon' or 'beacon' in ev.title.lower():
      base_title = re.sub(r'\s+\(x\d+\)$', '', ev.title)
      return ('WIFI_BEACON', ev.src, ev.dst, base_title)
  return None


def _collapse_noise_events(events: List[FlowEvent]) -> List[FlowEvent]:
  """Collapses consecutive identical BLE ADV/SCAN/empty-LL & Wi-Fi beacons."""
  if len(events) < 2:
    return events
  out: List[FlowEvent] = []
  idx = 0
  n = len(events)
  while idx < n:
    first = events[idx]
    key = _noise_collapse_key(first)
    if key is None:
      out.append(first)
      idx += 1
      continue
    end = idx + 1
    while end < n and _noise_collapse_key(events[end]) == key:
      end += 1
    run_len = end - idx
    if run_len == 1:
      out.append(first)
    else:
      total_count = sum(
          int(ev.details.get('collapsed_count', 1)) for ev in events[idx:end]
      )
      first_ts = events[idx].details.get('first_timestamp', first.timestamp)
      last_ts = events[end - 1].details.get(
          'last_timestamp', events[end - 1].timestamp
      )
      base_title = re.sub(r'\s+\(x\d+\)$', '', first.title)
      new_details = dict(first.details)
      new_details['collapsed_count'] = total_count
      new_details['first_timestamp'] = first_ts
      new_details['last_timestamp'] = last_ts
      out.append(
          replace(
              first,
              title=f'{base_title} (x{total_count})',
              details=new_details,
          )
      )
    idx = end
  return out


def dissect_pcap_directory(
    pcap_dir: str,
    plugins: Optional[List[Any]] = None,
) -> List[FlowEvent]:
  """Parses and dissects all PCAP, .log, and SDK JSON trace files in `pcap_dir`."""
  events: List[FlowEvent] = []
  if not os.path.isdir(pcap_dir):
    return events

  pcap_files = sorted(glob.glob(os.path.join(pcap_dir, '*.pcap')))
  for pcap_path in pcap_files:
    fname = os.path.basename(pcap_path)
    try:
      records = read_pcap_records(pcap_path)
    except Exception as exc:  # pylint: disable=broad-exception-caught
      logger.warning('Failed reading records from %s: %s', pcap_path, exc)
      continue

    # Determine dissection based on filename and header
    thread_ctx = None
    if fname.startswith('thread'):
      thread_ctx = _thread_decode_context(pcap_dir, records)
    for idx, (ts, raw_bytes) in enumerate(records):
      event = None
      if fname.startswith('bt_hci'):
        event = dissect_hci_phdr_packet(ts, raw_bytes, fname, idx)
      elif fname.startswith('bt_medium'):
        event = dissect_le_ll_packet(ts, raw_bytes, fname, idx)
      elif fname.startswith(('wifi', 'eth', 'lan')):
        event = dissect_wifi_packet(ts, raw_bytes, fname, idx)
      elif fname.startswith('thread'):
        event = dissect_thread_packet(ts, raw_bytes, fname, idx, thread_ctx)
      else:
        # Fallback DLT check
        if len(raw_bytes) >= 10:
          event = dissect_le_ll_packet(ts, raw_bytes, fname, idx)

      if event:
        events.append(event)

  keyring = load_matter_session_key_file(pcap_dir)
  if keyring:
    decrypted_udp = sum(decrypt_matter_udp_event(ev, keyring) for ev in events)
    btp_events = dissect_matter_btp_events(pcap_dir, keyring)
    events.extend(btp_events)
    logger.info(
        'Matter session keys: %d session(s); decoded %d BTP message(s)'
        ' (%d decrypted) and decrypted %d UDP message(s)',
        len(keyring.sessions),
        len(btp_events),
        sum(1 for ev in btp_events if ev.details.get('decrypted')),
        decrypted_udp,
    )

  # Invoke plugin log parsers if provided, falling back to built-in log dissection
  plugin_log_events: List[FlowEvent] = []
  if plugins:
    log_files = list_log_files(pcap_dir)
    for plugin in plugins:
      mod = plugin
      if isinstance(plugin, str) and os.path.isfile(plugin):
        try:
          mod = _load_flow_plugin_module(plugin)
        except Exception as exc:  # pylint: disable=broad-exception-caught
          logger.warning('Failed loading flow plugin %s: %s', plugin, exc)
          continue
      parse_dir_fn = getattr(mod, 'parse_log_directory', None)
      parse_file_fn = getattr(mod, 'parse_log_file', None)
      if callable(parse_dir_fn):
        try:
          raw_items = parse_dir_fn(pcap_dir) or []
          for idx, item in enumerate(raw_items):
            coerced = _coerce_flow_event(item, idx)
            if coerced is not None:
              plugin_log_events.append(coerced)
        except Exception as exc:  # pylint: disable=broad-exception-caught
          logger.warning('Plugin parse_log_directory failed on %s: %s', pcap_dir, exc)
      elif callable(parse_file_fn):
        for log_path in log_files:
          try:
            raw_items = parse_file_fn(log_path) or []
            for idx, item in enumerate(raw_items):
              coerced = _coerce_flow_event(item, idx)
              if coerced is not None:
                plugin_log_events.append(coerced)
          except Exception as exc:  # pylint: disable=broad-exception-caught
            logger.warning('Plugin parse_log_file failed on %s: %s', log_path, exc)

  if plugin_log_events:
    events.extend(plugin_log_events)
  else:
    events.extend(dissect_log_directory(pcap_dir))

  # Ingest Matter SDK src/tracing/json traces, correlating with existing events.
  events.extend(dissect_json_trace_directory(pcap_dir, existing_events=events))

  return events


def _run_dissector(name: str, fn: FlowDissector, ev: FlowEvent) -> FlowEvent:
  """Runs one dissector on one event; failures keep the event as it is."""
  try:
    result = fn(ev)
  except Exception:  # pylint: disable=broad-exception-caught
    logger.exception('Flow dissector %s failed on event %s', name, ev.event_id)
    return ev
  if result is None:
    return ev
  if not isinstance(result, FlowEvent):
    logger.error(
        'Flow dissector %s returned %s for event %s; keeping the event',
        name,
        type(result).__name__,
        ev.event_id,
    )
    return ev
  return result


def merge_and_sort_flow_events(
    pcap_events: List[FlowEvent],
    recorded_events: List[Dict[str, Any]],
    dissectors: Optional[Dict[str, FlowDissector]] = None,
    collapse_noise: bool = True,
) -> List[FlowEvent]:
  """Merges PCAP and recorded events, then runs pluggable dissectors.

  Recorded events are copied first, so dissectors never mutate the caller's
  stored events.
  """
  combined: List[FlowEvent] = list(pcap_events)
  for item in recorded_events:
    if isinstance(item, FlowEvent):
      combined.append(
          replace(
              item,
              details=dict(item.details),
              encapsulation=list(item.encapsulation),
          )
      )
    elif isinstance(item, dict):
      combined.append(
          FlowEvent(
              event_id=item.get('event_id', f'rec_{int(time.time() * 1000)}'),
              timestamp=float(item.get('timestamp', time.time())),
              layer=str(item.get('layer') or 'GENERAL'),
              sublayer=item.get('sublayer', 'GENERAL'),
              stage=item.get('stage', 'GENERAL'),
              src=item.get('src', 'Controller'),
              dst=item.get('dst', 'Device'),
              title=item.get('title', 'Recorded Event'),
              summary=item.get('summary', ''),
              details=dict(item.get('details') or {}),
              encapsulation=list(item.get('encapsulation') or []),
              payload_hex=item.get('payload_hex', ''),
              replay_mcp_call=item.get('replay_mcp_call'),
              channel=item.get('channel'),
              rssi=item.get('rssi'),
          )
      )

  # Run pluggable dissectors; a None result leaves the event unchanged.
  for name, fn in (dissectors or {}).items():
    combined = [_run_dissector(name, fn, ev) for ev in combined]

  # Sort chronologically
  combined.sort(key=lambda ev: ev.timestamp)
  _stage_connect_network_by_added_network(combined)
  combined = _dedup_flow_events(combined)
  _join_message_events(combined)
  if collapse_noise:
    combined = _collapse_noise_events(combined)
  return combined


# ConnectNetwork names no network type, so it belongs to the stage of the most
# recent AddOrUpdate*Network (Wi-Fi or Thread) from any source.
_ADD_NETWORK_STAGES = {
    'AddOrUpdateWiFiNetwork': 'WIFI_PROVISIONED',
    'AddOrUpdateThreadNetwork': 'THREAD_PROVISIONED',
}


def _stage_connect_network_by_added_network(events: List[FlowEvent]) -> None:
  """Re-stages ConnectNetwork events; `events` must be in timestamp order."""
  last_stage = None
  for ev in events:
    details = ev.details or {}
    command = details.get('matter_command', '')
    if command in _ADD_NETWORK_STAGES:
      last_stage = _ADD_NETWORK_STAGES[command]
    elif command == 'ConnectNetwork':
      step = details.get('commissioning_step')
      if step in _CONNECT_STEP_STAGES:
        last_stage = _CONNECT_STEP_STAGES[step]
        ev.stage = last_stage
      elif last_stage:
        ev.stage = last_stage


# Copies of one frame in several captures (medium, AP and per-station taps)
# are written within milliseconds; retransmissions come much later.
DEDUP_WINDOW_SEC = 0.05


def _dedup_flow_events(events: List[FlowEvent]) -> List[FlowEvent]:
  """Keeps the first of the events that share details['dedup_key'].

  Dissectors set 'dedup_key' on capture events (for example a Matter
  message counter, exchange and opcode). The kept event lists the dropped
  copies in details['duplicates'] as '<pcap file>#<packet index>'.
  """
  kept: Dict[str, FlowEvent] = {}
  out: List[FlowEvent] = []
  for ev in events:
    key = ev.details.get('dedup_key')
    first = kept.get(key) if key else None
    if first is None or ev.timestamp - first.timestamp > DEDUP_WINDOW_SEC:
      if key:
        kept[key] = ev
      out.append(ev)
      continue
    source = ev.details.get('pcap_file') or ev.details.get('log_file', '')
    index = ev.details.get('packet_index', ev.details.get('line_number', ''))
    first.details.setdefault('duplicates', []).append(f'{source}#{index}')
  return out


def _join_message_events(events: List[FlowEvent]) -> None:
  """Links log and capture events of one message (details['matter_msg_key'])."""
  groups: Dict[str, List[FlowEvent]] = {}
  for ev in events:
    key = ev.details.get('matter_msg_key')
    if key:
      groups.setdefault(key, []).append(ev)
  for group in groups.values():
    if len(group) > 1:
      for ev in group:
        ev.details['joined_events'] = [
            other.event_id for other in group if other is not ev
        ]


def _load_flow_plugin_module(path: str) -> Any:
  """Loads and executes a flow plugin Python module from `path`."""
  if not os.path.isfile(path):
    raise FileNotFoundError(f'Flow plugin not found: {path}')
  mod_name = 'cirque_flow_plugin_' + re.sub(
      r'\W', '_', os.path.splitext(os.path.basename(path))[0]
  )
  mod_spec = importlib.util.spec_from_file_location(mod_name, path)
  if mod_spec is None or mod_spec.loader is None:
    raise ImportError(f'Cannot load flow plugin: {path}')
  module = importlib.util.module_from_spec(mod_spec)
  mod_spec.loader.exec_module(module)
  return module


def _extract_flow_plugin(
    module: Any,
) -> Tuple[
    Dict[str, FlowDissector], Dict[str, Dict[str, Any]], List[Dict[str, Any]]
]:
  """Extracts (FLOW_DISSECTORS, FLOW_LAYERS, FLOW_PHASES) from a plugin."""
  dissectors = dict(getattr(module, 'FLOW_DISSECTORS', None) or {})
  layers = dict(getattr(module, 'FLOW_LAYERS', None) or {})
  phases = list(getattr(module, 'FLOW_PHASES', None) or ())
  return dissectors, layers, phases


def load_flow_plugin(
    path: str,
) -> Tuple[Dict[str, FlowDissector], Dict[str, Dict[str, Any]]]:
  """Loads a flow plugin file.

  Returns (FLOW_DISSECTORS, FLOW_LAYERS) as described in the module docstring.
  """
  dissectors, layers, _ = _extract_flow_plugin(_load_flow_plugin_module(path))
  return dissectors, layers


def load_flow_plugin_phases(path: str) -> List[Dict[str, Any]]:
  """Loads optional FLOW_PHASES definitions from a flow plugin file."""
  return _extract_flow_plugin(_load_flow_plugin_module(path))[2]


# -----------------------------------------------------------------------------
# Sequence Diagram Focus & Lane Aliases
# -----------------------------------------------------------------------------

# The sequence diagram opens on the first event of these stages.
DEFAULT_FOCUS_STAGES = ('PASE_HANDSHAKE', 'CASE_CONNECT')
LANE_CONTROLLER = 0
LANE_BORDER_ROUTER = 2
LANE_ACCESSORY = 3
LANE_WIFI_AP = 4
# Endpoint for broadcast DHCP Discover/Request frames; drawn on the Wi-Fi AP
# lane, where the Cirque DHCP server runs.
DHCP_SERVER_ENDPOINT = 'DHCP server (broadcast)'


def _event_field(ev: Union[FlowEvent, Dict[str, Any]], name: str) -> Any:
  return ev.get(name) if isinstance(ev, dict) else getattr(ev, name)


def default_sequence_focus_index(
    events: List[Union[FlowEvent, Dict[str, Any]]],
) -> int:
  """Returns the index of the event the sequence diagram opens on.

  That is the first event of a DEFAULT_FOCUS_STAGES stage, else the first
  event of a plugin-defined layer, else 0. Accepts FlowEvents or dicts.
  """
  for idx, ev in enumerate(events):
    if _event_field(ev, 'stage') in DEFAULT_FOCUS_STAGES:
      return idx
  for idx, ev in enumerate(events):
    if _event_field(ev, 'layer') not in set(DEFAULT_FLOW_LAYERS) | {'GENERAL'}:
      return idx
  return 0


def _lane_alias_key(name: Any) -> str:
  """Normalizes node IDs ('0:<16 hex>') and IP addresses for alias lookup."""
  text = re.sub(r'^\d+:(?=[0-9A-Fa-f]{16}$)', '', str(name or '').strip())
  try:
    return str(ipaddress.ip_address(text.strip('[]').split('%')[0]))
  except ValueError:
    return text.lower()


def infer_lane_aliases(events: List[FlowEvent]) -> Dict[str, int]:
  """Maps endpoint names to canonical sequence-diagram lanes.

  - Node IDs a controller node (Android, chip-tool) sends from, and the IP
    addresses that carry its messages in captures (joined through
    details['matter_msg_key']), go to the Controller lane.
  - When the accessory answers to an address that is not the controller's,
    a relay sits in between: that address and the address the controller
    sends to (for example a border router wlan0 IP) go to the Border Router
    lane.
  - The MAC that runs EAPOL with the most stations is the Wi-Fi AP. A station
    MAC follows the lane of an IP it sends from; any other station goes to the
    Accessory lane.
  - details['lane_aliases'] ({endpoint: lane}) set by plugins wins.
  """
  aliases: Dict[str, int] = {}
  forced: Dict[str, int] = {}
  ctrl_keys = {'TX': set(), 'RX': set()}
  ctrl_peers = set()
  dev_peers = set()
  for ev in events:
    details = ev.details or {}
    for name, lane in (details.get('lane_aliases') or {}).items():
      forced[_lane_alias_key(name)] = int(lane)
    if details.get('chip_tag') != 'EM' or 'node' not in details:
      continue
    direction = details.get('direction')
    peer = details.get('peer_addr')
    if _is_controller_name(details['node']):
      own = details.get('peer_from' if direction == 'TX' else 'peer_to')
      if own and not re.fullmatch(r'(\d+:)?0+', own):
        aliases[_lane_alias_key(own)] = LANE_CONTROLLER
      if details.get('matter_msg_key') and direction in ctrl_keys:
        ctrl_keys[direction].add(details['matter_msg_key'])
      if peer:
        ctrl_peers.add(_lane_alias_key(peer))
    elif peer and direction == 'TX':
      dev_peers.add(_lane_alias_key(peer))
  # The first capture hop of a message the controller sent starts at the
  # controller; the last hop of a message it received ends there.
  hops: Dict[str, List[FlowEvent]] = {}
  for ev in events:
    details = ev.details or {}
    key = details.get('matter_msg_key')
    if 'pcap_file' in details and key:
      hops.setdefault(key, []).append(ev)
  controller_ips = set()
  far_ends = set()
  for key, key_hops in hops.items():
    first, last = key_hops[0].details or {}, key_hops[-1].details or {}
    src = first.get('src_ip') or first.get('src_ip6')
    dst = last.get('dst_ip') or last.get('dst_ip6')
    if key in ctrl_keys['TX'] and src:
      controller_ips.add(_lane_alias_key(src))
      far_ends.add(_lane_alias_key(dst) if dst else '')
    if key in ctrl_keys['RX'] and dst:
      controller_ips.add(_lane_alias_key(dst))
      far_ends.add(_lane_alias_key(src) if src else '')
  far_ends.discard('')
  ip_to_mac = {}
  # EAPOL always runs between the AP and one station, so the AP is the MAC
  # that runs EAPOL with the most distinct peers.
  eapol_peers: Dict[str, set] = {}
  for ev in events:
    d = ev.details or {}
    src_ip = d.get('src_ip') or d.get('src_ip6')
    src_mac, dst_mac = d.get('src_mac'), d.get('dst_mac')
    if src_ip and src_mac and src_ip != '0.0.0.0':
      ip_to_mac[_lane_alias_key(src_ip)] = _lane_alias_key(src_mac)
    if ev.sublayer == 'EAPOL' and src_mac and dst_mac:
      a, b = _lane_alias_key(src_mac), _lane_alias_key(dst_mac)
      eapol_peers.setdefault(a, set()).add(b)
      eapol_peers.setdefault(b, set()).add(a)

  for addr in controller_ips:
    aliases.setdefault(addr, LANE_CONTROLLER)
    if addr in ip_to_mac:
      aliases.setdefault(ip_to_mac[addr], LANE_CONTROLLER)
  relays = dev_peers - controller_ips
  if controller_ips and relays:
    for addr in (ctrl_peers | relays) - controller_ips:
      aliases.setdefault(addr, LANE_BORDER_ROUTER)
      if addr in ip_to_mac:
        aliases.setdefault(ip_to_mac[addr], LANE_BORDER_ROUTER)
  for addr in far_ends - controller_ips:
    aliases.setdefault(addr, LANE_ACCESSORY)
    if addr in ip_to_mac:
      aliases.setdefault(ip_to_mac[addr], LANE_ACCESSORY)
  if eapol_peers:
    ap_mac = max(
        sorted(eapol_peers),
        key=lambda m: (len(eapol_peers[m]), m not in aliases),
    )
    aliases[ap_mac] = LANE_WIFI_AP
    aliases.setdefault(_lane_alias_key(DHCP_SERVER_ENDPOINT), LANE_WIFI_AP)
    # Stations not already placed by their IP traffic are end devices.
    for mac in eapol_peers[ap_mac]:
      aliases.setdefault(mac, LANE_ACCESSORY)
  aliases.update(forced)
  return aliases


# -----------------------------------------------------------------------------
# Interactive HTML5 Flow Viewer Generator
# -----------------------------------------------------------------------------


# Tailwind color families accepted as FLOW_LAYERS 'color' values, mapped to
# their 500 shade (as an RGB triple, used at 20% alpha for badge fills) and
# 600 shade (badge text).
_LAYER_BADGE_PALETTE: Dict[str, Tuple[str, str]] = {
    'slate': ('100 116 139', '#475569'),
    'gray': ('107 114 128', '#4b5563'),
    'zinc': ('113 113 122', '#52525b'),
    'neutral': ('115 115 115', '#525252'),
    'stone': ('120 113 108', '#57534e'),
    'red': ('239 68 68', '#dc2626'),
    'orange': ('249 115 22', '#ea580c'),
    'amber': ('245 158 11', '#d97706'),
    'yellow': ('234 179 8', '#ca8a04'),
    'lime': ('132 204 22', '#65a30d'),
    'green': ('34 197 94', '#16a34a'),
    'emerald': ('16 185 129', '#059669'),
    'teal': ('20 184 166', '#0d9488'),
    'cyan': ('6 182 212', '#0891b2'),
    'sky': ('14 165 233', '#0284c7'),
    'blue': ('59 130 246', '#2563eb'),
    'indigo': ('99 102 241', '#4f46e5'),
    'violet': ('139 92 246', '#7c3aed'),
    'purple': ('168 85 247', '#9333ea'),
    'fuchsia': ('217 70 239', '#c026d3'),
    'pink': ('236 72 153', '#db2777'),
    'rose': ('244 63 94', '#e11d48'),
}

_SPACING = {
    '0.2': '0.05rem',
    '0.5': '0.125rem',
    '1': '0.25rem',
    '1.5': '0.375rem',
    '2': '0.5rem',
    '2.5': '0.625rem',
    '3': '0.75rem',
    '3.5': '0.875rem',
    '4': '1rem',
    '5': '1.25rem',
    '6': '1.5rem',
    '8': '2rem',
    '36': '9rem',
    '64': '16rem',
}
_AMBER_500 = '245 158 11'
_SIBLINGS = '>:not([hidden])~:not([hidden])'

# The report is a single self-contained file: it embeds captures, logs and
# decrypted session data, so it loads no third-party script or stylesheet.
# These are the utility classes its markup uses, as (class, selector suffix,
# declarations). Responsive variants live in _RESPONSIVE_UTILITY_RULES.
_UTILITY_RULES: Tuple[Tuple[str, str, str], ...] = (
    ('accent-[var(--primary)]', '', 'accent-color:var(--primary)'),
    ('antialiased', '',
     '-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale'),
    ('appearance-none', '', '-webkit-appearance:none;appearance:none'),
    ('block', '', 'display:block'),
    ('break-all', '', 'word-break:break-all'),
    ('cursor-pointer', '', 'cursor:pointer'),
    ('flex', '', 'display:flex'),
    ('inline-flex', '', 'display:inline-flex'),
    ('grid', '', 'display:grid'),
    ('grid-cols-1', '', 'grid-template-columns:repeat(1,minmax(0,1fr))'),
    ('flex-1', '', 'flex:1 1 0%'),
    ('flex-col', '', 'flex-direction:column'),
    ('flex-wrap', '', 'flex-wrap:wrap'),
    ('items-center', '', 'align-items:center'),
    ('items-end', '', 'align-items:flex-end'),
    ('justify-between', '', 'justify-content:space-between'),
    ('justify-center', '', 'justify-content:center'),
    ('overflow-x-auto', '', 'overflow-x:auto'),
    ('overflow-y-auto', '', 'overflow-y:auto'),
    ('truncate', '',
     'overflow:hidden;text-overflow:ellipsis;white-space:nowrap'),
    ('mx-auto', '', 'margin-left:auto;margin-right:auto'),
    ('min-h-screen', '', 'min-height:100vh'),
    ('min-w-[780px]', '', 'min-width:780px'),
    ('max-w-7xl', '', 'max-width:80rem'),
    ('max-w-[180px]', '', 'max-width:180px'),
    ('max-h-[520px]', '', 'max-height:520px'),
    ('h-[680px]', '', 'height:680px'),
    ('w-full', '', 'width:100%'),
    ('border', '', 'border-width:1px'),
    ('border-t', '', 'border-top-width:1px'),
    ('border-b', '', 'border-bottom-width:1px'),
    ('border-transparent', '', 'border-color:transparent'),
    ('border-[var(--border)]', '', 'border-color:var(--border)'),
    ('border-[var(--primary)]', '', 'border-color:var(--primary)'),
    ('border-amber-500/40', '', f'border-color:rgb({_AMBER_500} / 0.4)'),
    ('border-amber-500/50', '', f'border-color:rgb({_AMBER_500} / 0.5)'),
    ('divide-y', _SIBLINGS, 'border-top-width:1px;border-bottom-width:0'),
    ('divide-[var(--border)]', _SIBLINGS, 'border-color:var(--border)'),
    ('rounded', '', 'border-radius:0.25rem'),
    ('rounded-md', '', 'border-radius:0.375rem'),
    ('rounded-lg', '', 'border-radius:0.5rem'),
    ('rounded-xl', '', 'border-radius:0.75rem'),
    ('rounded-full', '', 'border-radius:9999px'),
    ('shadow-sm', '', 'box-shadow:0 1px 2px 0 rgb(0 0 0 / 0.05)'),
    ('bg-[var(--background)]', '', 'background-color:var(--background)'),
    ('bg-[var(--card)]', '', 'background-color:var(--card)'),
    ('bg-[var(--primary)]', '', 'background-color:var(--primary)'),
    ('bg-[var(--secondary)]', '', 'background-color:var(--secondary)'),
    ('bg-amber-500/10', '', f'background-color:rgb({_AMBER_500} / 0.1)'),
    ('bg-amber-500/20', '', f'background-color:rgb({_AMBER_500} / 0.2)'),
    ('text-[var(--foreground)]', '', 'color:var(--foreground)'),
    ('text-[var(--muted-foreground)]', '', 'color:var(--muted-foreground)'),
    ('text-[var(--primary)]', '', 'color:var(--primary)'),
    ('text-[var(--primary-foreground)]', '',
     'color:var(--primary-foreground)'),
    ('text-[var(--secondary-foreground)]', '',
     'color:var(--secondary-foreground)'),
    ('text-amber-700', '', 'color:#b45309'),
    ('text-amber-800', '', 'color:#92400e'),
    ('placeholder-[var(--muted-foreground)]', '::placeholder',
     'color:var(--muted-foreground)'),
    ('text-[9px]', '', 'font-size:9px'),
    ('text-[10px]', '', 'font-size:10px'),
    ('text-[11px]', '', 'font-size:11px'),
    ('text-xs', '', 'font-size:0.75rem;line-height:1rem'),
    ('text-sm', '', 'font-size:0.875rem;line-height:1.25rem'),
    ('text-xl', '', 'font-size:1.25rem;line-height:1.75rem'),
    ('text-left', '', 'text-align:left'),
    ('text-center', '', 'text-align:center'),
    ('font-mono', '',
     'font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,'
     '"Liberation Mono","Courier New",monospace'),
    ('font-medium', '', 'font-weight:500'),
    ('font-semibold', '', 'font-weight:600'),
    ('font-bold', '', 'font-weight:700'),
    ('uppercase', '', 'text-transform:uppercase'),
    ('tabular-nums', '', 'font-variant-numeric:tabular-nums'),
    ('tracking-tight', '', 'letter-spacing:-0.025em'),
    ('tracking-wider', '', 'letter-spacing:0.05em'),
    ('leading-relaxed', '', 'line-height:1.625'),
    ('transition-all', '',
     'transition-property:all;'
     'transition-timing-function:cubic-bezier(0.4,0,0.2,1);'
     'transition-duration:150ms'),
    ('transition-colors', '',
     'transition-property:color,background-color,border-color,fill,stroke;'
     'transition-timing-function:cubic-bezier(0.4,0,0.2,1);'
     'transition-duration:150ms'),
    ('transition-opacity', '',
     'transition-property:opacity;'
     'transition-timing-function:cubic-bezier(0.4,0,0.2,1);'
     'transition-duration:150ms'),
    ('duration-150', '', 'transition-duration:150ms'),
    ('hover:bg-[var(--accent)]', ':hover', 'background-color:var(--accent)'),
    ('hover:bg-[var(--secondary)]', ':hover',
     'background-color:var(--secondary)'),
    ('hover:bg-amber-500/20', ':hover',
     f'background-color:rgb({_AMBER_500} / 0.2)'),
    ('hover:text-[var(--foreground)]', ':hover', 'color:var(--foreground)'),
    ('hover:opacity-90', ':hover', 'opacity:0.9'),
    ('focus:outline-none', ':focus',
     'outline:2px solid transparent;outline-offset:2px'),
    ('focus-visible:ring-2', ':focus-visible',
     'box-shadow:0 0 0 2px var(--ring,#0284c7)'),
    ('focus-visible:ring-[var(--ring)]', ':focus-visible',
     'box-shadow:0 0 0 2px var(--ring)'),
) + tuple(
    (f'{prefix}-{step}', '', f'{prop}:{_SPACING[step]}')
    for prefix, prop, steps in (
        ('w', 'width', ('2', '4', '8')),
        ('h', 'height', ('2', '4', '8', '36')),
        ('gap', 'gap', ('1', '1.5', '2', '3', '4', '6')),
        ('p', 'padding', ('0.5', '2', '3', '4')),
        ('pb', 'padding-bottom', ('2', '4')),
        ('pr', 'padding-right', ('1',)),
        ('pt', 'padding-top', ('2',)),
        ('ml', 'margin-left', ('1.5',)),
        ('mr', 'margin-right', ('1',)),
        ('mt', 'margin-top', ('0.5', '1', '2')),
    )
    for step in steps
) + tuple(
    (f'px-{step}', '',
     f'padding-left:{_SPACING[step]};padding-right:{_SPACING[step]}')
    for step in ('1', '1.5', '2', '2.5', '3', '3.5')
) + tuple(
    (f'py-{step}', '',
     f'padding-top:{_SPACING[step]};padding-bottom:{_SPACING[step]}')
    for step in ('0.2', '0.5', '1', '1.5')
) + tuple(
    (f'space-y-{step}', _SIBLINGS, f'margin-top:{_SPACING[step]}')
    for step in ('1', '1.5', '2', '2.5', '3', '4', '6')
)

_RESPONSIVE_UTILITY_RULES: Tuple[Tuple[str, int, Tuple[str, ...]], ...] = (
    ('sm', 640, (
        'flex-row', 'items-center', 'justify-between', 'p-5', 'p-6',
        'text-2xl', 'text-sm', 'w-64',
    )),
    ('md', 768, ('flex-row', 'items-center', 'justify-between')),
    ('lg', 1024, (
        'col-span-5', 'col-span-7', 'flex-row', 'grid-cols-12',
        'items-center', 'justify-between',
    )),
)

_RESPONSIVE_DECLARATIONS = {
    'flex-row': 'flex-direction:row',
    'items-center': 'align-items:center',
    'justify-between': 'justify-content:space-between',
    'p-5': f'padding:{_SPACING["5"]}',
    'p-6': f'padding:{_SPACING["6"]}',
    'text-2xl': 'font-size:1.5rem;line-height:2rem',
    'text-sm': 'font-size:0.875rem;line-height:1.25rem',
    'w-64': f'width:{_SPACING["64"]}',
    'col-span-5': 'grid-column:span 5/span 5',
    'col-span-7': 'grid-column:span 7/span 7',
    'grid-cols-12': 'grid-template-columns:repeat(12,minmax(0,1fr))',
}

# Minimal element reset so utility classes behave as written (borders are
# opt-in, buttons are unstyled, headings inherit size).
_REPORT_BASE_CSS = (
    '*,::before,::after{box-sizing:border-box;border-width:0;'
    'border-style:solid;border-color:var(--border,#e5e7eb)}'
    'html{line-height:1.5;-webkit-text-size-adjust:100%}'
    'body{margin:0;line-height:inherit}'
    'h1,h2,h3,h4,h5,h6,p,pre{margin:0}'
    'h1,h2,h3,h4,h5,h6{font-size:inherit;font-weight:inherit}'
    'button,input,select,textarea{font-family:inherit;font-size:100%;'
    'font-weight:inherit;line-height:inherit;color:inherit;margin:0;padding:0}'
    'button,[type="button"]{background-color:transparent;'
    'background-image:none;cursor:pointer}'
    'pre,code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;'
    'font-size:1em}'
    'svg{display:block;vertical-align:middle}'
)


def _css_class_selector(name: str) -> str:
  """Returns a CSS class selector for `name`, escaping Tailwind syntax."""
  return '.' + re.sub(r'([^A-Za-z0-9_-])', r'\\\1', name)


def _utility_css() -> str:
  rules = [_REPORT_BASE_CSS]
  for name, suffix, declarations in _UTILITY_RULES:
    rules.append(f'{_css_class_selector(name)}{suffix}{{{declarations}}}')
  for variant, min_width, names in _RESPONSIVE_UTILITY_RULES:
    body = ''.join(
        f'{_css_class_selector(f"{variant}:{name}")}'
        f'{{{_RESPONSIVE_DECLARATIONS[name]}}}'
        for name in names
    )
    rules.append(f'@media (min-width:{min_width}px){{{body}}}')
  return '\n    '.join(rules)


_REPORT_UTILITY_CSS = _utility_css()


def _layer_badge_css(colors) -> str:
  """Returns badge rules for the `bg-<c>-500/20 text-<c>-600` pairs in use."""
  rules = []
  for color in sorted(set(colors) | {'slate'}):
    rgb_500, hex_600 = _LAYER_BADGE_PALETTE[color]
    rules.append(
        f'{_css_class_selector(f"bg-{color}-500/20")}'
        f'{{background-color:rgb({rgb_500} / 0.2)}}'
        f'{_css_class_selector(f"text-{color}-600")}{{color:{hex_600}}}'
    )
  return '\n    '.join(rules)


def generate_flow_html(
    events: List[FlowEvent],
    output_path: str,
    title: str = 'Cirque Cross-Layer Flow',
    layers: Optional[Dict[str, Dict[str, Any]]] = None,
    include_raw_hex: bool = False,
) -> str:
  """Generates a compact, self-contained, offline interactive HTML flow viewer.

  Layer filter pills, counts and badge colors are derived from the layers
  present in `events` plus the display metadata in DEFAULT_FLOW_LAYERS and
  `layers` (see the module docstring).

  Meets all craft invariants:
    - No external scripts or stylesheets (all CSS is inline)
    - 3-tier semantic token variables (var(--card), var(--background), etc.)
    - Compact serialized JSON with optional raw hex omission
    - Virtualized fixed-height event list with scroll preservation
    - Error-first banner, filter, and decoded-payload-first inspector
  """
  events_data = [
      _compact_event_for_html(ev, include_raw_hex=include_raw_hex)
      for ev in events
  ]
  json_events_embedded = _compact_json_for_script(events_data)

  # Calculate metrics for scorecard
  total_events = len(events)
  layer_counts: Dict[str, int] = {}
  error_count = 0
  for ev in events:
    layer_counts[ev.layer] = layer_counts.get(ev.layer, 0) + 1
    if (ev.details or {}).get('is_error'):
      error_count += 1

  layer_meta: Dict[str, Dict[str, Any]] = dict(DEFAULT_FLOW_LAYERS)
  layer_meta.update(layers or {})
  shown_layers = sorted(
      set(layer_meta) | set(layer_counts),
      key=lambda name: (layer_meta.get(name, {}).get('order', 100), name),
  )
  layer_labels = [
      layer_meta.get(name, {}).get('label', name) for name in shown_layers
  ]
  layers_sentence = ', '.join(layer_labels)
  layer_filter_buttons = ''
  overlay_toggle_pills = ''
  layer_dot_hex_map = {
      'BT': '#0284c7',
      'THREAD': '#047857',
      'WIFI': '#0e7490',
      'MATTER': '#b45309',
      'APP': '#b45309',
  }
  for name, label in zip(shown_layers, layer_labels):
    esc_name = html.escape(name)
    js_name = html.escape(json.dumps(name))
    esc_label = html.escape(label)
    cnt = layer_counts.get(name, 0)
    dot_hex = layer_dot_hex_map.get(name.upper(), '#0284c7')
    layer_filter_buttons += f"""
          <button type="button" id="filter-btn-{esc_name}"
            onclick="setLayerFilter({js_name}, event)"
            class="px-2 py-0.5 rounded-md text-xs font-medium border
              border-[var(--border)] bg-[var(--background)]
              text-[var(--foreground)] hover:bg-[var(--secondary)]
              focus-visible:ring-2 focus-visible:ring-[var(--ring)]">
            {esc_label} ({cnt})
          </button>"""
    overlay_toggle_pills += f"""
          <button type="button" id="overlay-toggle-{esc_name}"
            onclick="toggleLayerOverlay({js_name})"
            class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md
              text-xs font-medium border border-[var(--primary)]
              bg-[var(--secondary)] text-[var(--foreground)]
              hover:bg-[var(--accent)] focus-visible:ring-2
              focus-visible:ring-[var(--ring)] transition-colors">
            <span id="overlay-check-{esc_name}"
              class="font-mono text-[11px] text-[var(--primary)]">[✓]</span>
            <span class="w-2 h-2 rounded-full"
              style="background-color: {dot_hex};"></span>
            <span>{esc_label}</span>
            <span class="tabular-nums text-[var(--muted-foreground)]">
              ({cnt})
            </span>
          </button>"""
  decrypted_wire_count = sum(
      1
      for ev in events
      if (ev.details or {}).get('decrypted')
      or (
          ev.layer == 'MATTER'
          and (ev.details or {}).get('evidence') in ('wire', 'host_hci')
      )
  )
  if decrypted_wire_count > 0:
    layer_filter_buttons += f"""
          <button type="button" id="filter-btn-DECRYPTED_WIRE"
            onclick="setLayerFilter('DECRYPTED_WIRE', event)"
            class="decr-filter-pill focus-visible:ring-2 focus-visible:ring-[var(--ring)]">
            Decrypted Wire ({decrypted_wire_count})
          </button>"""
  err_btn_cls = (
      'err-filter-pill' if error_count > 0 else
      'px-2 py-0.5 rounded-md text-xs font-medium border '
      'border-[var(--border)] bg-[var(--background)] '
      'text-[var(--muted-foreground)] hover:bg-[var(--secondary)] '
      'focus-visible:ring-2 focus-visible:ring-[var(--ring)]'
  )
  layer_filter_buttons += f"""
          <button type="button" id="filter-btn-ERRORS"
            onclick="setLayerFilter('ERRORS', event)"
            class="{err_btn_cls}">
            Errors ({error_count})
          </button>"""

  error_banner_html = ''
  if error_count > 0:
    error_banner_html = f"""
    <div id="error-summary-banner" class="error-banner">
      <div class="flex items-center gap-2">
        <span class="err-badge">ERROR</span>
        <span class="text-xs font-semibold">{error_count} error event(s) detected in capture</span>
      </div>
      <div class="flex items-center gap-2">
        <button type="button" id="btn-jump-first-error"
          onclick="jumpToFirstError()"
          class="err-jump-btn focus-visible:ring-2 focus-visible:ring-[var(--ring)]">
          Jump to first error
        </button>
        <button type="button"
          onclick="setLayerFilter('ERRORS', event)"
          class="err-jump-btn focus-visible:ring-2 focus-visible:ring-[var(--ring)]">
          Filter errors
        </button>
      </div>
    </div>"""

  layer_colors = {}
  for name in shown_layers:
    color = str(layer_meta.get(name, {}).get('color', 'slate'))
    layer_colors[name] = color if color in _LAYER_BADGE_PALETTE else 'slate'
  json_layer_colors = _json_for_script(layer_colors)
  layer_badge_css = _layer_badge_css(layer_colors.values())

  initial_index = default_sequence_focus_index(events)
  # Aliases are keyed by the exact (lower-cased) endpoint strings of the
  # events so the browser needs no address normalization.
  lane_aliases = infer_lane_aliases(events)
  js_lane_aliases: Dict[str, int] = {}
  for ev in events:
    for endpoint in (ev.src, ev.dst):
      lane = lane_aliases.get(_lane_alias_key(endpoint))
      if lane is not None:
        js_lane_aliases[str(endpoint).lower()] = lane
  json_lane_aliases = _json_for_script(js_lane_aliases)
  stage_first_index: Dict[str, int] = {}
  for idx, ev in enumerate(events):
    stage_first_index.setdefault(ev.stage or 'PROTOCOL_FLOW', idx)
  stage_options = ''.join(
      f'\n              <option value="{idx}">{html.escape(stage)}'
      f' (#{idx + 1})</option>'
      for stage, idx in stage_first_index.items()
  )

  duration_sec = 0.0
  valid_ts = [ev.timestamp for ev in events if ev.timestamp is not None]
  if len(valid_ts) >= 2:
    duration_sec = max(0.0, valid_ts[-1] - valid_ts[0])

  html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{html.escape(title)}</title>
  <style>
    {_REPORT_UTILITY_CSS}
    {layer_badge_css}
    /* Fallback tokens on body so SVG fills never resolve to #000000 */
    body {{
      --background: #f8fafc;
      --foreground: #0f172a;
      --card: #ffffff;
      --card-foreground: #0f172a;
      --secondary: #f1f5f9;
      --secondary-foreground: #0f172a;
      --muted: #f1f5f9;
      --muted-foreground: #475569;
      --accent: #e2e8f0;
      --accent-foreground: #0f172a;
      --border: #cbd5e1;
      --primary: #0284c7;
      --primary-foreground: #ffffff;
      --ring: #0284c7;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto,
        Helvetica, Arial, sans-serif;
    }}
    .seq-participant-box {{
      fill: var(--card, #ffffff);
      stroke: var(--border, #cbd5e1);
    }}
    .seq-participant-text {{
      fill: var(--foreground, #0f172a);
    }}
    .seq-stage-box {{
      fill: var(--secondary, #f1f5f9);
      stroke: var(--border, #cbd5e1);
    }}
    .seq-stage-text {{
      fill: var(--foreground, #1e293b);
    }}
    .seq-pill-bg {{
      fill: var(--card, #ffffff);
      stroke: var(--border, #cbd5e1);
    }}
    .seq-row-bg {{
      fill: transparent;
    }}
    .seq-row-selected {{
      fill: var(--secondary, #e0f2fe);
      stroke: var(--primary, #0284c7);
    }}
    .seq-msg-text {{
      fill: var(--foreground, #0f172a);
    }}
    .seq-ts-text {{
      fill: var(--muted-foreground, #475569);
    }}
    .loading-banner {{
      padding: 6px 12px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--secondary);
      color: var(--foreground);
      font-size: 12px;
      font-weight: 500;
    }}
    .error-banner {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 6px 12px;
      border-radius: 8px;
      border: 1px solid rgba(220, 38, 38, 0.45);
      background: rgba(239, 68, 68, 0.08);
      color: #991b1b;
    }}
    .err-badge {{
      display: inline-block;
      padding: 1px 5px;
      border-radius: 4px;
      font-size: 10px;
      font-weight: 700;
      background: rgba(220, 38, 38, 0.16);
      color: #b91c1c;
      border: 1px solid rgba(220, 38, 38, 0.4);
      white-space: nowrap;
    }}
    .ok-badge {{
      display: inline-block;
      padding: 1px 5px;
      border-radius: 4px;
      font-size: 10px;
      font-weight: 600;
      background: rgba(16, 185, 129, 0.14);
      color: #047857;
      border: 1px solid rgba(16, 185, 129, 0.35);
      white-space: nowrap;
    }}
    .err-filter-pill {{
      padding: 2px 8px;
      border-radius: 6px;
      font-size: 12px;
      font-weight: 600;
      border: 1px solid rgba(220, 38, 38, 0.5);
      background: rgba(239, 68, 68, 0.1);
      color: #991b1b;
    }}
    .err-filter-pill:hover {{
      background: rgba(239, 68, 68, 0.2);
    }}
    .err-filter-pill-active {{
      padding: 2px 8px;
      border-radius: 6px;
      font-size: 12px;
      font-weight: 600;
      border: 1px solid #dc2626;
      background: #dc2626;
      color: #ffffff;
    }}
    .decr-filter-pill {{
      padding: 2px 8px;
      border-radius: 6px;
      font-size: 12px;
      font-weight: 600;
      border: 1px solid rgba(245, 158, 11, 0.5);
      background: rgba(245, 158, 11, 0.1);
      color: #92400e;
    }}
    .decr-filter-pill:hover {{
      background: rgba(245, 158, 11, 0.2);
    }}
    .decr-filter-pill-active {{
      padding: 2px 8px;
      border-radius: 6px;
      font-size: 12px;
      font-weight: 600;
      border: 1px solid #d97706;
      background: #d97706;
      color: #ffffff;
    }}
    .err-jump-btn {{
      padding: 2px 8px;
      border-radius: 6px;
      font-size: 11px;
      font-weight: 600;
      border: 1px solid rgba(220, 38, 38, 0.5);
      background: var(--card, #ffffff);
      color: #991b1b;
    }}
    .err-jump-btn:hover {{
      background: rgba(239, 68, 68, 0.12);
    }}
    .overlay-details {{
      border: 1px solid var(--border);
      border-radius: 8px;
      background: var(--background);
      padding: 4px 10px;
    }}
    .overlay-details summary {{
      cursor: pointer;
      font-size: 11px;
      font-weight: 600;
      color: var(--muted-foreground);
      user-select: none;
      padding: 2px 0;
    }}
    .vlist-viewport {{
      position: relative;
      flex: 1 1 0%;
      overflow-y: auto;
      overflow-x: hidden;
    }}
    .vlist-spacer {{
      position: relative;
      width: 100%;
    }}
    .vrow {{
      position: absolute;
      left: 0;
      right: 0;
      height: 30px;
      display: flex;
      align-items: center;
      gap: 6px;
      padding: 0 8px;
      border-bottom: 1px solid var(--border);
      border-left: 3px solid transparent;
      cursor: pointer;
      font-size: 11px;
      white-space: nowrap;
      overflow: hidden;
      color: var(--foreground);
      background: var(--card);
    }}
    .vrow:hover {{
      background: var(--secondary);
    }}
    .vrow-selected {{
      background: var(--secondary, #e0f2fe);
      border-left-color: var(--primary);
      font-weight: 600;
    }}
    .vrow-error {{
      background: rgba(239, 68, 68, 0.06);
      border-left-color: #dc2626;
    }}
    .vrow-error.vrow-selected {{
      background: rgba(239, 68, 68, 0.14);
      border-left-color: #b91c1c;
    }}
    .vrow-ts {{
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 10px;
      color: var(--muted-foreground);
      font-variant-numeric: tabular-nums;
      flex-shrink: 0;
      width: 54px;
    }}
    .vrow-title {{
      flex: 1 1 auto;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      color: var(--foreground);
    }}
    .vrow-dec {{
      color: var(--muted-foreground);
      font-weight: 400;
      margin-left: 4px;
    }}
    .vrow-route {{
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 10px;
      color: var(--muted-foreground);
      max-width: 145px;
      overflow: hidden;
      text-overflow: ellipsis;
      flex-shrink: 0;
    }}
    .vrow-sub {{
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 9px;
      color: var(--muted-foreground);
      flex-shrink: 0;
    }}
    .insp-section {{
      border: 1px solid var(--border);
      border-radius: 8px;
      background: var(--background);
      padding: 6px 10px;
    }}
    .insp-section > summary {{
      cursor: pointer;
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted-foreground);
      user-select: none;
    }}
    .insp-body {{
      margin-top: 8px;
    }}
    .insp-pre {{
      padding: 8px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--card);
      font-size: 11px;
      line-height: 1.45;
      overflow-x: auto;
      color: var(--foreground);
      max-height: 240px;
      white-space: pre-wrap;
      word-break: break-word;
    }}
    .insp-summary-box {{
      padding: 6px 8px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--card);
      font-size: 12px;
      font-weight: 600;
      color: var(--foreground);
      margin-bottom: 6px;
    }}
    .ex-bar {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 4px;
      margin-bottom: 6px;
    }}
    .ex-chip {{
      padding: 2px 7px;
      border-radius: 5px;
      font-size: 10px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      border: 1px solid var(--border);
      background: var(--card);
      color: var(--foreground);
    }}
    .ex-chip:hover {{
      background: var(--secondary);
    }}
    .ex-chip-active {{
      border-color: var(--primary);
      background: var(--primary);
      color: var(--primary-foreground);
      font-weight: 600;
    }}
    .ex-chip-err {{
      border-color: rgba(220, 38, 38, 0.55);
      color: #b91c1c;
    }}
    .tlv-details {{
      margin-top: 6px;
      font-size: 11px;
    }}
    .tlv-details summary {{
      cursor: pointer;
      color: var(--muted-foreground);
      font-weight: 500;
    }}
  </style>
</head>
<body class="bg-[var(--background)] text-[var(--foreground)] min-h-screen p-3 antialiased">
  <div class="max-w-7xl mx-auto space-y-3">

    <div id="boot-loading" class="loading-banner">Loading events...</div>

    <!-- Compact Top Header -->
    <header class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 pb-2 border-b border-[var(--border)]">
      <div class="flex items-center gap-2">
        <span class="inline-flex items-center justify-center w-8 h-8 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] text-xs font-semibold">
          CL
        </span>
        <div>
          <h1 class="text-sm sm:text-sm font-semibold tracking-tight text-[var(--foreground)]">
            {html.escape(title)}
          </h1>
          <p class="text-[11px] text-[var(--muted-foreground)]">
            Cross-Layer Protocol Dissection: {html.escape(layers_sentence)}
          </p>
        </div>
      </div>

      <div class="flex flex-wrap items-center gap-2 text-xs">
        <div class="px-2 py-0.5 rounded bg-[var(--card)] border border-[var(--border)]">
          <span class="text-[var(--muted-foreground)]">Frames:</span>
          <span class="ml-1.5 font-medium tabular-nums text-[var(--foreground)]">{total_events}</span>
        </div>
        <div class="px-2 py-0.5 rounded bg-[var(--card)] border border-[var(--border)]">
          <span class="text-[var(--muted-foreground)]">Duration:</span>
          <span class="ml-1.5 font-medium tabular-nums text-[var(--foreground)]">{duration_sec:.2f}s</span>
        </div>
      </div>
    </header>
    {error_banner_html}

    <!-- Compact Filter, Search & Frame Navigation Bar -->
    <div class="bg-[var(--card)] border border-[var(--border)] rounded-lg p-3 shadow-sm space-y-2">
      <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
        <div class="flex flex-wrap items-center gap-1" id="layer-filter-buttons">
          <button type="button" id="filter-btn-ALL"
            onclick="setLayerFilter('ALL', event)"
            class="px-2 py-0.5 rounded-md text-xs font-medium border border-[var(--primary)] bg-[var(--primary)] text-[var(--primary-foreground)] focus-visible:ring-2 focus-visible:ring-[var(--ring)]">
            All Layers ({total_events})
          </button>{layer_filter_buttons}
        </div>

        <div class="flex items-center gap-2">
          <input type="text" id="search-input" placeholder="Filter title, src, dst, decoded..."
            oninput="onSearchInput(this.value)"
            class="w-full sm:w-64 px-2.5 py-0.5 rounded-md bg-[var(--background)] border border-[var(--border)] text-xs text-[var(--foreground)] placeholder-[var(--muted-foreground)] focus-visible:ring-2 focus-visible:ring-[var(--ring)] focus:outline-none">
          <button type="button" id="btn-step-back" onclick="stepFlow(-1)"
            class="inline-flex items-center px-2 py-0.5 rounded bg-[var(--secondary)] text-[var(--secondary-foreground)] hover:bg-[var(--accent)] text-xs border border-[var(--border)] focus-visible:ring-2 focus-visible:ring-[var(--ring)] transition-colors"
            title="Previous Frame (ArrowUp)">◀</button>
          <button type="button" id="btn-step-forward" onclick="stepFlow(1)"
            class="inline-flex items-center px-2 py-0.5 rounded bg-[var(--secondary)] text-[var(--secondary-foreground)] hover:bg-[var(--accent)] text-xs border border-[var(--border)] focus-visible:ring-2 focus-visible:ring-[var(--ring)] transition-colors"
            title="Next Frame (ArrowDown)">▶</button>
          <div class="px-2 py-0.5 rounded bg-[var(--background)] border border-[var(--border)] text-xs">
            <span id="label-current-idx" class="font-medium tabular-nums text-[var(--foreground)]">0</span>
            <span class="text-[var(--muted-foreground)]">/</span>
            <span id="label-total-idx" class="tabular-nums text-[var(--muted-foreground)]">{total_events}</span>
          </div>
        </div>
      </div>

      <!-- Compact Scrub Timeline + Evidence Legend -->
      <div class="flex flex-col md:flex-row md:items-center md:justify-between gap-2 pt-2 border-t border-[var(--border)]">
        <div class="flex items-center gap-2 flex-1">
          <span id="time-elapsed" class="text-[11px] tabular-nums text-[var(--muted-foreground)]">0.00s</span>
          <input type="range" id="timeline-slider" min="0" max="{max(0, total_events - 1)}" value="0"
            oninput="onScrubInput(this.value)"
            class="w-full h-2 rounded-lg appearance-none cursor-pointer bg-[var(--secondary)] accent-[var(--primary)] focus-visible:ring-2 focus-visible:ring-[var(--ring)]">
          <span id="time-total" class="text-[11px] tabular-nums text-[var(--muted-foreground)]">{duration_sec:.2f}s</span>
        </div>

        <div class="flex flex-wrap items-center gap-3 text-[11px]">
          <div class="flex items-center gap-1"><svg width="18" height="6"><line x1="0" y1="3" x2="18" y2="3" stroke="currentColor" stroke-width="2"/></svg> <span class="text-[var(--muted-foreground)] font-medium">Over-the-Air (Wire)</span></div>
          <div class="flex items-center gap-1"><svg width="18" height="6"><line x1="0" y1="3" x2="18" y2="3" stroke="currentColor" stroke-width="2" stroke-dasharray="6 3"/></svg> <span class="text-[var(--muted-foreground)] font-medium">Host HCI (Host-Controller)</span></div>
          <div class="flex items-center gap-1"><svg width="18" height="6"><line x1="0" y1="3" x2="18" y2="3" stroke="currentColor" stroke-width="2" stroke-dasharray="2 2"/></svg> <span class="text-[var(--muted-foreground)] font-medium">Device Log</span></div>
          <div class="flex items-center gap-1"><svg width="18" height="6"><line x1="0" y1="3" x2="18" y2="3" stroke="currentColor" stroke-width="2" stroke-dasharray="4 2 1 2" opacity="0.8"/></svg> <span class="text-[var(--muted-foreground)] font-medium">Relay/Proxy</span></div>
          <div class="flex items-center gap-1"><svg width="18" height="6"><line x1="0" y1="3" x2="18" y2="3" stroke="currentColor" stroke-width="2" stroke-dasharray="8 8" opacity="0.6"/></svg> <span class="text-[var(--muted-foreground)] font-medium">Controller Intent</span></div>
        </div>
      </div>
    </div>

    <!-- Compact Multi-Node & Multi-Layer Swimlane Sequence Diagram -->
    <div class="bg-[var(--card)] border border-[var(--border)] rounded-lg p-3 shadow-sm space-y-2">
      <div class="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-2">
        <div class="flex flex-wrap items-center gap-2">
          <h2 class="text-xs font-semibold tracking-tight text-[var(--foreground)]">
            Cross-Layer Swimlane Sequence
          </h2>
          <span id="active-overlay-summary"
            class="px-2 py-0.5 rounded-md text-[11px] font-medium
              tabular-nums bg-[var(--secondary)] text-[var(--foreground)]
              border border-[var(--border)]">
            Active Diagram Layers: ALL ({total_events} frames)
          </span>
        </div>

        <div class="flex flex-wrap items-center gap-2">
          <label for="stage-jump-select"
            class="text-xs text-[var(--muted-foreground)]">
            Stage:
          </label>
          <select id="stage-jump-select" onchange="jumpToStage(this.value)"
            class="px-2 py-0.5 rounded-md bg-[var(--background)] border
              border-[var(--border)] text-xs text-[var(--foreground)]
              focus-visible:ring-2 focus-visible:ring-[var(--ring)]">
            <option value="">Jump to stage</option>{stage_options}
          </select>
          <div class="inline-flex items-center rounded-md border
            border-[var(--border)] bg-[var(--background)] p-0.5">
            <button type="button" id="btn-seq-mode-canonical"
              onclick="setSeqMode('CANONICAL')"
              class="px-2 py-0.5 rounded-md text-xs font-medium
                bg-[var(--primary)] text-[var(--primary-foreground)]
                focus-visible:ring-2 focus-visible:ring-[var(--ring)]
                transition-colors">
              Role Lane
            </button>
            <button type="button" id="btn-seq-mode-dynamic"
              onclick="setSeqMode('DYNAMIC')"
              class="px-2 py-0.5 rounded-md text-xs font-medium
                text-[var(--muted-foreground)] hover:text-[var(--foreground)]
                focus-visible:ring-2 focus-visible:ring-[var(--ring)]
                transition-colors">
              Dynamic Node
            </button>
          </div>

          <div class="inline-flex items-center rounded-md border
            border-[var(--border)] bg-[var(--background)] p-0.5">
            <button type="button" id="btn-seq-scope-window"
              onclick="setSeqScope('WINDOW')"
              class="px-2 py-0.5 rounded-md text-xs font-medium
                bg-[var(--primary)] text-[var(--primary-foreground)]
                focus-visible:ring-2 focus-visible:ring-[var(--ring)]
                transition-colors">
              Windowed (150)
            </button>
            <button type="button" id="btn-seq-scope-all"
              onclick="setSeqScope('ALL')"
              class="px-2 py-0.5 rounded-md text-xs font-medium
                text-[var(--muted-foreground)] hover:text-[var(--foreground)]
                focus-visible:ring-2 focus-visible:ring-[var(--ring)]
                transition-colors">
              All Filtered
            </button>
          </div>
        </div>
      </div>

      <!-- Collapsible Quick Layer Presets & Overlay Toggles -->
      <details class="overlay-details">
        <summary>Quick Layer Presets &amp; Overlay Toggles</summary>
        <div class="mt-2 space-y-2">
          <div class="flex flex-wrap items-center gap-1.5">
            <button type="button" id="btn-preset-all"
              onclick="setLayerPreset('ALL')"
              class="px-2 py-0.5 rounded-md text-xs font-medium border
                border-[var(--primary)] bg-[var(--primary)]
                text-[var(--primary-foreground)] focus-visible:ring-2
                focus-visible:ring-[var(--ring)] transition-colors">
              Overlay All Layers
            </button>
            <button type="button" id="btn-preset-matter"
              onclick="setLayerPreset(['MATTER'])"
              class="px-2 py-0.5 rounded-md text-xs font-medium border
                border-[var(--border)] bg-[var(--secondary)]
                text-[var(--foreground)] hover:bg-[var(--accent)]
                focus-visible:ring-2 focus-visible:ring-[var(--ring)]
                transition-colors">
              Matter Only
            </button>
            <button type="button" id="btn-preset-thread"
              onclick="setLayerPreset(['THREAD'])"
              class="px-2 py-0.5 rounded-md text-xs font-medium border
                border-[var(--border)] bg-[var(--secondary)]
                text-[var(--foreground)] hover:bg-[var(--accent)]
                focus-visible:ring-2 focus-visible:ring-[var(--ring)]
                transition-colors">
              Thread Only
            </button>
            <button type="button" id="btn-preset-bt"
              onclick="setLayerPreset(['BT'])"
              class="px-2 py-0.5 rounded-md text-xs font-medium border
                border-[var(--border)] bg-[var(--secondary)]
                text-[var(--foreground)] hover:bg-[var(--accent)]
                focus-visible:ring-2 focus-visible:ring-[var(--ring)]
                transition-colors">
              Bluetooth Only
            </button>
            <button type="button" id="btn-preset-wifi"
              onclick="setLayerPreset(['WIFI'])"
              class="px-2 py-0.5 rounded-md text-xs font-medium border
                border-[var(--border)] bg-[var(--secondary)]
                text-[var(--foreground)] hover:bg-[var(--accent)]
                focus-visible:ring-2 focus-visible:ring-[var(--ring)]
                transition-colors">
              Wi-Fi / mDNS Only
            </button>
            <button type="button" id="btn-preset-ble-matter"
              onclick="setLayerPreset(['BT', 'MATTER'])"
              class="px-2 py-0.5 rounded-md text-xs font-medium border
                border-[var(--border)] bg-[var(--secondary)]
                text-[var(--foreground)] hover:bg-[var(--accent)]
                focus-visible:ring-2 focus-visible:ring-[var(--ring)]
                transition-colors">
              BLE + Matter
            </button>
            <button type="button" id="btn-preset-thread-matter"
              onclick="setLayerPreset(['THREAD', 'MATTER'])"
              class="px-2 py-0.5 rounded-md text-xs font-medium border
                border-[var(--border)] bg-[var(--secondary)]
                text-[var(--foreground)] hover:bg-[var(--accent)]
                focus-visible:ring-2 focus-visible:ring-[var(--ring)]
                transition-colors">
              Thread + Matter
            </button>
          </div>
          <div class="flex flex-wrap items-center gap-1.5 pt-2 border-t
            border-[var(--border)]" id="overlay-toggle-bar">
            <span class="text-[11px] font-semibold uppercase tracking-wider
              text-[var(--muted-foreground)] mr-1">
              Overlays:
            </span>{overlay_toggle_pills}
          </div>
        </div>
      </details>

      <!-- Compact Active Frame Strip -->
      <div id="swimlane-active-card" class="px-3 py-1.5 rounded-md bg-[var(--background)] border border-[var(--border)] flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
        <div class="flex flex-wrap items-center gap-2">
          <span id="active-badge-layer" class="px-1.5 py-0.5 rounded text-[10px] font-semibold bg-[var(--primary)] text-[var(--primary-foreground)]">
            LAYER
          </span>
          <span id="active-badge-stage" class="text-[11px] text-[var(--muted-foreground)] font-mono">
            STAGE
          </span>
          <span id="active-title" class="text-xs font-semibold text-[var(--foreground)]">
            Select a frame to inspect
          </span>
          <span id="active-summary" class="text-[11px] text-[var(--muted-foreground)]"></span>
        </div>

        <div class="flex items-center gap-2 text-[11px] font-mono">
          <span id="active-src" class="px-1.5 py-0.5 rounded bg-[var(--secondary)] text-[var(--foreground)]">Host</span>
          <span>➔</span>
          <span id="active-dst" class="px-1.5 py-0.5 rounded bg-[var(--secondary)] text-[var(--foreground)]">Device</span>
          <span id="active-timestamp" class="text-[var(--muted-foreground)] tabular-nums">0.000s</span>
        </div>
      </div>

      <!-- Interactive Multi-Node SVG Sequence / Ladder Diagram -->
      <div id="sequence-diagram-container"
        class="max-h-[520px] overflow-y-auto overflow-x-auto rounded-lg
          border border-[var(--border)] bg-[var(--background)] p-2">
        <svg id="sequence-diagram-svg" class="w-full min-w-[780px]"
          viewBox="0 0 960 220" height="220" style="height: 220px;"
          preserveAspectRatio="xMinYMin meet"
          role="img" aria-label="Cross-Layer Message Flow Sequence Diagram">
          <defs>
            <marker id="arrowhead" viewBox="0 0 10 10" refX="8" refY="5"
              markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 8 5 L 0 9 z" fill="#0284c7"
                style="fill: var(--primary, #0284c7);" />
            </marker>
            <marker id="seq-arrow-BT" viewBox="0 0 10 10" refX="8" refY="5"
              markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 8 5 L 0 9 z" fill="#0284c7" />
            </marker>
            <marker id="seq-arrow-THREAD" viewBox="0 0 10 10" refX="8" refY="5"
              markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 8 5 L 0 9 z" fill="#047857" />
            </marker>
            <marker id="seq-arrow-WIFI" viewBox="0 0 10 10" refX="8" refY="5"
              markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 8 5 L 0 9 z" fill="#0e7490" />
            </marker>
            <marker id="seq-arrow-MATTER" viewBox="0 0 10 10" refX="8" refY="5"
              markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 8 5 L 0 9 z" fill="#b45309" />
            </marker>
            <marker id="seq-arrow-APP" viewBox="0 0 10 10" refX="8" refY="5"
              markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 8 5 L 0 9 z" fill="#b45309" />
            </marker>
            <marker id="seq-arrow-DEFAULT" viewBox="0 0 10 10" refX="8" refY="5"
              markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 8 5 L 0 9 z" fill="#0284c7"
                style="fill: var(--primary, #0284c7);" />
            </marker>
            <marker id="seq-arrow-ACTIVE" viewBox="0 0 10 10" refX="8" refY="5"
              markerWidth="7" markerHeight="7" orient="auto-start-reverse">
              <path d="M 0 0.5 L 9 5 L 0 9.5 z" fill="#0284c7"
                style="fill: var(--primary, #0284c7);" />
            </marker>
          </defs>
          <g class="participant-lifeline-group">
            <line class="participant-lifeline" x1="185" y1="42" x2="185"
              y2="200" stroke="#cbd5e1"
              style="stroke: var(--border, #cbd5e1);" stroke-width="1.5"
              stroke-dasharray="4 4" />
            <line class="participant-lifeline" x1="408" y1="42" x2="408"
              y2="200" stroke="#cbd5e1"
              style="stroke: var(--border, #cbd5e1);" stroke-width="1.5"
              stroke-dasharray="4 4" />
            <line class="participant-lifeline" x1="632" y1="42" x2="632"
              y2="200" stroke="#cbd5e1"
              style="stroke: var(--border, #cbd5e1);" stroke-width="1.5"
              stroke-dasharray="4 4" />
            <line class="participant-lifeline" x1="845" y1="42" x2="845"
              y2="200" stroke="#cbd5e1"
              style="stroke: var(--border, #cbd5e1);" stroke-width="1.5"
              stroke-dasharray="4 4" />
          </g>
          <g class="stage-divider">
            <rect class="seq-stage-box" x="108" y="54" width="836" height="20"
              rx="4" fill="#f1f5f9" stroke="#cbd5e1"
              style="fill: var(--secondary, #f1f5f9);
                stroke: var(--border, #cbd5e1);"
              stroke-width="1" />
            <text class="seq-stage-text" x="526" y="68" text-anchor="middle"
              font-size="10" font-weight="600" font-family="monospace"
              fill="#1e293b" style="fill: var(--foreground, #1e293b);">
              INITIALIZING_SEQUENCE_LADDER
            </text>
          </g>
          <g class="message-arrow-group cursor-pointer"
            onclick="selectFrame(0)">
            <line x1="185" y1="110" x2="845" y2="110" stroke="#0284c7"
              style="stroke: var(--primary, #0284c7);"
              stroke-width="2" marker-end="url(#arrowhead)" />
          </g>
        </svg>
      </div>
    </div>

    <!-- Main 2-Column Section: Virtualized Event List (Left) + Error-First Inspector (Right) -->
    <div class="grid grid-cols-1 lg:grid-cols-12 gap-3">

      <!-- Left Column: Virtualized Dense Single-Line Event List (5 cols) -->
      <div class="lg:col-span-5 bg-[var(--card)] border border-[var(--border)] rounded-lg p-3 shadow-sm space-y-2 flex flex-col h-[680px]">
        <div class="flex items-center justify-between pb-2 border-b border-[var(--border)]">
          <h3 class="text-xs font-semibold tracking-tight text-[var(--foreground)]">
            Timeline Messages
          </h3>
          <span id="event-list-counter" class="text-[11px] tabular-nums text-[var(--muted-foreground)]">
            Showing {total_events} frames
          </span>
        </div>

        <div class="vlist-viewport" id="events-container">
          <div class="vlist-spacer" id="events-spacer"></div>
        </div>
      </div>

      <!-- Right Column: Error-First Collapsible Deep Inspector (7 cols) -->
      <div class="lg:col-span-7 bg-[var(--card)] border border-[var(--border)] rounded-lg p-3 shadow-sm space-y-2 flex flex-col h-[680px]">
        <div class="flex items-center justify-between pb-2 border-b border-[var(--border)]">
          <h3 class="text-xs font-semibold tracking-tight text-[var(--foreground)]">
            Deep Inspector
          </h3>
          <span id="inspector-status" class="text-[11px] text-[var(--muted-foreground)]">
            Frame Details
          </span>
        </div>

        <div class="flex-1 overflow-y-auto space-y-2 pr-1">
          <!-- Section 1 (Open by default): Decoded Payload & Exchange -->
          <details open class="insp-section">
            <summary>1. Decoded Payload &amp; Exchange</summary>
            <div class="insp-body">
              <div id="inspector-exchange-peers" class="ex-bar"></div>
              <div id="inspector-error-badge" style="margin-bottom: 4px;"></div>
              <div id="inspector-decoded-body" class="text-xs text-[var(--muted-foreground)]">
                Select a frame from the timeline
              </div>
            </div>
          </details>

          <!-- Section 2 (Collapsed by default): Protocol Fields & Metadata -->
          <details class="insp-section">
            <summary>2. Protocol Fields &amp; Metadata</summary>
            <div class="insp-body overflow-x-auto rounded-lg border border-[var(--border)] bg-[var(--card)]">
              <table class="w-full text-left text-xs">
                <thead class="border-b border-[var(--border)] text-[var(--muted-foreground)] bg-[var(--secondary)]">
                  <tr>
                    <th class="p-2 font-medium">Field</th>
                    <th class="p-2 font-medium">Decoded Value</th>
                  </tr>
                </thead>
                <tbody id="inspector-fields-table" class="divide-y divide-[var(--border)] font-mono">
                  <tr>
                    <td class="p-2 text-[var(--muted-foreground)]">Status</td>
                    <td class="p-2 text-[var(--muted-foreground)]">Select a frame from the timeline</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </details>

          <!-- Section 3 (Collapsed by default): Encapsulation Stack -->
          <details class="insp-section">
            <summary>3. Encapsulation Stack</summary>
            <div id="inspector-encapsulation" class="insp-body flex flex-wrap items-center gap-1.5 p-2 rounded-lg bg-[var(--card)] border border-[var(--border)] text-xs font-mono">
              <span class="text-[var(--muted-foreground)]">No frame selected</span>
            </div>
          </details>

          <!-- Section 4 (Collapsed by default): Raw Payload Hex -->
          <details class="insp-section">
            <summary>4. Raw Payload Hex</summary>
            <pre id="inspector-hex-dump" class="insp-body insp-pre font-mono">0000   (empty payload)</pre>
          </details>
        </div>
      </div>
    </div>
  </div>

  <!-- Compact Offline Flow Viewer Runtime -->
  <script>
    const ALL_EVENTS = {json_events_embedded};
    const LAYER_COLORS = {json_layer_colors};
    // Endpoint (lower-cased) -> canonical lane index, inferred in Python.
    const LANE_ALIASES = {json_lane_aliases};
    // The diagram opens on the first PASE/CASE frame instead of frame 0.
    const INITIAL_INDEX = {initial_index};
    const ALL_LAYER_NAMES = Array.from(
      new Set([
        ...Object.keys(LAYER_COLORS),
        ...ALL_EVENTS.map(ev => ev.layer).filter(Boolean),
      ])
    );
    const EXCHANGE_INDEX = Object.create(null);
    let FIRST_ERROR_INDEX = -1;
    let BASE_TS = 0;

    // Badge classes are built at runtime; their rules are emitted inline.
    function layerBadgeClass(layer) {{
      const color = Object.prototype.hasOwnProperty.call(LAYER_COLORS, layer)
        ? LAYER_COLORS[layer]
        : 'slate';
      return `bg-${{color}}-500/20 text-${{color}}-600`;
    }}

    const ROW_H = 30;
    let currentIndex = 0;
    let activeFilter = 'ALL';
    let activeLayers = new Set(ALL_LAYER_NAMES);
    let searchQuery = '';
    let seqMode = 'CANONICAL';
    let seqScope = (ALL_EVENTS.length > 1000) ? 'WINDOW' : 'ALL';
    let filteredIndices = [];
    let filteredPosByIdx = new Map();
    let lastRenderedRange = [-1, -1];
    let scrollRafPending = false;

    const CANONICAL_LANES = [
      'Controller / Mobile',
      'Virtual Radio / Medium',
      'Border Router / Gateway',
      'Accessory / End Device',
      'Wi-Fi AP',
    ];
    const SEQ_BTN_ACTIVE = [
      'px-2 py-0.5 rounded-md text-xs font-medium',
      'bg-[var(--primary)] text-[var(--primary-foreground)]',
      'focus-visible:ring-2 focus-visible:ring-[var(--ring)]',
      'transition-colors',
    ].join(' ');
    const SEQ_BTN_IDLE = [
      'px-2 py-0.5 rounded-md text-xs font-medium',
      'text-[var(--muted-foreground)] hover:text-[var(--foreground)]',
      'focus-visible:ring-2 focus-visible:ring-[var(--ring)]',
      'transition-colors',
    ].join(' ');
    const PRESET_BTN_ACTIVE = [
      'px-2 py-0.5 rounded-md text-xs font-medium border',
      'border-[var(--primary)] bg-[var(--primary)]',
      'text-[var(--primary-foreground)]',
      'focus-visible:ring-2 focus-visible:ring-[var(--ring)]',
      'transition-colors',
    ].join(' ');
    const PRESET_BTN_IDLE = [
      'px-2 py-0.5 rounded-md text-xs font-medium border',
      'border-[var(--border)] bg-[var(--secondary)]',
      'text-[var(--foreground)] hover:bg-[var(--accent)]',
      'focus-visible:ring-2 focus-visible:ring-[var(--ring)]',
      'transition-colors',
    ].join(' ');
    const TOP_FILTER_ACTIVE = [
      'px-2 py-0.5 rounded-md text-xs font-medium border',
      'border-[var(--primary)] bg-[var(--primary)]',
      'text-[var(--primary-foreground)]',
      'focus-visible:ring-2 focus-visible:ring-[var(--ring)]',
    ].join(' ');
    const TOP_FILTER_IDLE = [
      'px-2 py-0.5 rounded-md text-xs font-medium border',
      'border-[var(--border)] bg-[var(--background)]',
      'text-[var(--foreground)] hover:bg-[var(--secondary)]',
      'focus-visible:ring-2 focus-visible:ring-[var(--ring)]',
    ].join(' ');
    const OVERLAY_PILL_ON = [
      'inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md',
      'text-xs font-medium border border-[var(--primary)]',
      'bg-[var(--secondary)] text-[var(--foreground)]',
      'hover:bg-[var(--accent)] focus-visible:ring-2',
      'focus-visible:ring-[var(--ring)] transition-colors',
    ].join(' ');
    const OVERLAY_PILL_OFF = [
      'inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md',
      'text-xs font-medium border border-[var(--border)]',
      'bg-[var(--background)] text-[var(--muted-foreground)]',
      'hover:bg-[var(--secondary)] focus-visible:ring-2',
      'focus-visible:ring-[var(--ring)] transition-colors',
    ].join(' ');

    function escapeXml(unsafe) {{
      return (unsafe == null ? '' : String(unsafe))
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
    }}

    function normalizeIdToken(raw) {{
      const s = String(raw).trim();
      if (/^0x[0-9a-f]+$/i.test(s)) return String(parseInt(s, 16));
      if (/^\\d+$/.test(s)) return String(parseInt(s, 10));
      return s;
    }}

    function exchangeKeyForEvent(ev) {{
      const d = ev.details || {{}};
      const rawEx = (d.exchange_id !== undefined && d.exchange_id !== null)
        ? d.exchange_id
        : ((d.matter_exchange_id !== undefined && d.matter_exchange_id !== null)
            ? d.matter_exchange_id : '');
      const exStripped = String(rawEx).trim().replace(/[ir]$/i, '');
      if (exStripped === '') return '';
      const exNum = normalizeIdToken(exStripped);
      const rawSess = (d.session_id !== undefined && d.session_id !== null)
        ? d.session_id
        : ((d.matter_session_id !== undefined && d.matter_session_id !== null)
            ? d.matter_session_id : 0);
      const sess = normalizeIdToken(rawSess);
      return `${{sess}}:${{exNum}}`;
    }}

    function hydrateEvents() {{
      BASE_TS = ALL_EVENTS.length > 0 ? (ALL_EVENTS[0].timestamp || 0) : 0;
      for (let i = 0; i < ALL_EVENTS.length; i++) {{
        const ev = ALL_EVENTS[i];
        ev._idx = i;
        ev.layer = ev.layer == null ? '' : ev.layer;
        ev.title = ev.title == null ? '' : ev.title;
        ev.src = ev.src == null ? '' : ev.src;
        ev.dst = ev.dst == null ? '' : ev.dst;
        ev.sublayer = ev.sublayer == null ? '' : ev.sublayer;
        ev.stage = ev.stage == null ? '' : ev.stage;
        ev.details = ev.details || {{}};
        ev.encapsulation = ev.encapsulation || [];
        ev.summary = ev.summary || '';
        ev.payload_hex = ev.payload_hex || '';
        if (FIRST_ERROR_INDEX < 0 && ev.details.is_error) {{
          FIRST_ERROR_INDEX = i;
        }}
        const exKey = exchangeKeyForEvent(ev);
        if (exKey) {{
          if (!EXCHANGE_INDEX[exKey]) EXCHANGE_INDEX[exKey] = [];
          EXCHANGE_INDEX[exKey].push(i);
        }}
      }}
    }}

    function mapEndpointToCanonicalLane(name, isDst, srcLaneIdx) {{
      const lower = String(name || '').toLowerCase();
      if (Object.prototype.hasOwnProperty.call(LANE_ALIASES, lower)) {{
        return LANE_ALIASES[lower];
      }}
      if (
        lower.includes('controller') ||
        lower.includes('mobile') ||
        lower.includes('phone') ||
        lower.includes('host') ||
        lower.includes('commissioner') ||
        lower.includes('chip-tool') ||
        lower.includes('android')
      ) {{
        return 0;
      }}
      if (
        lower.includes('hci') ||
        lower.includes('radio') ||
        lower.includes('medium') ||
        lower.includes('ble') ||
        lower.includes('bt-') ||
        lower.includes('virtual') ||
        lower.includes('air') ||
        lower.includes('broadcast') ||
        lower.includes('multicast') ||
        lower.includes('ff02') ||
        lower.includes('224.0.0')
      ) {{
        return 1;
      }}
      if (
        lower.includes('otbr') ||
        lower.includes('border') ||
        lower.includes('router') ||
        lower.includes('gateway') ||
        lower.includes('wlan') ||
        lower.includes('wpan') ||
        lower.includes('br-')
      ) {{
        return 2;
      }}
      if (
        lower.includes('accessory') ||
        lower.includes('device') ||
        lower.includes('end_device') ||
        lower.includes('sed') ||
        lower.includes('icd') ||
        lower.includes('peer') ||
        lower.includes('light') ||
        lower.includes('lock')
      ) {{
        return 3;
      }}
      if (isDst && srcLaneIdx !== undefined) {{
        return srcLaneIdx === 0 ? 3 : 0;
      }}
      return 0;
    }}

    function getLayerStrokeColor(layer) {{
      const l = String(layer || '').toUpperCase();
      if (l === 'BT' || l === 'BLE') return '#0284c7';
      if (l === 'THREAD' || l === 'WPAN') return '#047857';
      if (l === 'WIFI' || l === 'WLAN') return '#0e7490';
      if (l === 'MATTER' || l === 'APP') return '#b45309';
      return '#0284c7';
    }}

    function getLayerMarkerId(layer) {{
      const l = String(layer || '').toUpperCase();
      if (l === 'BT') return 'seq-arrow-BT';
      if (l === 'THREAD') return 'seq-arrow-THREAD';
      if (l === 'WIFI') return 'seq-arrow-WIFI';
      if (l === 'MATTER') return 'seq-arrow-MATTER';
      if (l === 'APP') return 'seq-arrow-APP';
      return 'arrowhead';
    }}

    function syncSeqScopeButtons() {{
      const btnWin = document.getElementById('btn-seq-scope-window');
      const btnAll = document.getElementById('btn-seq-scope-all');
      if (btnWin && btnAll) {{
        const isWin = seqScope === 'WINDOW';
        btnWin.className = isWin ? SEQ_BTN_ACTIVE : SEQ_BTN_IDLE;
        btnAll.className = isWin ? SEQ_BTN_IDLE : SEQ_BTN_ACTIVE;
      }}
    }}

    function setSeqMode(mode) {{
      seqMode = mode;
      const btnCan = document.getElementById('btn-seq-mode-canonical');
      const btnDyn = document.getElementById('btn-seq-mode-dynamic');
      if (btnCan && btnDyn) {{
        const isCan = mode === 'CANONICAL';
        btnCan.className = isCan ? SEQ_BTN_ACTIVE : SEQ_BTN_IDLE;
        btnDyn.className = isCan ? SEQ_BTN_IDLE : SEQ_BTN_ACTIVE;
      }}
      renderSequenceDiagram(true);
    }}

    function setSeqScope(scope) {{
      seqScope = scope;
      syncSeqScopeButtons();
      renderSequenceDiagram(true);
    }}

    function updateSequenceSelectionInPlace(prevIdx, nextIdx) {{
      const svg = document.getElementById('sequence-diagram-svg');
      if (!svg) return false;
      const nextGroup = svg.querySelector(`[data-seq-idx="${{nextIdx}}"]`);
      if (!nextGroup) return false;
      if (prevIdx !== nextIdx) {{
        const prevGroup = svg.querySelector(`[data-seq-idx="${{prevIdx}}"]`);
        if (prevGroup) {{
          const prevRect = prevGroup.querySelector('rect.seq-row-bg');
          if (prevRect) {{
            prevRect.setAttribute('class', 'seq-row-bg');
            prevRect.setAttribute('fill', 'transparent');
            prevRect.removeAttribute('stroke');
            prevRect.removeAttribute('style');
            prevRect.removeAttribute('stroke-width');
            prevRect.removeAttribute('opacity');
          }}
          const prevArrow = prevGroup.querySelector('line, path');
          if (prevArrow) {{
            prevArrow.setAttribute('stroke-width', '1.6');
            const defMarker = prevArrow.getAttribute('data-default-marker');
            if (defMarker) prevArrow.setAttribute('marker-end', defMarker);
          }}
          const prevText = prevGroup.querySelector('text.seq-msg-text');
          if (prevText) prevText.setAttribute("font-weight", "500");
        }}
      }}
      const nextRect = nextGroup.querySelector('rect.seq-row-bg');
      if (nextRect) {{
        nextRect.setAttribute('class', 'seq-row-bg seq-row-selected');
        nextRect.setAttribute('fill', '#e0f2fe');
        nextRect.setAttribute('stroke', '#0284c7');
        nextRect.setAttribute('style', 'fill: var(--secondary, #e0f2fe); stroke: var(--primary, #0284c7);');
        nextRect.setAttribute('stroke-width', '1.2');
        nextRect.setAttribute('opacity', '0.9');
      }}
      const nextArrow = nextGroup.querySelector('line, path');
      if (nextArrow) {{
        nextArrow.setAttribute('stroke-width', '2.4');
        nextArrow.setAttribute('marker-end', 'url(#seq-arrow-ACTIVE)');
      }}
      const nextText = nextGroup.querySelector('text.seq-msg-text');
      if (nextText) nextText.setAttribute("font-weight", "600");
      return true;
    }}

    function lowerBoundIndices(arr, target) {{
      let lo = 0;
      let hi = arr.length;
      while (lo < hi) {{
        const mid = (lo + hi) >>> 1;
        if (arr[mid] < target) lo = mid + 1;
        else hi = mid;
      }}
      return lo;
    }}

    function renderSequenceDiagram(scrollToSelected) {{
      const svg = document.getElementById('sequence-diagram-svg');
      if (!svg) return;

      const filtered = filteredIndices;
      const overlaySummary = document.getElementById('active-overlay-summary');
      if (overlaySummary) {{
        const isAll =
          activeFilter === 'ALL' && activeLayers.size >= ALL_LAYER_NAMES.length;
        const layerLabelStr = activeFilter === 'DECRYPTED_WIRE'
          ? 'Decrypted Wire'
          : (activeFilter === 'ERRORS'
              ? 'Errors'
              : (isAll ? 'ALL' : Array.from(activeLayers).join(' + ')));
        const cntStr = `${{filtered.length}} frames`;
        overlaySummary.innerText =
          `Active Diagram Layers: ${{layerLabelStr}} (${{cntStr}})`;
      }}

      let windowIndices = filtered;
      const isAll =
        activeFilter === 'ALL' && activeLayers.size >= ALL_LAYER_NAMES.length;
      if (seqScope === 'WINDOW') {{
        if (!isAll || filtered.length <= 500) {{
          windowIndices = filtered;
        }} else if (filtered.length > 150) {{
          let focusPos = filteredPosByIdx.get(currentIndex);
          if (focusPos === undefined) {{
            const lb = lowerBoundIndices(filtered, currentIndex);
            focusPos = lb < filtered.length ? lb : filtered.length - 1;
          }}
          const windowSize = 150;
          const maxStart = filtered.length - windowSize;
          const startPos = Math.max(0, Math.min(focusPos - Math.floor(windowSize / 3), maxStart));
          windowIndices = filtered.slice(startPos, startPos + windowSize);
        }}
      }}
      const displayEvents = windowIndices.map(i => ALL_EVENTS[i]);

      let columns = [];
      if (seqMode === 'CANONICAL') {{
        columns = CANONICAL_LANES.slice();
      }} else {{
        const seen = [];
        displayEvents.forEach(ev => {{
          [ev.src || 'Host', ev.dst || 'Device'].forEach(ep => {{
            if (!seen.includes(ep) && seen.length < 8) {{
              seen.push(ep);
            }}
          }});
        }});
        columns = seen.length >= 2 ? seen : CANONICAL_LANES.slice();
      }}

      const numCols = columns.length;
      const svgWidth = Math.max(960, numCols * 235);
      const leftMarginX = 185;
      const rightMarginX = 115;
      const usableW = svgWidth - leftMarginX - rightMarginX;
      const colX = columns.map((_, idx) =>
        numCols > 1
          ? Math.round(leftMarginX + (idx * usableW) / (numCols - 1))
          : Math.round((leftMarginX + svgWidth - rightMarginX) / 2)
      );

      const headerHeight = 44;
      let curY = headerHeight + 14;
      let lastStage = null;
      const renderItems = [];

      displayEvents.forEach(ev => {{
        const stg = ev.stage || 'PROTOCOL_FLOW';
        if (stg !== lastStage) {{
          renderItems.push({{ type: 'stage', stage: stg, y: curY }});
          curY += 24;
          lastStage = stg;
        }}
        const realIdx = ev._idx;
        renderItems.push({{ type: 'msg', ev, realIdx, y: curY }});
        curY += 32;
      }});

      const svgHeight = Math.max(180, curY + 20);
      svg.setAttribute('viewBox', `0 0 ${{svgWidth}} ${{svgHeight}}`);
      svg.setAttribute('height', String(svgHeight));
      svg.style.height = svgHeight + 'px';

      const mkMarker = (id, fill, sz) =>
        `<marker id="${{id}}" viewBox="0 0 10 10" refX="8" refY="5" ` +
        `markerWidth="${{sz}}" markerHeight="${{sz}}" ` +
        `orient="auto-start-reverse">` +
        `<path d="M 0 1 L 8 5 L 0 9 z" fill="${{fill}}" /></marker>`;

      let out = '<defs>' +
        mkMarker('arrowhead', '#0284c7', 6) +
        mkMarker('seq-arrow-BT', '#0284c7', 6) +
        mkMarker('seq-arrow-THREAD', '#047857', 6) +
        mkMarker('seq-arrow-WIFI', '#0e7490', 6) +
        mkMarker('seq-arrow-MATTER', '#b45309', 6) +
        mkMarker('seq-arrow-APP', '#b45309', 6) +
        mkMarker('seq-arrow-DEFAULT', '#0284c7', 6) +
        mkMarker('seq-arrow-ACTIVE', '#0284c7', 7) +
        '</defs>';

      const stageStyle =
        'fill: var(--secondary, #f1f5f9); stroke: var(--border, #cbd5e1);';
      const tsStyle =
        'fill: var(--muted-foreground, #475569); ' +
        'font-variant-numeric: tabular-nums;';
      const cardStyle =
        'fill: var(--card, #ffffff); stroke: var(--border, #cbd5e1);';
      const fgStyle = 'fill: var(--foreground, #0f172a);';
      const stgTxtStyle = 'fill: var(--foreground, #1e293b);';

      out += `<g class="seq-gutter">` +
        `<rect class="seq-stage-box" x="8" y="6" width="86" height="26" ` +
        `rx="5" fill="#f1f5f9" stroke="#cbd5e1" style="${{stageStyle}}" ` +
        `stroke-width="1" />` +
        `<text class="seq-ts-text" x="51" y="23" text-anchor="middle" ` +
        `font-size="9.5" font-weight="600" font-family="monospace" ` +
        `fill="#475569" style="${{tsStyle}}">#SEQ / +TIME</text>` +
        `<line x1="100" y1="6" x2="100" y2="${{svgHeight - 10}}" ` +
        `stroke="#cbd5e1" style="stroke: var(--border, #cbd5e1);" ` +
        `stroke-width="1" />` +
        `</g>`;

      columns.forEach((colName, cIdx) => {{
        const x = colX[cIdx];
        const label = colName.length > 24
          ? colName.slice(0, 22) + '..'
          : colName;
        out += `<g class="participant-column">` +
          `<line class="participant-lifeline" x1="${{x}}" ` +
          `y1="${{headerHeight - 6}}" x2="${{x}}" y2="${{svgHeight - 10}}" ` +
          `stroke="#cbd5e1" style="stroke: var(--border, #cbd5e1);" ` +
          `stroke-width="1.5" stroke-dasharray="4 4" />` +
          `<rect class="seq-participant-box" x="${{x - 84}}" y="6" ` +
          `width="168" height="26" rx="5" fill="#ffffff" stroke="#cbd5e1" ` +
          `style="${{cardStyle}}" stroke-width="1.2" />` +
          `<text class="seq-participant-text" x="${{x}}" y="23" ` +
          `text-anchor="middle" font-size="10.5" font-weight="600" ` +
          `fill="#0f172a" style="${{fgStyle}}">` +
          `${{escapeXml(label)}}</text></g>`;
      }});

      if (renderItems.length === 0) {{
        const midW = Math.round((108 + svgWidth - 16) / 2);
        out += `<g class="stage-divider">` +
          `<rect class="seq-stage-box" x="108" y="64" ` +
          `width="${{svgWidth - 124}}" height="24" rx="5" fill="#f1f5f9" ` +
          `stroke="#cbd5e1" style="${{stageStyle}}" />` +
          `<text class="seq-stage-text" x="${{midW}}" y="80" ` +
          `text-anchor="middle" font-size="10.5" font-family="monospace" ` +
          `fill="#1e293b" style="${{stgTxtStyle}}">` +
          `No matching frames in sequence view</text></g>`;
        svg.innerHTML = out;
        return;
      }}

      renderItems.forEach(item => {{
        if (item.type === 'stage') {{
          const stageX = 108;
          const stageW = svgWidth - stageX - 16;
          const midW = Math.round(stageX + stageW / 2);
          out += `<g class="stage-divider">` +
            `<rect class="seq-stage-box" x="${{stageX}}" ` +
            `y="${{item.y - 10}}" width="${{stageW}}" height="18" rx="4" ` +
            `fill="#f1f5f9" stroke="#cbd5e1" style="${{stageStyle}}" ` +
            `stroke-width="1" />` +
            `<text class="seq-stage-text" x="${{midW}}" y="${{item.y + 3}}" ` +
            `text-anchor="middle" font-size="9.5" font-weight="600" ` +
            `font-family="monospace" fill="#1e293b" style="${{stgTxtStyle}}">` +
            `STAGE: ${{escapeXml(item.stage)}}</text></g>`;
        }} else if (item.type === 'msg') {{
          const ev = item.ev;
          const realIdx = item.realIdx;
          const isSelected = realIdx === currentIndex;
          const isErr = Boolean(ev.details && ev.details.is_error);
          const y = item.y;

          let srcCol = 0;
          let dstCol = 1;
          if (seqMode === 'CANONICAL') {{
            srcCol = mapEndpointToCanonicalLane(ev.src, false, undefined);
            dstCol = mapEndpointToCanonicalLane(ev.dst, true, srcCol);
          }} else {{
            srcCol = columns.indexOf(ev.src || 'Host');
            if (srcCol < 0) srcCol = 0;
            dstCol = columns.indexOf(ev.dst || 'Device');
            if (dstCol < 0) dstCol = Math.min(columns.length - 1, 1);
          }}

          const x1 = colX[srcCol];
          const x2 = colX[dstCol];
          const strokeColor = isErr ? '#dc2626' : getLayerStrokeColor(ev.layer);
          const defaultMarkerId = getLayerMarkerId(ev.layer);
          const markerId = isSelected
            ? 'seq-arrow-ACTIVE'
            : defaultMarkerId;
          const strokeWidth = isSelected ? '2.4' : '1.6';
          const relTs = Math.max(0, (ev.timestamp || 0) - BASE_TS).toFixed(3);
          const layerUpper = String(ev.layer || 'RAW').toUpperCase();
          const sub = ev.sublayer && ev.sublayer !== ev.layer
            ? `${{layerUpper}} • ${{ev.sublayer}}`
            : layerUpper;
          const rawTitle = `[${{sub}}] ${{ev.title || ''}}`;
          const compactTitle = rawTitle.length > 52
            ? rawTitle.replace(/\\(0x[0-9a-fA-F]+\\)/g, '')
                .replace(/\\s+/g, ' ')
            : rawTitle;
          const shortTitle = compactTitle.length > 52
            ? compactTitle.slice(0, 20) + '…' + compactTitle.slice(-31)
            : compactTitle;
          const isIntent = ev.details && ev.details.evidence === 'controller_intent';
          const isRelay = ev.details && ev.details.evidence === 'relay';
          const isLog = ev.details && ev.details.evidence === 'device_log';
          const isHostHci = ev.details && ev.details.evidence === 'host_hci';
          let dash = '';
          if (isIntent) dash = ' stroke-dasharray="8 8" opacity="0.6"';
          else if (isLog) dash = ' stroke-dasharray="2 2"';
          else if (isRelay) dash = ' stroke-dasharray="4 2 1 2" opacity="0.8"';
          else if (isHostHci) dash = ' stroke-dasharray="6 3"';
          const fw = isSelected ? '600' : '500';
          const pillW = Math.max(
            124,
            Math.min(350, shortTitle.length * 6.0 + 14)
          );
          const pillStyle =
            `fill: var(--card, #ffffff); stroke: ${{strokeColor}};`;
          const selStyle =
            'fill: var(--secondary, #e0f2fe); stroke: var(--primary, #0284c7);';

          out += `<g id="seq-row-${{realIdx}}" data-seq-idx="${{realIdx}}" ` +
            `class="message-arrow-group cursor-pointer" ` +
            `onclick="selectFrame(${{realIdx}})">`;
          if (isSelected) {{
            out += `<rect class="seq-row-bg seq-row-selected" x="6" y="${{y - 16}}" ` +
              `width="${{svgWidth - 12}}" height="28" rx="5" ` +
              `fill="#e0f2fe" stroke="#0284c7" style="${{selStyle}}" ` +
              `stroke-width="1.2" opacity="0.9" />`;
          }} else {{
            out += `<rect class="seq-row-bg" x="6" y="${{y - 16}}" width="${{svgWidth - 12}}" ` +
              `height="28" rx="5" fill="transparent" />`;
          }}

          out += `<text class="seq-ts-text" x="12" y="${{y - 3}}" ` +
            `font-size="9" font-weight="600" font-family="monospace" ` +
            `fill="#475569" style="${{tsStyle}}">#${{realIdx + 1}}</text>` +
            `<text class="seq-ts-text" x="12" y="${{y + 7}}" ` +
            `font-size="9" font-family="monospace" fill="#475569" ` +
            `style="${{tsStyle}}">+${{relTs}}s</text>`;

          if (srcCol === dstCol) {{
            const loopW = 36;
            const labelX = x1 + loopW + 8;
            const pathD = `M ${{x1}} ${{y - 4}} ` +
              `C ${{x1 + loopW}} ${{y - 11}}, ` +
              `${{x1 + loopW}} ${{y + 8}}, ${{x1 + 4}} ${{y + 4}}`;
            out += `<path d="${{pathD}}" fill="none" ` +
              `stroke="${{strokeColor}}" stroke-width="${{strokeWidth}}"` +
              `${{dash}} data-default-marker="url(#${{defaultMarkerId}})" ` +
              `marker-end="url(#${{markerId}})" />` +
              `<rect class="seq-pill-bg" x="${{labelX - 4}}" ` +
              `y="${{y - 9}}" width="${{pillW}}" height="15" rx="4" ` +
              `fill="#ffffff" stroke="${{strokeColor}}" ` +
              `style="${{pillStyle}}" stroke-width="0.9" />` +
              `<text class="seq-msg-text" x="${{labelX + 2}}" ` +
              `y="${{y + 2}}" font-size="9.5" font-weight="${{fw}}" ` +
              `fill="#0f172a" style="${{fgStyle}}">` +
              `${{escapeXml(shortTitle)}}</text>`;
          }} else {{
            const dir = x2 > x1 ? 1 : -1;
            const endX = x2 - dir * 5;
            const midX = Math.round((x1 + x2) / 2);
            const pillX = Math.round(midX - pillW / 2);
            out += `<line x1="${{x1}}" y1="${{y + 4}}" x2="${{endX}}" ` +
              `y2="${{y + 4}}" stroke="${{strokeColor}}" ` +
              `stroke-width="${{strokeWidth}}"${{dash}} ` +
              `data-default-marker="url(#${{defaultMarkerId}})" ` +
              `marker-end="url(#${{markerId}})" />` +
              `<circle cx="${{x1}}" cy="${{y + 4}}" r="2.5" ` +
              `fill="${{strokeColor}}" />` +
              `<rect class="seq-pill-bg" x="${{pillX}}" y="${{y - 13}}" ` +
              `width="${{pillW}}" height="14" rx="4" fill="#ffffff" ` +
              `stroke="${{strokeColor}}" style="${{pillStyle}}" ` +
              `stroke-width="0.9" />` +
              `<text class="seq-msg-text" x="${{midX}}" y="${{y - 3}}" ` +
              `text-anchor="middle" font-size="9.5" font-weight="${{fw}}" ` +
              `fill="#0f172a" style="${{fgStyle}}">` +
              `${{escapeXml(shortTitle)}}</text>`;
          }}
          out += `</g>`;
        }}
      }});

      svg.innerHTML = out;

      if (scrollToSelected) {{
        const activeRowEl = document.getElementById(`seq-row-${{currentIndex}}`);
        const seqBox = document.getElementById('sequence-diagram-container');
        if (activeRowEl && seqBox) {{
          const rowBBox = activeRowEl.getBBox ? activeRowEl.getBBox() : null;
          if (rowBBox) {{
            const halfH = seqBox.clientHeight / 2;
            seqBox.scrollTop = Math.max(0, rowBBox.y - halfH + 16);
          }}
        }}
      }}
    }}

    function matchesSearch(ev, q) {{
      if (!q) return true;
      if ((ev.title || '').toLowerCase().includes(q)) return true;
      if ((ev.src || '').toLowerCase().includes(q)) return true;
      if ((ev.dst || '').toLowerCase().includes(q)) return true;
      if ((ev.summary || '').toLowerCase().includes(q)) return true;
      if ((ev.sublayer || '').toLowerCase().includes(q)) return true;
      const dec = ev.details && ev.details.decoded_summary;
      if (dec && String(dec).toLowerCase().includes(q)) return true;
      const st = ev.details && ev.details.matter_status;
      if (st && String(st).toLowerCase().includes(q)) return true;
      return false;
    }}

    function rebuildFilteredIndices() {{
      const q = searchQuery.toLowerCase();
      const next = [];
      const posMap = new Map();
      const isAllSelected =
        activeFilter === 'ALL' && activeLayers.size >= ALL_LAYER_NAMES.length;
      for (let i = 0; i < ALL_EVENTS.length; i++) {{
        const ev = ALL_EVENTS[i];
        const d = ev.details || {{}};
        if (activeFilter === 'DECRYPTED_WIRE') {{
          const isDecr = d.decrypted || (ev.layer === 'MATTER' && (d.evidence === 'wire' || d.evidence === 'host_hci'));
          if (!isDecr) continue;
          if (activeLayers.size < ALL_LAYER_NAMES.length && !activeLayers.has(ev.layer)) continue;
        }} else if (activeFilter === 'ERRORS') {{
          if (!d.is_error) continue;
          if (activeLayers.size < ALL_LAYER_NAMES.length && !activeLayers.has(ev.layer)) continue;
        }} else if (!isAllSelected && !activeLayers.has(ev.layer)) {{
          continue;
        }}
        if (q && !matchesSearch(ev, q)) continue;
        posMap.set(i, next.length);
        next.push(i);
      }}
      filteredIndices = next;
      filteredPosByIdx = posMap;
      lastRenderedRange = [-1, -1];
      const counter = document.getElementById('event-list-counter');
      if (counter) {{
        counter.innerText = `Showing ${{filteredIndices.length}} of ${{ALL_EVENTS.length}} frames`;
      }}
    }}

    function buildVirtualRow(realIdx, pos) {{
      const ev = ALL_EVENTS[realIdx];
      const d = ev.details || {{}};
      const isSelected = realIdx === currentIndex;
      const isErr = Boolean(d.is_error);
      const row = document.createElement('div');
      row.setAttribute('data-idx', String(realIdx));
      row.className = 'vrow' + (isErr ? ' vrow-error' : '') + (isSelected ? ' vrow-selected' : '');
      row.style.top = `${{pos * ROW_H}}px`;
      row.onclick = () => selectFrame(realIdx, {{ scroll: false }});

      const relTs = Math.max(0, (ev.timestamp || 0) - BASE_TS).toFixed(3);
      const isDecr = d.decrypted || (ev.layer === 'MATTER' && (d.evidence === 'wire' || d.evidence === 'host_hci'));
      const decrBadge = isDecr
        ? '<span class="px-1 py-0.2 rounded text-[9px] font-bold bg-amber-500/20 text-amber-700 border border-amber-500/40">DECRYPTED</span>'
        : '';
      const errLabel = d.matter_status ? String(d.matter_status) : 'ERROR';
      const errBadge = isErr
        ? `<span class="err-badge">${{escapeXml(errLabel)}}</span>`
        : '';
      const decSum = d.decoded_summary ? String(d.decoded_summary) : '';
      const titleStr = String(ev.title || '');
      const decHtml = (decSum && !titleStr.includes(decSum))
        ? `<span class="vrow-dec">— ${{escapeXml(decSum)}}</span>`
        : '';

      row.innerHTML =
        `<span class="vrow-ts">+${{relTs}}s</span>` +
        `<span class="px-1 py-0.2 rounded text-[9px] font-semibold uppercase ${{layerBadgeClass(ev.layer)}}">${{escapeXml(String(ev.layer))}}</span>` +
        `${{decrBadge}}${{errBadge}}` +
        `<span class="vrow-title">${{escapeXml(String(ev.title))}}${{decHtml}}</span>` +
        `<span class="vrow-route">${{escapeXml(String(ev.src))}} ➔ ${{escapeXml(String(ev.dst))}}</span>` +
        `<span class="vrow-sub">${{escapeXml(String(ev.sublayer))}}</span>`;
      return row;
    }}

    function renderVirtualRows(force) {{
      const container = document.getElementById('events-container');
      const spacer = document.getElementById('events-spacer');
      if (!container || !spacer) return;
      const total = filteredIndices.length;
      if (total === 0) {{
        spacer.style.height = '40px';
        spacer.innerHTML = '<div class="p-4 text-center text-xs text-[var(--muted-foreground)]">No matching frames found</div>';
        lastRenderedRange = [0, 0];
        return;
      }}
      spacer.style.height = `${{total * ROW_H}}px`;
      const scrollTop = container.scrollTop || 0;
      const viewH = container.clientHeight || 640;
      const first = Math.max(0, Math.floor(scrollTop / ROW_H) - 10);
      const last = Math.min(total, Math.ceil((scrollTop + viewH) / ROW_H) + 10);
      if (!force && first === lastRenderedRange[0] && last === lastRenderedRange[1]) {{
        return;
      }}
      lastRenderedRange = [first, last];
      const frag = document.createDocumentFragment();
      for (let pos = first; pos < last; pos++) {{
        frag.appendChild(buildVirtualRow(filteredIndices[pos], pos));
      }}
      spacer.innerHTML = '';
      spacer.appendChild(frag);
    }}

    function syncLayerControlStyles() {{
      const isAll =
        activeFilter === 'ALL' && activeLayers.size >= ALL_LAYER_NAMES.length;
      const topButtons = document.querySelectorAll(
        '#layer-filter-buttons button'
      );
      topButtons.forEach(btn => {{
        const btnLayer = btn.id.replace('filter-btn-', '');
        const isActive =
          (btnLayer === 'ALL' && isAll && activeFilter !== 'DECRYPTED_WIRE' && activeFilter !== 'ERRORS') ||
          (btnLayer === 'DECRYPTED_WIRE' && activeFilter === 'DECRYPTED_WIRE') ||
          (btnLayer === 'ERRORS' && activeFilter === 'ERRORS') ||
          (btnLayer !== 'ALL' && btnLayer !== 'DECRYPTED_WIRE' && btnLayer !== 'ERRORS' && !isAll && activeFilter !== 'DECRYPTED_WIRE' && activeFilter !== 'ERRORS' && activeLayers.has(btnLayer));
        if (btnLayer === 'ERRORS') {{
          btn.className = isActive
            ? 'err-filter-pill-active focus-visible:ring-2 focus-visible:ring-[var(--ring)]'
            : (FIRST_ERROR_INDEX >= 0
                ? 'err-filter-pill focus-visible:ring-2 focus-visible:ring-[var(--ring)]'
                : TOP_FILTER_IDLE);
        }} else if (btnLayer === 'DECRYPTED_WIRE') {{
          btn.className = isActive
            ? 'decr-filter-pill-active focus-visible:ring-2 focus-visible:ring-[var(--ring)]'
            : 'decr-filter-pill focus-visible:ring-2 focus-visible:ring-[var(--ring)]';
        }} else {{
          btn.className = isActive ? TOP_FILTER_ACTIVE : TOP_FILTER_IDLE;
        }}
      }});

      ALL_LAYER_NAMES.forEach(layer => {{
        const pill = document.getElementById(`overlay-toggle-${{layer}}`);
        const chk = document.getElementById(`overlay-check-${{layer}}`);
        const on = (isAll && activeFilter !== 'DECRYPTED_WIRE' && activeFilter !== 'ERRORS') || activeLayers.has(layer);
        if (chk) {{
          chk.innerText = on ? '[✓]' : '[ ]';
          chk.className = on
            ? 'font-mono text-[11px] text-[var(--primary)]'
            : 'font-mono text-[11px] text-[var(--muted-foreground)]';
        }}
        if (pill) {{
          pill.className = on ? OVERLAY_PILL_ON : OVERLAY_PILL_OFF;
        }}
      }});

      const hasSet = (targets) =>
        !isAll &&
        activeFilter !== 'DECRYPTED_WIRE' &&
        activeFilter !== 'ERRORS' &&
        activeLayers.size === targets.length &&
        targets.every(t => activeLayers.has(t));
      const presetMap = [
        ['btn-preset-all', isAll && activeFilter === 'ALL'],
        ['btn-preset-matter', hasSet(['MATTER'])],
        ['btn-preset-thread', hasSet(['THREAD'])],
        ['btn-preset-bt', hasSet(['BT'])],
        ['btn-preset-wifi', hasSet(['WIFI'])],
        ['btn-preset-ble-matter', hasSet(['BT', 'MATTER'])],
        ['btn-preset-thread-matter', hasSet(['THREAD', 'MATTER'])],
      ];
      presetMap.forEach(([id, active]) => {{
        const el = document.getElementById(id);
        if (el) {{
          el.className = active ? PRESET_BTN_ACTIVE : PRESET_BTN_IDLE;
        }}
      }});
    }}

    function applyFilterChange() {{
      syncLayerControlStyles();
      rebuildFilteredIndices();
      const container = document.getElementById('events-container');
      if (container) container.scrollTop = 0;
      renderVirtualRows(true);
      renderSequenceDiagram(false);
    }}

    function setLayerPreset(preset) {{
      if (preset === 'ALL') {{
        activeFilter = 'ALL';
        activeLayers = new Set(ALL_LAYER_NAMES);
      }} else if (Array.isArray(preset)) {{
        activeLayers = new Set(preset);
        activeFilter = preset.length === 1 ? preset[0] : 'CUSTOM';
      }}
      applyFilterChange();
    }}

    function toggleLayerOverlay(layer) {{
      const isSpecialFilter =
        activeFilter === 'ERRORS' || activeFilter === 'DECRYPTED_WIRE';
      const allActive =
        activeFilter === 'ALL' && activeLayers.size >= ALL_LAYER_NAMES.length;
      if (allActive) {{
        activeLayers = new Set(ALL_LAYER_NAMES);
      }}
      if (activeLayers.has(layer)) {{
        if (activeLayers.size > 1) {{
          activeLayers.delete(layer);
        }} else {{
          activeLayers = new Set(ALL_LAYER_NAMES);
          if (!isSpecialFilter) activeFilter = 'ALL';
          applyFilterChange();
          return;
        }}
      }} else {{
        activeLayers.add(layer);
      }}
      if (!isSpecialFilter) {{
        if (activeLayers.size >= ALL_LAYER_NAMES.length) {{
          activeFilter = 'ALL';
        }} else if (activeLayers.size === 1) {{
          activeFilter = Array.from(activeLayers)[0];
        }} else {{
          activeFilter = 'CUSTOM';
        }}
      }}
      applyFilterChange();
    }}

    function formatDecodedPayloadHtml(decoded) {{
      if (decoded === null || decoded === undefined) return '';
      if (typeof decoded !== 'object') {{
        return `<pre class="insp-pre font-mono">${{escapeXml(String(decoded))}}</pre>`;
      }}
      if (Array.isArray(decoded)) {{
        return `<pre class="insp-pre font-mono">${{escapeXml(JSON.stringify(decoded, null, 2))}}</pre>`;
      }}
      const copy = Object.assign({{}}, decoded);
      const rawTlv = copy.tlv;
      delete copy.tlv;
      let htmlOut = `<pre class="insp-pre font-mono">${{escapeXml(JSON.stringify(copy, null, 2))}}</pre>`;
      if (rawTlv !== undefined) {{
        htmlOut +=
          `<details class="tlv-details"><summary>Raw TLV structure</summary>` +
          `<pre class="insp-pre font-mono mt-1">${{escapeXml(JSON.stringify(rawTlv, null, 2))}}</pre>` +
          `</details>`;
      }}
      return htmlOut;
    }}

    function updateInspectorAndHeader(idx) {{
      const ev = ALL_EVENTS[idx];
      if (!ev) return;
      const d = ev.details || {{}};

      const slider = document.getElementById('timeline-slider');
      if (slider) slider.value = idx;
      const lblIdx = document.getElementById('label-current-idx');
      if (lblIdx) lblIdx.innerText = idx + 1;
      const elTime = document.getElementById('time-elapsed');
      if (elTime) elTime.innerText = `${{Math.max(0, (ev.timestamp || 0) - BASE_TS).toFixed(2)}}s`;

      document.getElementById('active-badge-layer').innerText = ev.layer;
      document.getElementById('active-badge-stage').innerText = ev.stage || 'STAGE';
      document.getElementById('active-title').innerText = ev.title;
      document.getElementById('active-summary').innerText = d.decoded_summary || ev.summary || '';
      document.getElementById('active-src').innerText = ev.src;
      document.getElementById('active-dst').innerText = ev.dst;
      document.getElementById('active-timestamp').innerText = `+${{Math.max(0, (ev.timestamp || 0) - BASE_TS).toFixed(3)}}s`;
      document.getElementById('inspector-status').innerText = `#${{idx + 1}} • ${{ev.layer}}`;

      // Section 1: Exchange Peers + Status + Decoded Payload
      const peersBox = document.getElementById('inspector-exchange-peers');
      const exKey = exchangeKeyForEvent(ev);
      const peers = exKey ? (EXCHANGE_INDEX[exKey] || []) : [];
      if (peers.length > 1) {{
        const maxPeers = 20;
        let visiblePeers = peers;
        if (peers.length > maxPeers) {{
          const curPeerPos = peers.indexOf(idx);
          const half = Math.floor(maxPeers / 2);
          const pStart = curPeerPos >= 0
            ? Math.max(0, Math.min(curPeerPos - half, peers.length - maxPeers))
            : 0;
          visiblePeers = peers.slice(pStart, pStart + maxPeers);
        }}
        let peerHtml = `<span class="text-[11px] font-semibold text-[var(--muted-foreground)] mr-1">Exchange ${{escapeXml(exKey)}}:</span>`;
        visiblePeers.forEach(pIdx => {{
          const pEv = ALL_EVENTS[pIdx];
          const isCur = pIdx === idx;
          const pErr = Boolean(pEv.details && pEv.details.is_error);
          const cls = 'ex-chip' + (isCur ? ' ex-chip-active' : '') + (pErr && !isCur ? ' ex-chip-err' : '');
          const shortLbl = String(pEv.title || '').slice(0, 28);
          peerHtml += `<button type="button" class="${{cls}}" onclick="ensureVisibleAndSelect(${{pIdx}}, {{ scroll: true }})">#${{pIdx + 1}} ${{escapeXml(shortLbl)}}</button>`;
        }});
        if (peers.length > maxPeers) {{
          peerHtml += `<span class="text-[11px] text-[var(--muted-foreground)]">(+${{peers.length - maxPeers}} more)</span>`;
        }}
        peersBox.innerHTML = peerHtml;
      }} else {{
        peersBox.innerHTML = '';
      }}

      const errBox = document.getElementById('inspector-error-badge');
      if (d.is_error || d.matter_status) {{
        const stText = d.matter_status ? String(d.matter_status) : 'ERROR';
        const badgeCls = d.is_error ? 'err-badge' : 'ok-badge';
        errBox.innerHTML = `<span class="${{badgeCls}}">Status: ${{escapeXml(stText)}}</span>`;
      }} else {{
        errBox.innerHTML = '';
      }}

      const decBox = document.getElementById('inspector-decoded-body');
      let decParts = [];
      if (d.decoded_summary) {{
        decParts.push(`<div class="insp-summary-box">${{escapeXml(String(d.decoded_summary))}}</div>`);
      }}
      let decJson = null;
      if (d.decoded_payload !== undefined && d.decoded_payload !== null) {{
        const formattedDec = formatDecodedPayloadHtml(d.decoded_payload);
        if (formattedDec) decParts.push(formattedDec);
        decJson = JSON.stringify(d.decoded_payload);
      }}
      if (d.dmg_payload) {{
        decParts.push(`<pre class="insp-pre font-mono mt-1">${{escapeXml(String(d.dmg_payload))}}</pre>`);
      }}
      if (d.sdk_decoded_payload !== undefined && d.sdk_decoded_payload !== null) {{
        const sdkJson = JSON.stringify(d.sdk_decoded_payload);
        if (sdkJson !== decJson) {{
          decParts.push(`<pre class="insp-pre font-mono mt-1">${{escapeXml(JSON.stringify(d.sdk_decoded_payload, null, 2))}}</pre>`);
        }}
      }}
      if (decParts.length === 0) {{
        const fallback = ev.summary || '(no decoded application payload)';
        decParts.push(`<div class="text-xs text-[var(--muted-foreground)]">${{escapeXml(String(fallback))}}</div>`);
      }}
      decBox.innerHTML = decParts.join('');

      // Section 2: Protocol Fields Table
      const fieldsTable = document.getElementById('inspector-fields-table');
      const rows = [
        ['Event ID', ev.event_id],
        ['Timestamp', `${{(ev.timestamp || 0).toFixed(6)}} s`],
        ['Layer', ev.layer],
        ['Sublayer', ev.sublayer],
        ['Stage', ev.stage],
        ['Source Node', ev.src],
        ['Destination Node', ev.dst],
      ];
      if (ev.channel !== null && ev.channel !== undefined) rows.push(['RF Channel', ev.channel]);
      if (ev.rssi !== null && ev.rssi !== undefined) rows.push(['RSSI', `${{ev.rssi}} dBm`]);
      for (const [k, v] of Object.entries(d)) {{
        rows.push([k, typeof v === 'object' ? JSON.stringify(v) : String(v)]);
      }}
      fieldsTable.innerHTML = rows
        .map(([k, v]) => `<tr><td class="p-2 font-medium text-[var(--muted-foreground)]">${{escapeXml(String(k))}}</td><td class="p-2 text-[var(--foreground)] break-all">${{escapeXml(String(v))}}</td></tr>`)
        .join('');

      // Section 3: Encapsulation Stack
      const encapBox = document.getElementById('inspector-encapsulation');
      if (ev.encapsulation && ev.encapsulation.length > 0) {{
        encapBox.innerHTML = ev.encapsulation
          .map((layer, i) => `<span class="px-2 py-0.5 rounded bg-[var(--secondary)] border border-[var(--border)]">${{escapeXml(String(layer))}}</span>${{i < ev.encapsulation.length - 1 ? '<span class="text-[var(--muted-foreground)]">➔</span>' : ''}}`)
          .join(' ');
      }} else {{
        encapBox.innerHTML = '<span class="text-[var(--muted-foreground)]">Raw Frame</span>';
      }}

      // Section 4: Raw Payload Hex
      const hexDumpBox = document.getElementById('inspector-hex-dump');
      if (ev.payload_hex) {{
        hexDumpBox.innerText = formatHexDump(ev.payload_hex);
      }} else if (d.decoded_payload || d.dmg_payload || d.sdk_decoded_payload) {{
        hexDumpBox.innerText = '(decoded payload shown above; pass --include-raw-hex to capture raw link-layer bytes)';
      }} else {{
        hexDumpBox.innerText = '(no payload recorded — check container log line)';
      }}
    }}

    function selectFrame(idx, opts) {{
      if (idx < 0 || idx >= ALL_EVENTS.length) return;
      const shouldScroll = Boolean(opts && opts.scroll === true);
      const prevIdx = currentIndex;
      currentIndex = idx;

      updateInspectorAndHeader(idx);

      // Toggle selection class in place on virtualized event list (zero scroll reset)
      const container = document.getElementById('events-container');
      if (container) {{
        if (prevIdx !== idx) {{
          const prevEl = container.querySelector(`[data-idx="${{prevIdx}}"]`);
          if (prevEl) prevEl.classList.remove('vrow-selected');
        }}
        const nextEl = container.querySelector(`[data-idx="${{idx}}"]`);
        if (nextEl) nextEl.classList.add('vrow-selected');
        if (shouldScroll) {{
          const pos = filteredPosByIdx.get(idx);
          if (pos !== undefined) {{
            const rowTop = pos * ROW_H;
            const rowBottom = rowTop + ROW_H;
            if (rowTop < container.scrollTop || rowBottom > container.scrollTop + container.clientHeight) {{
              container.scrollTop = Math.max(0, rowTop - Math.floor(container.clientHeight / 3));
              renderVirtualRows(true);
            }}
          }}
        }}
      }}

      // Swap SVG highlight in place if already rendered; rebuild only if outside current window
      if (!updateSequenceSelectionInPlace(prevIdx, idx)) {{
        renderSequenceDiagram(true);
      }}
    }}

    function formatHexDump(hexString) {{
      const clean = hexString.replace(/[^0-9a-fA-F]/g, '');
      const bytes = [];
      for (let i = 0; i < clean.length; i += 2) {{
        bytes.push(parseInt(clean.substr(i, 2), 16));
      }}
      const lines = [];
      for (let offset = 0; offset < bytes.length; offset += 16) {{
        const chunk = bytes.slice(offset, offset + 16);
        let hexPart = chunk.map(b => b.toString(16).padStart(2, '0')).join(' ');
        if (chunk.length < 16) {{
          hexPart = hexPart.padEnd(47, ' ');
        }}
        const asciiPart = chunk.map(b => (b >= 32 && b <= 126 ? String.fromCharCode(b) : '.')).join('');
        lines.push(`${{offset.toString(16).padStart(4, '0')}}   ${{hexPart}}   |${{asciiPart}}|`);
      }}
      return lines.join('\\n');
    }}

    function stepFlow(delta) {{
      if (filteredIndices.length > 0) {{
        const curPos = filteredPosByIdx.get(currentIndex);
        if (curPos !== undefined) {{
          const nextPos = Math.max(0, Math.min(filteredIndices.length - 1, curPos + delta));
          selectFrame(filteredIndices[nextPos], {{ scroll: true }});
          return;
        }}
        let pickPos = 0;
        if (delta > 0) {{
          const pos = lowerBoundIndices(filteredIndices, currentIndex + 1);
          pickPos = pos < filteredIndices.length ? pos : 0;
        }} else {{
          const pos = lowerBoundIndices(filteredIndices, currentIndex);
          pickPos = pos > 0 ? pos - 1 : filteredIndices.length - 1;
        }}
        selectFrame(filteredIndices[pickPos], {{ scroll: true }});
        return;
      }}
      const target = currentIndex + delta;
      if (target >= 0 && target < ALL_EVENTS.length) {{
        selectFrame(target, {{ scroll: true }});
      }}
    }}

    function ensureVisibleAndSelect(idx, opts) {{
      if (idx < 0 || idx >= ALL_EVENTS.length) return;
      if (!filteredPosByIdx.has(idx)) {{
        activeFilter = 'ALL';
        activeLayers = new Set(ALL_LAYER_NAMES);
        searchQuery = '';
        const searchEl = document.getElementById('search-input');
        if (searchEl) searchEl.value = '';
        applyFilterChange();
      }}
      selectFrame(idx, opts);
    }}

    function onScrubInput(val) {{
      selectFrame(parseInt(val, 10), {{ scroll: true }});
    }}

    function setLayerFilter(layer, evt) {{
      if (layer === 'ALL') {{
        setLayerPreset('ALL');
      }} else if (layer === 'DECRYPTED_WIRE') {{
        activeFilter = 'DECRYPTED_WIRE';
        activeLayers = new Set(ALL_LAYER_NAMES);
        applyFilterChange();
      }} else if (layer === 'ERRORS') {{
        activeFilter = 'ERRORS';
        activeLayers = new Set(ALL_LAYER_NAMES);
        applyFilterChange();
      }} else if (evt && (evt.shiftKey || evt.ctrlKey || evt.metaKey)) {{
        toggleLayerOverlay(layer);
      }} else {{
        setLayerPreset([layer]);
      }}
    }}

    function onSearchInput(val) {{
      searchQuery = val.trim();
      applyFilterChange();
    }}

    function jumpToStage(value) {{
      const idx = parseInt(value, 10);
      if (!isNaN(idx)) {{
        ensureVisibleAndSelect(idx, {{ scroll: true }});
      }}
    }}

    function jumpToFirstError() {{
      if (FIRST_ERROR_INDEX >= 0) {{
        ensureVisibleAndSelect(FIRST_ERROR_INDEX, {{ scroll: true }});
      }}
    }}

    function bootViewer() {{
      hydrateEvents();
      const container = document.getElementById('events-container');
      if (container) {{
        container.addEventListener('scroll', () => {{
          if (!scrollRafPending) {{
            scrollRafPending = true;
            requestAnimationFrame(() => {{
              scrollRafPending = false;
              renderVirtualRows(false);
            }});
          }}
        }});
      }}
      document.addEventListener('keydown', (e) => {{
        const tag = (document.activeElement && document.activeElement.tagName) || '';
        if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
        if (e.key === 'ArrowDown') {{
          e.preventDefault();
          stepFlow(1);
        }} else if (e.key === 'ArrowUp') {{
          e.preventDefault();
          stepFlow(-1);
        }}
      }});
      syncLayerControlStyles();
      syncSeqScopeButtons();
      rebuildFilteredIndices();
      currentIndex = ALL_EVENTS.length > 0
        ? Math.min(INITIAL_INDEX, ALL_EVENTS.length - 1)
        : 0;
      if (container && currentIndex > 0) {{
        const initPos = filteredPosByIdx.get(currentIndex);
        if (initPos !== undefined) {{
          const viewH = container.clientHeight || 640;
          container.scrollTop = Math.max(0, initPos * ROW_H - Math.floor(viewH / 3));
        }}
      }}
      renderVirtualRows(true);
      renderSequenceDiagram(true);
      if (ALL_EVENTS.length > 0) {{
        updateInspectorAndHeader(currentIndex);
      }}
      const loader = document.getElementById('boot-loading');
      if (loader) loader.style.display = 'none';
    }}

    // Initialization (single-pass boot; yield 1 frame for large captures so loading banner paints)
    window.onload = () => {{
      if (ALL_EVENTS.length > 2000 && typeof requestAnimationFrame === 'function') {{
        requestAnimationFrame(bootViewer);
      }} else {{
        bootViewer();
      }}
    }};
  </script>
</body>
</html>
"""
  os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
  with open(output_path, 'w', encoding='utf-8') as f:
    f.write(html_content)
  logger.info('Generated interactive flow visualizer at %s', output_path)
  return output_path


def main(argv: Optional[List[str]] = None):
  """CLI entrypoint for standalone PCAP dissection and visualization."""
  parser = argparse.ArgumentParser(
      description='Dissect PCAPs and generate interactive HTML flow visualizer.'
  )
  parser.add_argument(
      '--pcap-dir', required=True, help='Directory containing PCAP files'
  )
  parser.add_argument(
      '--output',
      required=False,
      help='Output path for interactive HTML flow viewer',
  )
  parser.add_argument(
      '--json-output',
      default=None,
      help='Optional output path for JSON flow trace',
  )
  parser.add_argument(
      '--summary-md',
      help='Optional output path for compact Markdown flow summary',
  )
  parser.add_argument(
      '--summary-jsonl',
      help='Optional output path for compact JSONL flow summary',
  )
  parser.add_argument(
      '--test-exit-code',
      type=int,
      help='Optional test exit code for flow summary failure ranking',
  )
  parser.add_argument(
      '--test-log',
      help='Optional test runner log file for flow summary failure context',
  )
  parser.add_argument(
      '--summary-max-bytes',
      type=int,
      default=16384,
      help=(
          'Maximum UTF-8 byte size for each flow summary file (default: 16384)'
      ),
  )
  parser.add_argument(
      '--events-jsonl',
      default=None,
      help='Optional recorded flow events JSONL file',
  )
  parser.add_argument(
      '--plugin',
      action='append',
      default=[],
      help=(
          'Flow plugin file (repeatable). See the module docstring for the'
          ' plugin contract.'
      ),
  )
  parser.add_argument(
      '--require-non-empty',
      action='store_true',
      help='Exit with code 1 if 0 flow events are dissected.',
  )
  parser.add_argument(
      '--no-collapse-noise',
      action='store_true',
      help='Disable collapsing of repeated BLE ADV/SCAN/empty-LL and Wi-Fi beacons.',
  )
  parser.add_argument(
      '--include-raw-hex',
      action='store_true',
      help='Include full raw payload_hex in compact JSON output.',
  )
  args = parser.parse_args(argv)

  if not any((
      args.output,
      args.json_output,
      args.summary_md,
      args.summary_jsonl,
  )):
    parser.error(
        'at least one of --output, --json-output, --summary-md, or'
        ' --summary-jsonl is required'
    )
  if args.summary_max_bytes <= 0:
    parser.error('--summary-max-bytes must be a positive integer')

  dissectors: Dict[str, FlowDissector] = {}
  layers: Dict[str, Dict[str, Any]] = {}
  phases: List[Dict[str, Any]] = []
  plugin_modules: List[Any] = []
  for plugin_path in args.plugin:
    module = _load_flow_plugin_module(plugin_path)
    plugin_modules.append(module)
    plugin_dissectors, plugin_layers, plugin_phases = _extract_flow_plugin(
        module
    )
    dissectors.update(plugin_dissectors)
    layers.update(plugin_layers)
    if plugin_phases:
      phases.extend(plugin_phases)

  collapse_noise = not args.no_collapse_noise
  pcap_events = dissect_pcap_directory(
      args.pcap_dir,
      plugins=plugin_modules,
  )
  recorded_events = []
  if args.events_jsonl and os.path.isfile(args.events_jsonl):
    with open(args.events_jsonl, 'r', encoding='utf-8') as f:
      for line in f:
        line = line.strip()
        if line:
          try:
            recorded_events.append(json.loads(line))
          except json.JSONDecodeError:
            pass

  merged_events = merge_and_sort_flow_events(
      pcap_events,
      recorded_events,
      dissectors=dissectors,
      collapse_noise=False,
  )

  if args.summary_md or args.summary_jsonl:
    from cirque.pcap import flow_summary

    flow_summary.write_flow_summary(
        merged_events,
        pcap_dir=args.pcap_dir,
        md_path=args.summary_md,
        jsonl_path=args.summary_jsonl,
        phases=phases or None,
        test_exit_code=args.test_exit_code,
        test_log_path=args.test_log,
        max_bytes=args.summary_max_bytes,
    )

  output_events = (
      _collapse_noise_events(merged_events) if collapse_noise else merged_events
  )

  if args.output:
    generate_flow_html(
        output_events,
        args.output,
        layers=layers,
        include_raw_hex=args.include_raw_hex,
    )

  if args.json_output:
    os.makedirs(
        os.path.dirname(os.path.abspath(args.json_output)), exist_ok=True
    )
    with open(args.json_output, 'w', encoding='utf-8') as f:
      json.dump(
          [
              ev.to_dict(compact=True, include_raw_hex=args.include_raw_hex)
              for ev in output_events
          ],
          f,
          indent=2,
      )

  primary_out = (
      args.output or args.summary_md or args.summary_jsonl or args.json_output
  )
  print(
      f'Dissected {len(output_events)} cross-layer events. Output:'
      f' {primary_out}'
  )
  if args.require_non_empty and not output_events:
    sys.stderr.write(
        f'Error: 0 cross-layer events dissected from {args.pcap_dir}\n'
    )
    sys.exit(1)


if __name__ == '__main__':
  # Run from the canonical module so that plugins importing
  # cirque.pcap.flow_visualizer.FlowEvent share the class used here.
  from cirque.pcap import flow_visualizer  # pylint: disable=import-self

  flow_visualizer.main()
