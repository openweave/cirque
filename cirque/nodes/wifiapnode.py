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

import ipaddress
import os
import random
import sys
import time

from cirque.capabilities.wificapability import WiFiCapability
from cirque.common.exceptions import (
    ContainerExecError,
    IpNetnsExecError,
)
import cirque.common.utils as utils
from cirque.nodes.dockernode import DockerNode

RUNTIME_NAMESPACE = "/var/run/netns"
CHAR_SRC = "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456789"


class WiFiAPNode(DockerNode):
  """Simulated Wi-Fi Access Point node with Virtual Wi-Fi and legacy hostapd.

  In default userspace Virtual Wi-Fi mode (`use_virtual_wifi_tcp=True`):
    - Registers the Access Point SSID, WPA2 PSK, BSSID (`02:00:00:00:01:01`),
      and gateway addresses (`10.0.1.1/24`, `fd11:22::1/64`) with the host
      `VirtualWiFiServer`.
    - Does not require `mac80211_hwsim.ko` or `mac80211_ap_image` (gracefully
      falls back to `cirque-device-base:latest` if
      `mac80211_ap_image` is not built locally).

  In legacy kernel mode (`use_virtual_wifi_tcp=False` or
  `CIRQUE_USE_LEGACY_HWSIM=1`):
    - Moves a `mac80211_hwsim` `phyX` radio into the container's network
      namespace and starts `hostapd` and `dnsmasq` inside the container.
  """

  def __init__(
      self,
      docker_client,
      ssid=None,
      password=None,
      container_name=None,
      base_image="mac80211_ap_image",
      *,
      capabilities=None,
      use_virtual_wifi_tcp=None,
      labels=None,
      ap_id=None,
      channel=6,
      frequency=2437,
      signal=-40,
      bssid=None,
      ipv4_subnet=None,
      ipv4_addr=None,
      ipv4_gateway=None,
      ipv6_prefix=None,
      ipv6_addr=None,
      ipv6_gateway=None,
  ):
    """Initializes WiFiAPNode container and registers AP on VirtualWiFiServer.
    """
    if use_virtual_wifi_tcp is None:
      legacy_env = (
          os.environ.get("CIRQUE_USE_LEGACY_HWSIM", "0").strip().lower()
      )
      use_virtual_wifi_tcp = legacy_env not in ("1", "true", "yes")
    resolved_image = self._resolve_ap_base_image(docker_client, base_image)
    init_caps = list(capabilities) if capabilities else []
    super().__init__(
        docker_client,
        node_type="wifi_ap",
        capabilities=init_caps,
        base_image=resolved_image,
        labels=labels,
    )
    random.seed(time.time())
    self.ssid = ssid
    self.password = password
    self.container_name = container_name
    self.ap_id = ap_id
    self.channel = int(channel)
    self.frequency = int(frequency)
    self.signal = int(signal)
    self.bssid = bssid
    self.ipv4_subnet = ipv4_subnet or "10.0.1.0/24"
    self.ipv4_gateway = ipv4_gateway or ipv4_addr or "10.0.1.1"
    self.ipv4_addr = self.ipv4_gateway
    self.ipv6_prefix = ipv6_prefix or "fd11:22::/64"
    self.ipv6_gateway = ipv6_gateway or ipv6_addr or "fd11:22::1"
    self.ipv6_addr = self.ipv6_gateway
    self.wifi_capability = None
    for cap in self.capabilities:
      if getattr(cap, "name", "") == "WiFi":
        self.wifi_capability = cap
        self.wifi_capability.is_ap = True
        self.wifi_capability.auto_connect = True
        break
    own_wifi_cap = None
    new_ap_id = None
    try:
      if self.wifi_capability is None:
        own_wifi_cap = WiFiCapability(
            use_virtual_wifi_tcp=use_virtual_wifi_tcp,
            auto_connect=True,
            is_ap=True,
            ap_id=self.ap_id,
            ipv4_subnet=ipv4_subnet,
            ipv6_prefix=ipv6_prefix,
        )
        self.wifi_capability = own_wifi_cap
        self.capabilities.append(self.wifi_capability)
      if not self.ssid:
        self.ssid = self.get_wifi_ssid()
      if not self.password:
        self.password = self.get_wifi_password()
      if self.wifi_capability.use_virtual_wifi_tcp:
        known_ap_ids = self._registered_ap_ids()
        ap_state = WiFiCapability.register_virtual_ap(
            ssid=self.ssid,
            psk=self.password,
            ap_id=self.ap_id,
            frequency=self.frequency,
            channel=self.channel,
            signal=self.signal,
            bssid=self.bssid,
            ipv4_subnet=ipv4_subnet,
            ipv4_addr=ipv4_addr,
            ipv4_gateway=ipv4_gateway,
            ipv6_prefix=ipv6_prefix,
            ipv6_addr=ipv6_addr,
            ipv6_gateway=ipv6_gateway,
        )
        if ap_state is not None:
          if ap_state.ap_id not in known_ap_ids:
            new_ap_id = ap_state.ap_id
          self._apply_ap_state(ap_state)
          if hasattr(self.wifi_capability, "bind_ap_state"):
            self.wifi_capability.bind_ap_state(ap_state)
    except BaseException:
      # The caller owns the capabilities it passed in; release only the AP
      # registration and the WiFiCapability created by this constructor.
      server = getattr(WiFiCapability, "_SHARED_VIRTUAL_SERVER", None)
      if new_ap_id is not None and server is not None:
        try:
          server.unregister_ap(new_ap_id)
        except Exception as exc:  # pylint: disable=broad-exception-caught
          self.logger.debug("unregister_ap(%s) failed: %s", new_ap_id, exc)
      if own_wifi_cap is not None:
        try:
          own_wifi_cap.disable_capability(self)
        except Exception as exc:  # pylint: disable=broad-exception-caught
          self.logger.debug("WiFiCapability rollback failed: %s", exc)
      raise

  @staticmethod
  def _registered_ap_ids():
    """Returns the AP ids already registered on the shared Wi-Fi server."""
    server = getattr(WiFiCapability, "_SHARED_VIRTUAL_SERVER", None)
    if server is None or not hasattr(server, "list_aps"):
      return set()
    return {getattr(ap, "ap_id", None) for ap in server.list_aps()}

  def _apply_ap_state(self, ap_state) -> None:
    """Stores resolved AP identity, RF, and subnet parameters from ap_state."""
    self.ap_id = ap_state.ap_id
    self.bssid = ap_state.bssid
    self.channel = ap_state.channel
    self.frequency = ap_state.frequency
    self.signal = ap_state.signal
    self.ipv4_subnet = ap_state.ipv4_subnet
    self.ipv4_gateway = ap_state.ipv4_gateway
    self.ipv4_addr = ap_state.ipv4_addr
    self.ipv6_prefix = ap_state.ipv6_prefix
    self.ipv6_gateway = ap_state.ipv6_gateway
    self.ipv6_addr = ap_state.ipv6_addr

  @staticmethod
  def _resolve_ap_base_image(docker_client, requested_image):
    try:
      docker_client.images.get(requested_image)
      return requested_image
    except Exception:  # pylint: disable=broad-exception-caught
      fallback = os.environ.get("CIRQUE_BASE_IMAGE") or os.environ.get(
          "CHIP_CIRQUE_BASE_IMAGE"
      )
      candidates = [fallback] if fallback else []
      candidates.extend((
          "cirque-device-base:latest",
          "cirque-virtual-rf-node:latest",
          "generic_node_image",
      ))
      for cand in candidates:
        try:
          docker_client.images.get(cand)
          return cand
        except Exception:
          continue
      return fallback or "cirque-device-base:latest"

  def __del__(self):
    if sys.meta_path is None:
      return
    if hasattr(self, "container") and self.container:
      try:
        self.stop()
      except Exception as exc:  # pylint: disable=broad-exception-caught
        if hasattr(self, "logger") and self.logger:
          self.logger.debug("WiFiAPNode __del__ teardown failed: %s", exc)

  @property
  def type(self):
    return "wifi_ap"

  @property
  def description(self):
    return {
        "type": "wifi_ap",
        "ap_id": self.ap_id,
        "ssid": self.ssid,
        "psk": self.password,
        "bssid": self.bssid,
        "channel": self.channel,
        "frequency": self.frequency,
        "ipv4_addr": self.ipv4_addr,
        "ipv4_subnet": self.ipv4_subnet,
        "ipv6_addr": self.ipv6_addr,
        "ipv6_prefix": self.ipv6_prefix,
    }

  def stop(self):
    self._teardown()
    if hasattr(self, "container") and self.container:
      try:
        self.container.stop(timeout=0)
      except Exception as exc:  # pylint: disable=broad-exception-caught
        self.logger.warning(
            "WiFiAPNode container stop failed (continuing cleanup): %s", exc
        )
      try:
        self.container.remove(force=True)
      except Exception as exc:  # pylint: disable=broad-exception-caught
        self.logger.debug("WiFiAPNode container remove failed: %s", exc)
      self.container = None

  def run(self):
    kwargs = {"stdin_open": True, "cap_add": ["NET_ADMIN"]}

    if self.container_name:
      kwargs.update({"name": self.container_name})

    super().run(**kwargs)
    try:
      self._start_access_point()
    except BaseException:
      self._stop_after_failed_run()
      raise

  def _start_access_point(self):
    """Registers the AP or starts hostapd/dnsmasq in a started container."""
    self.logger.info("Creating WiFi AP node: %s", self.name)
    if self.wifi_capability.use_virtual_wifi_tcp:
      ap_state = WiFiCapability.register_virtual_ap(
          ssid=self.ssid,
          psk=self.password,
          ap_id=self.ap_id or self.name or "ap0",
          frequency=self.frequency,
          channel=self.channel,
          signal=self.signal,
          bssid=self.bssid,
          ipv4_subnet=self.ipv4_subnet,
          ipv4_addr=self.ipv4_addr,
          ipv4_gateway=self.ipv4_gateway,
          ipv6_prefix=self.ipv6_prefix,
          ipv6_addr=self.ipv6_addr,
          ipv6_gateway=self.ipv6_gateway,
      )
      if ap_state is not None:
        self._apply_ap_state(ap_state)
        if hasattr(self.wifi_capability, "bind_ap_state"):
          self.wifi_capability.bind_ap_state(ap_state)
      try:
        self._setup_network_forward_rules()
      except Exception as exc:  # pylint: disable=broad-exception-caught
        self.logger.debug(
            "Forward rule setup skipped in virtual Wi-Fi: %s", exc
        )
      return

    self._setup_namespace_networking_env()
    self._setup_network_forward_rules()
    self._update_hostapd_ssid()
    self._update_hostapd_password()
    self._run_hostapd()
    self._run_dnsmasq()
    utils.sleep_time(self.logger, 2, "creating WiFi AP node")

  def get_wifi_ssid(self):
    return (
        self.ssid
        if self.ssid
        else "-".join(
            ["wifiap", "".join(random.choice(CHAR_SRC) for _ in range(5))]
        )
    )

  def get_wifi_password(self):
    return (
        self.password
        if self.password
        else "".join(random.choice(CHAR_SRC) for _ in range(8))
    )

  def _run_hostapd(self):
    ret = self.container.exec_run(
        "/usr/sbin/hostapd -B /etc/hostapd/hostapd.conf"
    )
    if ret.exit_code != 0:
      raise ContainerExecError("unable to start up hostapd server!!")

  def _run_dnsmasq(self):
    ret = self.container.exec_run("/usr/sbin/dnsmasq -C /etc/dnsmasq.conf")
    if ret.exit_code != 0:
      raise ContainerExecError("unable to start up dnsmasq server!!")

  def _setup_namespace_networking_env(self):
    net4 = ipaddress.IPv4Network(self.ipv4_subnet, strict=False)
    network_commands = [
        "ip addr flush dev wlan0",
        f"ip addr add {self.ipv4_addr}/{net4.prefixlen} dev wlan0",
    ]

    for command in network_commands:
      ret = utils.netns_run(self.logger, command, self.name)
      if ret.returncode != 0:
        raise IpNetnsExecError(
            "failed to run cmd: {}\n {}".format(command, ret.stderr)
        )

    ret = self.container.exec_run(
        f"route add -net {net4.network_address} netmask {net4.netmask}"
        f" gw {self.ipv4_addr}"
    )
    if ret.exit_code != 0:
      raise ContainerExecError("unable to set default gw for wlan0")

  def _setup_network_forward_rules(self):
    forward_rules = [
        "iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE",
        (
            "iptables -A FORWARD -i eth0 -o wlan0 -m "
            "state --state RELATED,ESTABLISHED -j ACCEPT"
        ),
        "iptables -A FORWARD -i wlan0 -o eth0 -j ACCEPT",
    ]
    batched_cmd = 'sh -c "' + " && ".join(forward_rules) + '"'
    ret = self.container.exec_run(batched_cmd)
    if ret.exit_code != 0 and not self.wifi_capability.use_virtual_wifi_tcp:
      raise ContainerExecError(
          "unable to set forward rules: {}".format(batched_cmd)
      )

  _HOSTAPD_CONF_PATH = "/etc/hostapd/hostapd.conf"

  @staticmethod
  def _validate_hostapd_value(value, label):
    if not isinstance(value, str) or not value:
      raise ValueError(
          "Invalid Wi-Fi AP {}: must be a non-empty string".format(label)
      )
    if any(ch in value for ch in ("\r", "\n", "\x00")):
      raise ValueError(
          "Invalid Wi-Fi AP {}: control characters are not allowed".format(
              label
          )
      )

  def _update_hostapd_field(self, key, value, label):
    self._validate_hostapd_value(value, label)
    script = (
        'key="$1"; val="$2"; conf="$3"; tmp="${conf}.tmp.$$"; found=0; '
        'while IFS= read -r line || [ -n "$line" ]; do '
        '  case "$line" in '
        '    "${key}="*) printf "%s=%s\\n" "$key" "$val"; found=1 ;; '
        '    *) printf "%s\\n" "$line" ;; '
        '  esac; '
        'done < "$conf" > "$tmp" && '
        '{ [ "$found" -eq 1 ] || printf "%s=%s\\n" "$key" "$val" >> "$tmp"; }'
        ' && mv "$tmp" "$conf" || { rm -f "$tmp"; exit 1; }'
    )
    ret = self.container.exec_run(
        ["sh", "-c", script, "_", key, value, self._HOSTAPD_CONF_PATH]
    )
    if ret.exit_code != 0:
      raise ContainerExecError(
          "failed to set wifi ap {}: {}".format(label, value)
      )

  def _update_hostapd_ssid(self):
    self._update_hostapd_field("ssid", self.ssid, "ssid")

  def _update_hostapd_password(self):
    self._update_hostapd_field("wpa_passphrase", self.password, "password")

  def _teardown(self):
    if getattr(self, "_capabilities_released", False):
      return
    self._capabilities_released = True
    if not self.wifi_capability.use_virtual_wifi_tcp:
      try:
        self.logger.info("stopping hostapd...")
        self.container.exec_run(["killall", "hostapd"])
        self.logger.info("stopping dnsmasq...")
        self.container.exec_run(["killall", "dnsmasq"])
      except Exception as exc:  # pylint: disable=broad-exception-caught
        self.logger.warning("WiFiAPNode daemon teardown failed: %s", exc)
    elif (
        self.ap_id
        and getattr(WiFiCapability, "_SHARED_VIRTUAL_SERVER", None) is not None
    ):
      try:
        WiFiCapability._SHARED_VIRTUAL_SERVER.unregister_ap(self.ap_id)
      except Exception as exc:  # pylint: disable=broad-exception-caught
        self.logger.warning("WiFiAPNode unregister_ap failed: %s", exc)
    caps = list(self.capabilities)
    if self.wifi_capability is not None and self.wifi_capability not in caps:
      caps.append(self.wifi_capability)
    for capability in caps:
      try:
        capability.disable_capability(self)
      except Exception as exc:  # pylint: disable=broad-exception-caught
        self.logger.warning(
            "Failed to disable capability %s: %s",
            getattr(capability, "name", capability.__class__.__name__),
            exc,
        )

  _WiFiAPNode__run_hostapd = _run_hostapd
  _WiFiAPNode__run_dnsmasq = _run_dnsmasq
  _WiFiAPNode__setup_namespace_networking_env = _setup_namespace_networking_env
  _WiFiAPNode__setup_network_forward_rules = _setup_network_forward_rules
  _WiFiAPNode__update_hostapd_ssid = _update_hostapd_ssid
  _WiFiAPNode__update_hostapd_password = _update_hostapd_password
  _WiFiAPNode__teardown = _teardown
