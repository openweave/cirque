---- MODULE MultiApL2L3Protocol ----
EXTENDS Naturals, FiniteSets

APs == {"ap1", "ap2"}
Stations == {"sta1", "sta2"}
NONE == "NONE"

ApSubnet4(a) == IF a = "ap1" THEN "sub1" ELSE "sub2"
ApPrefix6(a) == IF a = "ap1" THEN "pfx1" ELSE "pfx2"

VARIABLES sta_state, sta_ap, prev_ap, mac_table, dhcp_leases
VARIABLES sta_ipv4, sta_ipv6, last_l2_src, last_l2_dst_set, last_l2_ap

vars == <<
  sta_state,
  sta_ap,
  prev_ap,
  mac_table,
  dhcp_leases,
  sta_ipv4,
  sta_ipv6,
  last_l2_src,
  last_l2_dst_set,
  last_l2_ap
>>

Init ==
  /\ sta_state = [s \in Stations |-> "disconnected"]
  /\ sta_ap = [s \in Stations |-> NONE]
  /\ prev_ap = [s \in Stations |-> NONE]
  /\ mac_table = [a \in APs |-> [s \in Stations |-> FALSE]]
  /\ dhcp_leases = [a \in APs |-> [s \in Stations |-> FALSE]]
  /\ sta_ipv4 = [s \in Stations |-> NONE]
  /\ sta_ipv6 = [s \in Stations |-> NONE]
  /\ last_l2_src = NONE
  /\ last_l2_dst_set = {}
  /\ last_l2_ap = NONE

ClearStationBindings(s) ==
  /\ sta_ipv4' = [sta_ipv4 EXCEPT ![s] = NONE]
  /\ sta_ipv6' = [sta_ipv6 EXCEPT ![s] = NONE]
  /\ mac_table' = [a \in APs |-> [mac_table[a] EXCEPT ![s] = FALSE]]
  /\ dhcp_leases' = [a \in APs |-> [dhcp_leases[a] EXCEPT ![s] = FALSE]]
  /\ last_l2_src' = NONE
  /\ last_l2_dst_set' = {}
  /\ last_l2_ap' = NONE

InitiateAuth(s, a) ==
  /\ sta_state[s] = "disconnected"
  /\ sta_ap[s] = NONE
  /\ sta_ipv4[s] = NONE
  /\ sta_ipv6[s] = NONE
  /\ sta_state' = [sta_state EXCEPT ![s] = "authenticating"]
  /\ sta_ap' = [sta_ap EXCEPT ![s] = a]
  /\ last_l2_src' = NONE
  /\ last_l2_dst_set' = {}
  /\ last_l2_ap' = NONE
  /\ UNCHANGED <<prev_ap, mac_table, dhcp_leases, sta_ipv4, sta_ipv6>>

CompleteAuth(s) ==
  /\ sta_state[s] = "authenticating"
  /\ sta_ap[s] \in APs
  /\ sta_state' = [sta_state EXCEPT ![s] = "completed"]
  /\ mac_table' = [mac_table EXCEPT ![sta_ap[s]][s] = TRUE]
  /\ last_l2_src' = NONE
  /\ last_l2_dst_set' = {}
  /\ last_l2_ap' = NONE
  /\ UNCHANGED <<sta_ap, prev_ap, dhcp_leases, sta_ipv4, sta_ipv6>>

AuthFail(s) ==
  /\ sta_state[s] = "authenticating"
  /\ sta_state' = [sta_state EXCEPT ![s] = "disconnected"]
  /\ sta_ap' = [sta_ap EXCEPT ![s] = NONE]
  /\ ClearStationBindings(s)
  /\ UNCHANGED <<prev_ap>>

AcquireDhcpLease(s) ==
  /\ sta_state[s] = "completed"
  /\ sta_ap[s] \in APs
  /\ sta_ipv4[s] = NONE
  /\ sta_ipv4' = [sta_ipv4 EXCEPT ![s] = ApSubnet4(sta_ap[s])]
  /\ dhcp_leases' = [dhcp_leases EXCEPT ![sta_ap[s]][s] = TRUE]
  /\ last_l2_src' = NONE
  /\ last_l2_dst_set' = {}
  /\ last_l2_ap' = NONE
  /\ UNCHANGED <<sta_state, sta_ap, prev_ap, mac_table, sta_ipv6>>

ReceiveRaPrefix(s) ==
  /\ sta_state[s] = "completed"
  /\ sta_ap[s] \in APs
  /\ sta_ipv6[s] = NONE
  /\ sta_ipv6' = [sta_ipv6 EXCEPT ![s] = ApPrefix6(sta_ap[s])]
  /\ last_l2_src' = NONE
  /\ last_l2_dst_set' = {}
  /\ last_l2_ap' = NONE
  /\ UNCHANGED <<sta_state, sta_ap, prev_ap, mac_table, dhcp_leases, sta_ipv4>>

RelayBroadcast(s) ==
  /\ sta_state[s] = "completed"
  /\ sta_ap[s] \in APs
  /\ LET a == sta_ap[s]
         peers == {d \in Stations \ {s} : sta_state[d] = "completed" /\ sta_ap[d] = a}
     IN
       /\ mac_table' = [mac_table EXCEPT ![a][s] = TRUE]
       /\ last_l2_src' = s
       /\ last_l2_dst_set' = peers
       /\ last_l2_ap' = a
  /\ UNCHANGED <<sta_state, sta_ap, prev_ap, dhcp_leases, sta_ipv4, sta_ipv6>>

RelayUnicast(s, d) ==
  /\ s /= d
  /\ sta_state[s] = "completed"
  /\ sta_ap[s] \in APs
  /\ mac_table[sta_ap[s]][d]
  /\ sta_state[d] = "completed"
  /\ sta_ap[d] = sta_ap[s]
  /\ mac_table' = [mac_table EXCEPT ![sta_ap[s]][s] = TRUE]
  /\ last_l2_src' = s
  /\ last_l2_dst_set' = {d}
  /\ last_l2_ap' = sta_ap[s]
  /\ UNCHANGED <<sta_state, sta_ap, prev_ap, dhcp_leases, sta_ipv4, sta_ipv6>>

DisconnectStation(s) ==
  /\ sta_state[s] \in {"authenticating", "completed"}
  /\ prev_ap' = [prev_ap EXCEPT ![s] = IF sta_state[s] = "completed" THEN sta_ap[s] ELSE prev_ap[s]]
  /\ sta_state' = [sta_state EXCEPT ![s] = "disconnected"]
  /\ sta_ap' = [sta_ap EXCEPT ![s] = NONE]
  /\ ClearStationBindings(s)

SwitchAp(s, new_ap) ==
  /\ sta_state[s] = "completed"
  /\ sta_ap[s] \in APs
  /\ new_ap /= sta_ap[s]
  /\ prev_ap' = [prev_ap EXCEPT ![s] = sta_ap[s]]
  /\ sta_state' = [sta_state EXCEPT ![s] = "authenticating"]
  /\ sta_ap' = [sta_ap EXCEPT ![s] = new_ap]
  /\ ClearStationBindings(s)

RevertToPrevAp(s) ==
  /\ sta_state[s] = "authenticating"
  /\ prev_ap[s] \in APs
  /\ sta_ap[s] /= prev_ap[s]
  /\ sta_state' = [sta_state EXCEPT ![s] = "authenticating"]
  /\ sta_ap' = [sta_ap EXCEPT ![s] = prev_ap[s]]
  /\ ClearStationBindings(s)
  /\ UNCHANGED <<prev_ap>>

Next ==
  \E s \in Stations :
    \/ (\E a \in APs : InitiateAuth(s, a) \/ SwitchAp(s, a))
    \/ CompleteAuth(s)
    \/ AuthFail(s)
    \/ AcquireDhcpLease(s)
    \/ ReceiveRaPrefix(s)
    \/ RelayBroadcast(s)
    \/ (\E d \in Stations : RelayUnicast(s, d))
    \/ DisconnectStation(s)
    \/ RevertToPrevAp(s)

TypeInvariant ==
  /\ sta_state \in [Stations -> {"disconnected", "authenticating", "completed"}]
  /\ sta_ap \in [Stations -> APs \cup {NONE}]
  /\ prev_ap \in [Stations -> APs \cup {NONE}]
  /\ mac_table \in [APs -> [Stations -> BOOLEAN]]
  /\ dhcp_leases \in [APs -> [Stations -> BOOLEAN]]
  /\ sta_ipv4 \in [Stations -> {"NONE", "sub1", "sub2"}]
  /\ sta_ipv6 \in [Stations -> {"NONE", "pfx1", "pfx2"}]
  /\ last_l2_src \in Stations \cup {NONE}
  /\ last_l2_dst_set \in SUBSET Stations
  /\ last_l2_ap \in APs \cup {NONE}

StrictL2BssIsolation ==
  /\ (last_l2_src /= NONE =>
        /\ sta_state[last_l2_src] = "completed"
        /\ sta_ap[last_l2_src] = last_l2_ap
        /\ \A d \in last_l2_dst_set :
             /\ d /= last_l2_src
             /\ sta_state[d] = "completed"
             /\ sta_ap[d] = sta_ap[last_l2_src]
             /\ sta_ap[d] = last_l2_ap)
  /\ \A a \in APs : \A s \in Stations :
       mac_table[a][s] => (sta_state[s] = "completed" /\ sta_ap[s] = a)

PerApL3SubnetIsolation ==
  /\ \A s \in Stations :
       (sta_ipv4[s] /= NONE =>
          sta_state[s] = "completed" /\ sta_ap[s] \in APs /\ sta_ipv4[s] = ApSubnet4(sta_ap[s]))
  /\ \A s \in Stations :
       (sta_ipv6[s] /= NONE =>
          sta_state[s] = "completed" /\ sta_ap[s] \in APs /\ sta_ipv6[s] = ApPrefix6(sta_ap[s]))
  /\ \A s1 \in Stations : \A s2 \in Stations :
       (sta_ap[s1] /= sta_ap[s2]) =>
         /\ (sta_ipv4[s1] = NONE \/ sta_ipv4[s2] = NONE \/ sta_ipv4[s1] /= sta_ipv4[s2])
         /\ (sta_ipv6[s1] = NONE \/ sta_ipv6[s2] = NONE \/ sta_ipv6[s1] /= sta_ipv6[s2])
  /\ \A a \in APs : \A s \in Stations :
       dhcp_leases[a][s] => (sta_state[s] = "completed" /\ sta_ap[s] = a)

CleanSwitchRevertNoStaleIp ==
  /\ \A s \in Stations :
       (sta_state[s] /= "completed") => (sta_ipv4[s] = NONE /\ sta_ipv6[s] = NONE)
  /\ \A s \in Stations :
       (sta_state[s] = "completed" /\ prev_ap[s] /= NONE /\ sta_ap[s] /= prev_ap[s]) =>
         (sta_ipv4[s] /= ApSubnet4(prev_ap[s]) /\ sta_ipv6[s] /= ApPrefix6(prev_ap[s]))
====
