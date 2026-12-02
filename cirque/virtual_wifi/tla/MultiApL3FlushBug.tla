---- MODULE MultiApL3FlushBug ----
EXTENDS Naturals, FiniteSets, Sequences

CONSTANT MaxOpSeq

APs == {"ap1", "ap2"}
Nets == {"net1", "net2"}
Prefixes == {"pfx1", "pfx2"}
NONE == "none"

NetTarget(n) == IF n = "net1" THEN "ap1" ELSE "ap2"
ApPrefix(a) == IF a = "ap1" THEN "pfx1" ELSE "pfx2"

VARIABLES dbus_state, current_network, configured_nets, op_seq, srv_state, srv_ap
VARIABLES wlan0_l3_ap, wlan0_v6_routes, worker_q, worker_phase, worker_seq, worker_ap
VARIABLES snap_prev_ap, snap_prev_v6

vars == <<
  dbus_state,
  current_network,
  configured_nets,
  op_seq,
  srv_state,
  srv_ap,
  wlan0_l3_ap,
  wlan0_v6_routes,
  worker_q,
  worker_phase,
  worker_seq,
  worker_ap,
  snap_prev_ap,
  snap_prev_v6
>>

Init ==
  /\ dbus_state = "disconnected"
  /\ current_network = "/"
  /\ configured_nets = {"net1", "net2"}
  /\ op_seq = 0
  /\ srv_state = "disconnected"
  /\ srv_ap = NONE
  /\ wlan0_l3_ap = NONE
  /\ wlan0_v6_routes = {}
  /\ worker_q = << >>
  /\ worker_phase = "idle"
  /\ worker_seq = 0
  /\ worker_ap = NONE
  /\ snap_prev_ap = NONE
  /\ snap_prev_v6 = NONE

SelectNetwork(n) ==
  /\ n \in configured_nets
  /\ op_seq < MaxOpSeq
  /\ Len(worker_q) < 3
  /\ op_seq' = op_seq + 1
  /\ current_network' = n
  /\ dbus_state' = "associating"
  /\ worker_q' = Append(worker_q, [kind |-> "conn", seq |-> op_seq + 1, ap |-> NetTarget(n)])
  /\ UNCHANGED <<
       configured_nets, srv_state, srv_ap, wlan0_l3_ap, wlan0_v6_routes,
       worker_phase, worker_seq, worker_ap, snap_prev_ap, snap_prev_v6
     >>

(* Bug 1: Disconnect synchronously calls server.disconnect_station (wiping srv_ap := NONE)
   without saving (last_ap_id, last_v6_prefix) or pending_l3_flush. *)
Disconnect ==
  /\ op_seq < MaxOpSeq
  /\ Len(worker_q) < 3
  /\ op_seq' = op_seq + 1
  /\ dbus_state' = "disconnected"
  /\ srv_state' = "disconnected"
  /\ srv_ap' = NONE
  /\ worker_q' = Append(worker_q, [kind |-> "disc", seq |-> op_seq + 1, ap |-> NONE])
  /\ UNCHANGED <<
       current_network, configured_nets, wlan0_l3_ap, wlan0_v6_routes,
       worker_phase, worker_seq, worker_ap, snap_prev_ap, snap_prev_v6
     >>

(* Bug 2: RemoveAllNetworks bumps op_seq unconditionally, but only schedules
   cleanup if dbus_state /= "disconnected" (skipping cleanup if Disconnect preempted). *)
RemoveAllNetworks ==
  /\ configured_nets /= {}
  /\ op_seq < MaxOpSeq
  /\ Len(worker_q) < 3
  /\ configured_nets' = {}
  /\ current_network' = "/"
  /\ op_seq' = op_seq + 1
  /\ dbus_state' = "disconnected"
  /\ IF dbus_state /= "disconnected"
       THEN /\ srv_state' = "disconnected"
            /\ srv_ap' = NONE
            /\ worker_q' = Append(worker_q, [kind |-> "disc", seq |-> op_seq + 1, ap |-> NONE])
       ELSE UNCHANGED <<srv_state, srv_ap, worker_q>>
  /\ UNCHANGED <<
       wlan0_l3_ap, wlan0_v6_routes,
       worker_phase, worker_seq, worker_ap, snap_prev_ap, snap_prev_v6
     >>

(* Worker pops disconnect: reads srv_ap (already NONE!), so v6 prefix route leaks!
   And if op_seq was preempted by SelectNetwork, skips disconnect completely! *)
WorkerRunDisconnect ==
  /\ worker_phase = "idle"
  /\ Len(worker_q) > 0
  /\ Head(worker_q).kind = "disc"
  /\ worker_q' = Tail(worker_q)
  /\ IF Head(worker_q).seq = op_seq
       THEN /\ wlan0_l3_ap' = NONE
            /\ wlan0_v6_routes' = (IF srv_ap /= NONE THEN wlan0_v6_routes \ {ApPrefix(srv_ap)} ELSE wlan0_v6_routes)
            /\ srv_state' = "disconnected"
            /\ srv_ap' = NONE
       ELSE UNCHANGED <<srv_state, srv_ap, wlan0_l3_ap, wlan0_v6_routes>>
  /\ UNCHANGED <<
       dbus_state, current_network, configured_nets, op_seq,
       worker_phase, worker_seq, worker_ap, snap_prev_ap, snap_prev_v6
     >>

(* Worker pops connect: reads srv_ap (already NONE if Disconnect preempted!) *)
WorkerStartConnect ==
  /\ worker_phase = "idle"
  /\ Len(worker_q) > 0
  /\ Head(worker_q).kind = "conn"
  /\ LET item == Head(worker_q)
     IN
       /\ worker_q' = Tail(worker_q)
       /\ IF item.seq = op_seq
            THEN /\ worker_phase' = "handshaking"
                 /\ worker_seq' = item.seq
                 /\ worker_ap' = item.ap
                 /\ snap_prev_ap' = srv_ap
                 /\ snap_prev_v6' = (IF srv_ap /= NONE THEN ApPrefix(srv_ap) ELSE NONE)
                 /\ srv_ap' = item.ap
                 /\ srv_state' = "completed"
            ELSE UNCHANGED <<
                   worker_phase, worker_seq, worker_ap,
                   snap_prev_ap, snap_prev_v6, srv_ap, srv_state
                 >>
  /\ UNCHANGED <<
       dbus_state, current_network, configured_nets, op_seq,
       wlan0_l3_ap, wlan0_v6_routes
     >>

(* Bug 3: Step 7 only flushes if snap_prev_ap /= NONE /\ snap_prev_ap /= worker_ap.
   When Disconnect preempted op_seq, snap_prev_ap = NONE, so L3 flush is bypassed! *)
WorkerCommitConnect ==
  /\ worker_phase = "handshaking"
  /\ LET need_flush == (snap_prev_ap /= NONE /\ snap_prev_ap /= worker_ap)
         flushed_routes == (IF need_flush THEN (wlan0_v6_routes \ {snap_prev_v6}) ELSE wlan0_v6_routes)
     IN
       /\ wlan0_l3_ap' = worker_ap
       /\ wlan0_v6_routes' = flushed_routes \cup {ApPrefix(worker_ap)}
  /\ dbus_state' = (IF op_seq = worker_seq THEN "completed" ELSE dbus_state)
  /\ worker_phase' = "idle"
  /\ worker_seq' = 0
  /\ worker_ap' = NONE
  /\ snap_prev_ap' = NONE
  /\ snap_prev_v6' = NONE
  /\ UNCHANGED <<current_network, configured_nets, op_seq, srv_state, srv_ap, worker_q>>

Terminating ==
  /\ op_seq = MaxOpSeq
  /\ Len(worker_q) = 0
  /\ worker_phase = "idle"
  /\ UNCHANGED vars

Next ==
  \/ (\E n \in Nets : SelectNetwork(n))
  \/ Disconnect
  \/ RemoveAllNetworks
  \/ WorkerRunDisconnect
  \/ WorkerStartConnect
  \/ WorkerCommitConnect
  \/ Terminating

TypeInvariant ==
  /\ dbus_state \in {"disconnected", "associating", "completed"}
  /\ current_network \in {"/"} \cup Nets
  /\ configured_nets \subseteq Nets
  /\ op_seq \in 0..MaxOpSeq
  /\ srv_state \in {"disconnected", "completed"}
  /\ srv_ap \in {NONE} \cup APs
  /\ wlan0_l3_ap \in {NONE} \cup APs
  /\ wlan0_v6_routes \subseteq Prefixes
  /\ worker_phase \in {"idle", "handshaking"}
  /\ worker_seq \in 0..MaxOpSeq
  /\ worker_ap \in {NONE} \cup APs

Quiescent == Len(worker_q) = 0 /\ worker_phase = "idle"

NoStaleL3OnQuiescentDisconnect ==
  (Quiescent /\ dbus_state = "disconnected") =>
    (wlan0_l3_ap = NONE /\ wlan0_v6_routes = {})

NoStaleL3OnQuiescentConnect ==
  (Quiescent /\ dbus_state = "completed" /\ current_network /= "/") =>
    (wlan0_l3_ap = NetTarget(current_network)
     /\ wlan0_v6_routes = {ApPrefix(NetTarget(current_network))})

PrefixRouteBoundedInvariant ==
  Quiescent => (Cardinality(wlan0_v6_routes) <= 1)

====
