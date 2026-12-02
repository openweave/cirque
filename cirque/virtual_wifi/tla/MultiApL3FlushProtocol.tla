---- MODULE MultiApL3FlushProtocol ----
EXTENDS Naturals, FiniteSets, Sequences

CONSTANT MaxOpSeq

APs == {"ap1", "ap2"}
Nets == {"net1", "net2"}
Prefixes == {"pfx1", "pfx2"}
NONE == "none"

NetTarget(n) == IF n = "net1" THEN "ap1" ELSE "ap2"
ApPrefix(a) == IF a = "ap1" THEN "pfx1" ELSE "pfx2"

VARIABLES dbus_state, current_network, configured_nets, op_seq, srv_state, srv_ap
VARIABLES wlan0_l3_ap, wlan0_v6_routes, last_ap_id, last_v6_prefix, pending_l3_flush, l3_disc_gen
VARIABLES worker_q, worker_phase, worker_seq, worker_ap
VARIABLES snap_last_ap, snap_last_v6, snap_pending, snap_disc_gen, spurious_same_ap_flush

vars == <<
  dbus_state,
  current_network,
  configured_nets,
  op_seq,
  srv_state,
  srv_ap,
  wlan0_l3_ap,
  wlan0_v6_routes,
  last_ap_id,
  last_v6_prefix,
  pending_l3_flush,
  l3_disc_gen,
  worker_q,
  worker_phase,
  worker_seq,
  worker_ap,
  snap_last_ap,
  snap_last_v6,
  snap_pending,
  snap_disc_gen,
  spurious_same_ap_flush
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
  /\ last_ap_id = NONE
  /\ last_v6_prefix = NONE
  /\ pending_l3_flush = FALSE
  /\ l3_disc_gen = 0
  /\ worker_q = << >>
  /\ worker_phase = "idle"
  /\ worker_seq = 0
  /\ worker_ap = NONE
  /\ snap_last_ap = NONE
  /\ snap_last_v6 = NONE
  /\ snap_pending = FALSE
  /\ snap_disc_gen = 0
  /\ spurious_same_ap_flush = FALSE

(* D-Bus / ctrl_iface: SelectNetwork(n) *)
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
       last_ap_id, last_v6_prefix, pending_l3_flush, l3_disc_gen,
       worker_phase, worker_seq, worker_ap,
       snap_last_ap, snap_last_v6, snap_pending, snap_disc_gen,
       spurious_same_ap_flush
     >>

(* D-Bus / ctrl_iface: Disconnect *)
Disconnect ==
  /\ op_seq < MaxOpSeq
  /\ Len(worker_q) < 3
  /\ op_seq' = op_seq + 1
  /\ dbus_state' = "disconnected"
  /\ srv_state' = "disconnected"
  /\ srv_ap' = NONE
  /\ l3_disc_gen' = (IF l3_disc_gen < MaxOpSeq THEN l3_disc_gen + 1 ELSE l3_disc_gen)
  /\ last_ap_id' = (IF srv_ap /= NONE /\ last_ap_id = NONE THEN srv_ap ELSE last_ap_id)
  /\ last_v6_prefix' = (IF srv_ap /= NONE /\ last_ap_id = NONE THEN ApPrefix(srv_ap) ELSE last_v6_prefix)
  /\ pending_l3_flush' = (IF (srv_ap /= NONE /\ last_ap_id = NONE) \/ last_ap_id /= NONE \/ dbus_state /= "disconnected" THEN TRUE ELSE pending_l3_flush)
  /\ worker_q' = Append(worker_q, [kind |-> "disc", seq |-> op_seq + 1, ap |-> NONE])
  /\ UNCHANGED <<
       current_network, configured_nets, wlan0_l3_ap, wlan0_v6_routes,
       worker_phase, worker_seq, worker_ap,
       snap_last_ap, snap_last_v6, snap_pending, snap_disc_gen,
       spurious_same_ap_flush
     >>

(* D-Bus / ctrl_iface: RemoveNetwork(n) when n is current_network and teardown needed *)
RemoveCurrentNetworkActive(n) ==
  /\ n \in configured_nets
  /\ current_network = n
  /\ (dbus_state /= "disconnected" \/ pending_l3_flush = TRUE)
  /\ op_seq < MaxOpSeq
  /\ Len(worker_q) < 3
  /\ configured_nets' = configured_nets \ {n}
  /\ current_network' = "/"
  /\ op_seq' = op_seq + 1
  /\ dbus_state' = "disconnected"
  /\ srv_state' = "disconnected"
  /\ srv_ap' = NONE
  /\ l3_disc_gen' = (IF l3_disc_gen < MaxOpSeq THEN l3_disc_gen + 1 ELSE l3_disc_gen)
  /\ last_ap_id' = (IF srv_ap /= NONE /\ last_ap_id = NONE THEN srv_ap ELSE last_ap_id)
  /\ last_v6_prefix' = (IF srv_ap /= NONE /\ last_ap_id = NONE THEN ApPrefix(srv_ap) ELSE last_v6_prefix)
  /\ pending_l3_flush' = (IF (srv_ap /= NONE /\ last_ap_id = NONE) \/ last_ap_id /= NONE \/ dbus_state /= "disconnected" THEN TRUE ELSE pending_l3_flush)
  /\ worker_q' = Append(worker_q, [kind |-> "disc", seq |-> op_seq + 1, ap |-> NONE])
  /\ UNCHANGED <<
       wlan0_l3_ap, wlan0_v6_routes,
       worker_phase, worker_seq, worker_ap,
       snap_last_ap, snap_last_v6, snap_pending, snap_disc_gen,
       spurious_same_ap_flush
     >>

RemoveCurrentNetworkIdle(n) ==
  /\ n \in configured_nets
  /\ current_network = n
  /\ dbus_state = "disconnected"
  /\ pending_l3_flush = FALSE
  /\ op_seq < MaxOpSeq
  /\ configured_nets' = configured_nets \ {n}
  /\ current_network' = "/"
  /\ op_seq' = op_seq + 1
  /\ UNCHANGED <<
       dbus_state, srv_state, srv_ap, wlan0_l3_ap, wlan0_v6_routes,
       last_ap_id, last_v6_prefix, pending_l3_flush, l3_disc_gen,
       worker_q, worker_phase, worker_seq, worker_ap,
       snap_last_ap, snap_last_v6, snap_pending, snap_disc_gen,
       spurious_same_ap_flush
     >>

(* D-Bus: RemoveAllNetworks *)
RemoveAllNetworksActive ==
  /\ configured_nets /= {}
  /\ (dbus_state /= "disconnected" \/ pending_l3_flush = TRUE)
  /\ op_seq < MaxOpSeq
  /\ Len(worker_q) < 3
  /\ configured_nets' = {}
  /\ current_network' = "/"
  /\ op_seq' = op_seq + 1
  /\ dbus_state' = "disconnected"
  /\ srv_state' = "disconnected"
  /\ srv_ap' = NONE
  /\ l3_disc_gen' = (IF l3_disc_gen < MaxOpSeq THEN l3_disc_gen + 1 ELSE l3_disc_gen)
  /\ last_ap_id' = (IF srv_ap /= NONE /\ last_ap_id = NONE THEN srv_ap ELSE last_ap_id)
  /\ last_v6_prefix' = (IF srv_ap /= NONE /\ last_ap_id = NONE THEN ApPrefix(srv_ap) ELSE last_v6_prefix)
  /\ pending_l3_flush' = (IF (srv_ap /= NONE /\ last_ap_id = NONE) \/ last_ap_id /= NONE \/ dbus_state /= "disconnected" THEN TRUE ELSE pending_l3_flush)
  /\ worker_q' = Append(worker_q, [kind |-> "disc", seq |-> op_seq + 1, ap |-> NONE])
  /\ UNCHANGED <<
       wlan0_l3_ap, wlan0_v6_routes,
       worker_phase, worker_seq, worker_ap,
       snap_last_ap, snap_last_v6, snap_pending, snap_disc_gen,
       spurious_same_ap_flush
     >>

RemoveAllNetworksIdle ==
  /\ configured_nets /= {}
  /\ dbus_state = "disconnected"
  /\ pending_l3_flush = FALSE
  /\ op_seq < MaxOpSeq
  /\ configured_nets' = {}
  /\ current_network' = "/"
  /\ op_seq' = op_seq + 1
  /\ UNCHANGED <<
       dbus_state, srv_state, srv_ap, wlan0_l3_ap, wlan0_v6_routes,
       last_ap_id, last_v6_prefix, pending_l3_flush, l3_disc_gen,
       worker_q, worker_phase, worker_seq, worker_ap,
       snap_last_ap, snap_last_v6, snap_pending, snap_disc_gen,
       spurious_same_ap_flush
     >>

(* Worker pops disconnect task *)
WorkerRunDisconnect ==
  /\ worker_phase = "idle"
  /\ Len(worker_q) > 0
  /\ Head(worker_q).kind = "disc"
  /\ worker_q' = Tail(worker_q)
  /\ IF Head(worker_q).seq = op_seq
       THEN /\ srv_state' = "disconnected"
            /\ srv_ap' = NONE
            /\ wlan0_l3_ap' = NONE
            /\ wlan0_v6_routes' = wlan0_v6_routes \ {last_v6_prefix}
            /\ last_ap_id' = NONE
            /\ last_v6_prefix' = NONE
            /\ pending_l3_flush' = FALSE
       ELSE UNCHANGED <<
              srv_state, srv_ap, wlan0_l3_ap, wlan0_v6_routes,
              last_ap_id, last_v6_prefix, pending_l3_flush
            >>
  /\ UNCHANGED <<
       dbus_state, current_network, configured_nets, op_seq, l3_disc_gen,
       worker_phase, worker_seq, worker_ap,
       snap_last_ap, snap_last_v6, snap_pending, snap_disc_gen,
       spurious_same_ap_flush
     >>

(* Worker pops connect task: checks op_seq, snapshots L3 state, starts handshake *)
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
                 /\ snap_last_ap' = (IF last_ap_id /= NONE THEN last_ap_id ELSE srv_ap)
                 /\ snap_last_v6' = (IF last_v6_prefix /= NONE THEN last_v6_prefix ELSE (IF srv_ap /= NONE THEN ApPrefix(srv_ap) ELSE NONE))
                 /\ snap_pending' = pending_l3_flush
                 /\ snap_disc_gen' = l3_disc_gen
                 /\ srv_ap' = item.ap
                 /\ srv_state' = "completed"
            ELSE UNCHANGED <<
                   worker_phase, worker_seq, worker_ap,
                   snap_last_ap, snap_last_v6, snap_pending, snap_disc_gen,
                   srv_ap, srv_state
                 >>
  /\ UNCHANGED <<
       dbus_state, current_network, configured_nets, op_seq,
       wlan0_l3_ap, wlan0_v6_routes, last_ap_id, last_v6_prefix,
       pending_l3_flush, l3_disc_gen, spurious_same_ap_flush
     >>

(* Worker Step 7: commit L3 configuration after handshake succeeds *)
WorkerCommitConnect ==
  /\ worker_phase = "handshaking"
  /\ LET need_flush == (snap_pending = TRUE \/ (snap_last_ap /= NONE /\ snap_last_ap /= worker_ap))
     IN
       /\ wlan0_l3_ap' = worker_ap
       /\ wlan0_v6_routes' = (IF need_flush THEN (wlan0_v6_routes \ {snap_last_v6}) ELSE wlan0_v6_routes) \cup {ApPrefix(worker_ap)}
       /\ last_ap_id' = worker_ap
       /\ last_v6_prefix' = ApPrefix(worker_ap)
       /\ pending_l3_flush' = (IF l3_disc_gen = snap_disc_gen THEN FALSE ELSE pending_l3_flush)
       /\ spurious_same_ap_flush' = (IF (snap_pending = FALSE /\ snap_last_ap = worker_ap /\ need_flush) THEN TRUE ELSE spurious_same_ap_flush)
  /\ dbus_state' = (IF op_seq = worker_seq THEN "completed" ELSE dbus_state)
  /\ worker_phase' = "idle"
  /\ worker_seq' = 0
  /\ worker_ap' = NONE
  /\ snap_last_ap' = NONE
  /\ snap_last_v6' = NONE
  /\ snap_pending' = FALSE
  /\ snap_disc_gen' = 0
  /\ UNCHANGED <<
       current_network, configured_nets, op_seq, srv_state, srv_ap, l3_disc_gen,
       worker_q
     >>

(* Worker aborts handshake (_abort_handshake) *)
WorkerAbortConnect ==
  /\ worker_phase = "handshaking"
  /\ wlan0_l3_ap' = (IF (snap_last_ap /= NONE \/ snap_pending = TRUE) THEN NONE ELSE wlan0_l3_ap)
  /\ wlan0_v6_routes' = (IF (snap_last_ap /= NONE \/ snap_pending = TRUE) THEN (wlan0_v6_routes \ {snap_last_v6}) ELSE wlan0_v6_routes)
  /\ pending_l3_flush' = (IF ((snap_last_ap /= NONE \/ snap_pending = TRUE) /\ l3_disc_gen = snap_disc_gen) THEN FALSE ELSE pending_l3_flush)
  /\ last_ap_id' = (IF ((snap_last_ap /= NONE \/ snap_pending = TRUE) /\ l3_disc_gen = snap_disc_gen) THEN NONE ELSE last_ap_id)
  /\ last_v6_prefix' = (IF ((snap_last_ap /= NONE \/ snap_pending = TRUE) /\ l3_disc_gen = snap_disc_gen) THEN NONE ELSE last_v6_prefix)
  /\ dbus_state' = (IF op_seq = worker_seq THEN "disconnected" ELSE dbus_state)
  /\ srv_state' = (IF op_seq = worker_seq THEN "disconnected" ELSE srv_state)
  /\ srv_ap' = (IF op_seq = worker_seq THEN NONE ELSE srv_ap)
  /\ worker_phase' = "idle"
  /\ worker_seq' = 0
  /\ worker_ap' = NONE
  /\ snap_last_ap' = NONE
  /\ snap_last_v6' = NONE
  /\ snap_pending' = FALSE
  /\ snap_disc_gen' = 0
  /\ UNCHANGED <<
       current_network, configured_nets, op_seq, l3_disc_gen,
       spurious_same_ap_flush, worker_q
     >>

Terminating ==
  /\ op_seq = MaxOpSeq
  /\ Len(worker_q) = 0
  /\ worker_phase = "idle"
  /\ UNCHANGED vars

Next ==
  \/ (\E n \in Nets : SelectNetwork(n) \/ RemoveCurrentNetworkActive(n) \/ RemoveCurrentNetworkIdle(n))
  \/ Disconnect
  \/ RemoveAllNetworksActive
  \/ RemoveAllNetworksIdle
  \/ WorkerRunDisconnect
  \/ WorkerStartConnect
  \/ WorkerCommitConnect
  \/ WorkerAbortConnect
  \/ Terminating

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

TypeInvariant ==
  /\ dbus_state \in {"disconnected", "associating", "completed"}
  /\ current_network \in {"/"} \cup Nets
  /\ configured_nets \subseteq Nets
  /\ op_seq \in 0..MaxOpSeq
  /\ srv_state \in {"disconnected", "completed"}
  /\ srv_ap \in {NONE} \cup APs
  /\ wlan0_l3_ap \in {NONE} \cup APs
  /\ wlan0_v6_routes \subseteq Prefixes
  /\ last_ap_id \in {NONE} \cup APs
  /\ last_v6_prefix \in {NONE} \cup Prefixes
  /\ pending_l3_flush \in BOOLEAN
  /\ l3_disc_gen \in 0..MaxOpSeq
  /\ worker_phase \in {"idle", "handshaking"}
  /\ worker_seq \in 0..MaxOpSeq
  /\ worker_ap \in {NONE} \cup APs

Quiescent == Len(worker_q) = 0 /\ worker_phase = "idle"

NoStaleL3OnQuiescentDisconnect ==
  (Quiescent /\ dbus_state = "disconnected") =>
    (wlan0_l3_ap = NONE /\ wlan0_v6_routes = {} /\ ~pending_l3_flush)

NoStaleL3OnQuiescentConnect ==
  (Quiescent /\ dbus_state = "completed" /\ current_network /= "/") =>
    (wlan0_l3_ap = NetTarget(current_network)
     /\ wlan0_v6_routes = {ApPrefix(NetTarget(current_network))}
     /\ ~pending_l3_flush)

PrefixRouteBoundedInvariant ==
  Quiescent => (Cardinality(wlan0_v6_routes) <= 1)

NoSpuriousDirectSameApFlush == ~spurious_same_ap_flush

PendingFlushEventuallyClears == (pending_l3_flush = TRUE) ~> (pending_l3_flush = FALSE)

====
