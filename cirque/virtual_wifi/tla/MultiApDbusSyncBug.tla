---- MODULE MultiApDbusSyncBug ----
EXTENDS Naturals

CONSTANT MaxEpoch

APs == {"ap1", "ap2"}
Nets == {"net1", "net2"}
Workers == {"w1", "w2"}

NetTarget(n) == IF n = "net1" THEN "ap1" ELSE "ap2"

VARIABLES dbus_state, current_network, current_bss, configured_nets, conn_epoch
VARIABLES server_state, associated_ap, ap_session_epoch, dbus_lock, mgr_lock, srv_lock
VARIABLES worker_op, worker_net, worker_ap, worker_epoch

vars == <<
  dbus_state,
  current_network,
  current_bss,
  configured_nets,
  conn_epoch,
  server_state,
  associated_ap,
  ap_session_epoch,
  dbus_lock,
  mgr_lock,
  srv_lock,
  worker_op,
  worker_net,
  worker_ap,
  worker_epoch
>>

Init ==
  /\ dbus_state = "disconnected"
  /\ current_network = "/"
  /\ current_bss = "/"
  /\ configured_nets = {}
  /\ conn_epoch = 0
  /\ server_state = "disconnected"
  /\ associated_ap = "none"
  /\ ap_session_epoch = 0
  /\ dbus_lock = "none"
  /\ mgr_lock = "none"
  /\ srv_lock = "none"
  /\ worker_op = [w \in Workers |-> "idle"]
  /\ worker_net = [w \in Workers |-> "/"]
  /\ worker_ap = [w \in Workers |-> "none"]
  /\ worker_epoch = [w \in Workers |-> 0]

AddNetwork(w, n) ==
  /\ dbus_lock = "none"
  /\ mgr_lock /= w
  /\ srv_lock /= w
  /\ worker_op[w] = "idle"
  /\ n \notin configured_nets
  /\ configured_nets' = configured_nets \cup {n}
  /\ UNCHANGED <<
       dbus_state,
       current_network,
       current_bss,
       conn_epoch,
       server_state,
       associated_ap,
       ap_session_epoch,
       dbus_lock,
       mgr_lock,
       srv_lock,
       worker_op,
       worker_net,
       worker_ap,
       worker_epoch
     >>

\* Bug 1 (wpa_dbus_daemon.py:492-501): SelectNetwork sets current_network and
\* dbus_state = "associating" without resetting current_bss = "/" or fencing
\* concurrent operations across blocking I/O.
SelectNetworkStart(w, n) ==
  /\ dbus_lock = "none"
  /\ mgr_lock /= w
  /\ srv_lock /= w
  /\ worker_op[w] = "idle"
  /\ n \in configured_nets
  /\ conn_epoch < MaxEpoch
  /\ dbus_state' = "associating"
  /\ current_network' = n
  /\ conn_epoch' = conn_epoch + 1
  /\ worker_op' = [worker_op EXCEPT ![w] = "teardown_old"]
  /\ worker_net' = [worker_net EXCEPT ![w] = n]
  /\ worker_ap' = [worker_ap EXCEPT ![w] = NetTarget(n)]
  /\ worker_epoch' = [worker_epoch EXCEPT ![w] = conn_epoch + 1]
  /\ UNCHANGED <<
       current_bss,
       configured_nets,
       server_state,
       associated_ap,
       ap_session_epoch,
       dbus_lock,
       mgr_lock,
       srv_lock
     >>

ServerTeardownOld(w) ==
  /\ worker_op[w] = "teardown_old"
  /\ srv_lock = "none"
  /\ dbus_lock /= w
  /\ mgr_lock /= w
  /\ server_state' = "disconnected"
  /\ associated_ap' = "none"
  /\ ap_session_epoch' = worker_epoch[w]
  /\ worker_op' = [worker_op EXCEPT ![w] = "connecting"]
  /\ UNCHANGED <<
       dbus_state,
       current_network,
       current_bss,
       configured_nets,
       conn_epoch,
       dbus_lock,
       mgr_lock,
       srv_lock,
       worker_net,
       worker_ap,
       worker_epoch
     >>

ServerCompleteHandshake(w) ==
  /\ worker_op[w] = "connecting"
  /\ srv_lock = "none"
  /\ dbus_lock /= w
  /\ mgr_lock /= w
  /\ server_state' = "completed"
  /\ associated_ap' = worker_ap[w]
  /\ ap_session_epoch' = worker_epoch[w]
  /\ worker_op' = [worker_op EXCEPT ![w] = "wait_commit"]
  /\ UNCHANGED <<
       dbus_state,
       current_network,
       current_bss,
       configured_nets,
       conn_epoch,
       dbus_lock,
       mgr_lock,
       srv_lock,
       worker_net,
       worker_ap,
       worker_epoch
     >>

CommitAcquireDbus(w) ==
  /\ worker_op[w] = "wait_commit"
  /\ dbus_lock = "none"
  /\ mgr_lock /= w
  /\ srv_lock /= w
  /\ dbus_lock' = w
  /\ UNCHANGED <<
       dbus_state,
       current_network,
       current_bss,
       configured_nets,
       conn_epoch,
       server_state,
       associated_ap,
       ap_session_epoch,
       mgr_lock,
       srv_lock,
       worker_op,
       worker_net,
       worker_ap,
       worker_epoch
     >>

\* Bug 2 (wpa_dbus_daemon.py:419, 462-470): Picks bss_paths[0] ("ap1") blindly
\* and commits dbus_state = "completed" without checking conn_epoch or
\* current server association after concurrent Disconnect/AP-switch.
CommitExecuteAndRelease(w) ==
  /\ dbus_lock = w
  /\ mgr_lock /= w
  /\ srv_lock = "none"
  /\ worker_op[w] = "wait_commit"
  /\ dbus_state' = "completed"
  /\ current_bss' = "ap1"
  /\ dbus_lock' = "none"
  /\ worker_op' = [worker_op EXCEPT ![w] = "idle"]
  /\ worker_net' = [worker_net EXCEPT ![w] = "/"]
  /\ worker_ap' = [worker_ap EXCEPT ![w] = "none"]
  /\ worker_epoch' = [worker_epoch EXCEPT ![w] = 0]
  /\ UNCHANGED <<
       current_network,
       configured_nets,
       conn_epoch,
       server_state,
       associated_ap,
       ap_session_epoch,
       mgr_lock,
       srv_lock
     >>

TeardownAcquireDbus(w) ==
  /\ worker_op[w] = "idle"
  /\ dbus_lock = "none"
  /\ mgr_lock /= w
  /\ srv_lock /= w
  /\ conn_epoch < MaxEpoch
  /\ dbus_lock' = w
  /\ worker_op' = [worker_op EXCEPT ![w] = "teardown_acquire_mgr"]
  /\ UNCHANGED <<
       dbus_state,
       current_network,
       current_bss,
       configured_nets,
       conn_epoch,
       server_state,
       associated_ap,
       ap_session_epoch,
       mgr_lock,
       srv_lock,
       worker_net,
       worker_ap,
       worker_epoch
     >>

TeardownAcquireMgr(w) ==
  /\ worker_op[w] = "teardown_acquire_mgr"
  /\ dbus_lock = w
  /\ mgr_lock = "none"
  /\ srv_lock /= w
  /\ mgr_lock' = w
  /\ worker_op' = [worker_op EXCEPT ![w] = "teardown_acquire_srv"]
  /\ UNCHANGED <<
       dbus_state,
       current_network,
       current_bss,
       configured_nets,
       conn_epoch,
       server_state,
       associated_ap,
       ap_session_epoch,
       dbus_lock,
       srv_lock,
       worker_net,
       worker_ap,
       worker_epoch
     >>

DisconnectRelease(w) ==
  /\ worker_op[w] = "teardown_acquire_srv"
  /\ dbus_lock = w
  /\ mgr_lock = w
  /\ srv_lock = "none"
  /\ conn_epoch < MaxEpoch
  /\ dbus_state' = "disconnected"
  /\ current_bss' = "/"
  /\ conn_epoch' = conn_epoch + 1
  /\ server_state' = "disconnected"
  /\ associated_ap' = "none"
  /\ ap_session_epoch' = conn_epoch + 1
  /\ dbus_lock' = "none"
  /\ mgr_lock' = "none"
  /\ worker_op' = [worker_op EXCEPT ![w] = "idle"]
  /\ UNCHANGED <<
       current_network,
       configured_nets,
       srv_lock,
       worker_net,
       worker_ap,
       worker_epoch
     >>

\* Bug 3 (wpa_dbus_daemon.py:406-407): RemoveNetwork clears current_network
\* to "/" without disconnecting or resetting dbus_state/current_bss.
RemoveNetworkRelease(w, n) ==
  /\ worker_op[w] = "teardown_acquire_srv"
  /\ dbus_lock = w
  /\ mgr_lock = w
  /\ srv_lock = "none"
  /\ conn_epoch < MaxEpoch
  /\ n \in configured_nets
  /\ configured_nets' = configured_nets \ {n}
  /\ IF current_network = n
       THEN current_network' = "/"
       ELSE UNCHANGED <<current_network>>
  /\ dbus_lock' = "none"
  /\ mgr_lock' = "none"
  /\ worker_op' = [worker_op EXCEPT ![w] = "idle"]
  /\ UNCHANGED <<
       dbus_state,
       current_bss,
       conn_epoch,
       server_state,
       associated_ap,
       ap_session_epoch,
       srv_lock,
       worker_net,
       worker_ap,
       worker_epoch
     >>

Terminating ==
  /\ conn_epoch = MaxEpoch
  /\ dbus_lock = "none"
  /\ mgr_lock = "none"
  /\ srv_lock = "none"
  /\ \A w \in Workers : worker_op[w] = "idle"
  /\ UNCHANGED vars

Next ==
  \/ (\E w \in Workers :
        \/ (\E n \in Nets : AddNetwork(w, n) \/ SelectNetworkStart(w, n) \/ RemoveNetworkRelease(w, n))
        \/ ServerTeardownOld(w)
        \/ ServerCompleteHandshake(w)
        \/ CommitAcquireDbus(w)
        \/ CommitExecuteAndRelease(w)
        \/ TeardownAcquireDbus(w)
        \/ TeardownAcquireMgr(w)
        \/ DisconnectRelease(w))
  \/ Terminating

TypeInvariant ==
  /\ dbus_state \in {"disconnected", "associating", "4way_handshake", "completed"}
  /\ current_network \in {"/"} \cup Nets
  /\ current_bss \in {"/"} \cup APs
  /\ configured_nets \subseteq Nets
  /\ conn_epoch \in 0..MaxEpoch
  /\ server_state \in {"disconnected", "authenticating", "completed"}
  /\ associated_ap \in {"none"} \cup APs
  /\ ap_session_epoch \in 0..MaxEpoch
  /\ dbus_lock \in {"none"} \cup Workers
  /\ mgr_lock \in {"none"} \cup Workers
  /\ srv_lock \in {"none"} \cup Workers
  /\ \A w \in Workers :
       /\ worker_op[w] \in {
            "idle",
            "teardown_old",
            "connecting",
            "wait_commit",
            "wait_fail",
            "teardown_acquire_mgr",
            "teardown_acquire_srv",
            "teardown_exec"
          }
       /\ worker_net[w] \in {"/"} \cup Nets
       /\ worker_ap[w] \in {"none"} \cup APs
       /\ worker_epoch[w] \in 0..MaxEpoch

CompletedSyncInvariant ==
  (dbus_state = "completed") <=> (current_network /= "/" /\ current_bss = associated_ap /\ associated_ap /= "none")

NetworkBssConsistencyInvariant ==
  (dbus_state = "completed") => (current_bss = NetTarget(current_network) /\ current_network \in configured_nets)

ServerAuthConsistencyInvariant ==
  (associated_ap /= "none") <=> (server_state = "completed")

LockSafetyInvariant ==
  /\ \A w \in Workers : (dbus_lock = w) => (worker_op[w] \notin {"teardown_old", "connecting"})
  /\ \A w \in Workers : (mgr_lock = w) => (dbus_lock = w)
  /\ \A w \in Workers : (srv_lock = w) => (mgr_lock = w)

====
