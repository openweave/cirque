---- MODULE MultiApDbusSyncProtocol ----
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

SelectNetworkStart(w, n) ==
  /\ dbus_lock = "none"
  /\ mgr_lock /= w
  /\ srv_lock /= w
  /\ worker_op[w] = "idle"
  /\ n \in configured_nets
  /\ conn_epoch < MaxEpoch
  /\ dbus_state' = "associating"
  /\ current_network' = n
  /\ current_bss' = "/"
  /\ conn_epoch' = conn_epoch + 1
  /\ worker_op' = [worker_op EXCEPT ![w] = "teardown_old"]
  /\ worker_net' = [worker_net EXCEPT ![w] = n]
  /\ worker_ap' = [worker_ap EXCEPT ![w] = NetTarget(n)]
  /\ worker_epoch' = [worker_epoch EXCEPT ![w] = conn_epoch + 1]
  /\ UNCHANGED <<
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
  /\ IF ap_session_epoch <= worker_epoch[w]
       THEN /\ server_state' = "disconnected"
            /\ associated_ap' = "none"
            /\ ap_session_epoch' = worker_epoch[w]
       ELSE UNCHANGED <<server_state, associated_ap, ap_session_epoch>>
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
  /\ IF ap_session_epoch <= worker_epoch[w] /\ associated_ap = "none"
       THEN /\ server_state' = "completed"
            /\ associated_ap' = worker_ap[w]
            /\ ap_session_epoch' = worker_epoch[w]
            /\ worker_op' = [worker_op EXCEPT ![w] = "wait_commit"]
       ELSE /\ worker_op' = [worker_op EXCEPT ![w] = "wait_fail"]
            /\ UNCHANGED <<server_state, associated_ap, ap_session_epoch>>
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

ServerFailHandshake(w) ==
  /\ worker_op[w] = "connecting"
  /\ srv_lock = "none"
  /\ dbus_lock /= w
  /\ mgr_lock /= w
  /\ worker_op' = [worker_op EXCEPT ![w] = "wait_fail"]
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
       mgr_lock,
       srv_lock,
       worker_net,
       worker_ap,
       worker_epoch
     >>

CommitAcquireDbus(w) ==
  /\ worker_op[w] \in {"wait_commit", "wait_fail"}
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

CommitExecuteAndRelease(w) ==
  /\ dbus_lock = w
  /\ mgr_lock /= w
  /\ srv_lock = "none"
  /\ worker_op[w] \in {"wait_commit", "wait_fail"}
  /\ IF worker_op[w] = "wait_commit"
        /\ worker_epoch[w] = conn_epoch
        /\ current_network = worker_net[w]
        /\ worker_net[w] \in configured_nets
        /\ server_state = "completed"
        /\ associated_ap = worker_ap[w]
       THEN /\ dbus_state' = "completed"
            /\ current_bss' = associated_ap
       ELSE IF worker_op[w] = "wait_fail" /\ worker_epoch[w] = conn_epoch
              THEN /\ dbus_state' = "disconnected"
                   /\ current_bss' = "/"
              ELSE UNCHANGED <<dbus_state, current_bss>>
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

TeardownAcquireSrv(w) ==
  /\ worker_op[w] = "teardown_acquire_srv"
  /\ dbus_lock = w
  /\ mgr_lock = w
  /\ srv_lock = "none"
  /\ srv_lock' = w
  /\ worker_op' = [worker_op EXCEPT ![w] = "teardown_exec"]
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
       mgr_lock,
       worker_net,
       worker_ap,
       worker_epoch
     >>

DisconnectRelease(w) ==
  /\ worker_op[w] = "teardown_exec"
  /\ dbus_lock = w
  /\ mgr_lock = w
  /\ srv_lock = w
  /\ conn_epoch < MaxEpoch
  /\ dbus_state' = "disconnected"
  /\ current_bss' = "/"
  /\ conn_epoch' = conn_epoch + 1
  /\ server_state' = "disconnected"
  /\ associated_ap' = "none"
  /\ ap_session_epoch' = conn_epoch + 1
  /\ srv_lock' = "none"
  /\ mgr_lock' = "none"
  /\ dbus_lock' = "none"
  /\ worker_op' = [worker_op EXCEPT ![w] = "idle"]
  /\ UNCHANGED <<
       current_network,
       configured_nets,
       worker_net,
       worker_ap,
       worker_epoch
     >>

RemoveNetworkRelease(w, n) ==
  /\ worker_op[w] = "teardown_exec"
  /\ dbus_lock = w
  /\ mgr_lock = w
  /\ srv_lock = w
  /\ conn_epoch < MaxEpoch
  /\ n \in configured_nets
  /\ configured_nets' = configured_nets \ {n}
  /\ IF current_network = n
       THEN /\ current_network' = "/"
            /\ dbus_state' = "disconnected"
            /\ current_bss' = "/"
            /\ conn_epoch' = conn_epoch + 1
            /\ server_state' = "disconnected"
            /\ associated_ap' = "none"
            /\ ap_session_epoch' = conn_epoch + 1
       ELSE UNCHANGED <<
              current_network,
              dbus_state,
              current_bss,
              conn_epoch,
              server_state,
              associated_ap,
              ap_session_epoch
            >>
  /\ srv_lock' = "none"
  /\ mgr_lock' = "none"
  /\ dbus_lock' = "none"
  /\ worker_op' = [worker_op EXCEPT ![w] = "idle"]
  /\ UNCHANGED <<worker_net, worker_ap, worker_epoch>>

RemoveAllNetworksRelease(w) ==
  /\ worker_op[w] = "teardown_exec"
  /\ dbus_lock = w
  /\ mgr_lock = w
  /\ srv_lock = w
  /\ conn_epoch < MaxEpoch
  /\ configured_nets /= {}
  /\ configured_nets' = {}
  /\ current_network' = "/"
  /\ dbus_state' = "disconnected"
  /\ current_bss' = "/"
  /\ conn_epoch' = conn_epoch + 1
  /\ server_state' = "disconnected"
  /\ associated_ap' = "none"
  /\ ap_session_epoch' = conn_epoch + 1
  /\ srv_lock' = "none"
  /\ mgr_lock' = "none"
  /\ dbus_lock' = "none"
  /\ worker_op' = [worker_op EXCEPT ![w] = "idle"]
  /\ UNCHANGED <<worker_net, worker_ap, worker_epoch>>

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
        \/ ServerFailHandshake(w)
        \/ CommitAcquireDbus(w)
        \/ CommitExecuteAndRelease(w)
        \/ TeardownAcquireDbus(w)
        \/ TeardownAcquireMgr(w)
        \/ TeardownAcquireSrv(w)
        \/ DisconnectRelease(w)
        \/ RemoveAllNetworksRelease(w))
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

DbusLockEventuallyReleased == (dbus_lock /= "none") ~> (dbus_lock = "none")
MgrLockEventuallyReleased == (mgr_lock /= "none") ~> (mgr_lock = "none")
SrvLockEventuallyReleased == (srv_lock /= "none") ~> (srv_lock = "none")

====
