--------------------------- MODULE PiiShieldE2E ---------------------------
(*
 * Formal TLA+ Specification of the pii-shield End-to-End Protocol:
 * - Multi-session / multi-tenant PII pseudonymization vaults
 * - Reversible redaction & rehydration
 * - ToolTrustLevel access control (InternalTrusted vs ExternalUntrusted)
 * - Distributed vault store sync (Redis / HTTP server) with cryptographic MAC
 * - Tamper detection on remote store blobs
 * - Session drop & memory zeroization
 *)

EXTENDS Naturals, FiniteSets, Sequences

CONSTANTS
    Sessions,       \* Set of session IDs (e.g., {"s1", "s2"})
    PIIItems,       \* Set of raw PII values (e.g., {"email_a", "nik_b"})
    Tokens          \* Set of abstract tokens (e.g., {"t1", "t2"})

TrustLevels == {"InternalTrusted", "ExternalUntrusted"}
None == "NONE"

VARIABLES
    \* active[s] \in BOOLEAN: whether session s is live (FALSE => dropped & zeroized)
    active,
    \* vault[s][t] \in PIIItems \cup {None}: in-memory reverse map for session s
    vault,
    \* owner[t] \in Sessions \cup {None}: owning session for token t
    owner,
    \* store[s][t] \in [pii: PIIItems \cup {None}, macValid: BOOLEAN]: remote Redis/HTTP store
    store,
    \* untrustedLog: set of all values ever emitted to ExternalUntrusted tools
    untrustedLog,
    \* trustedReads: set of <<session, token, value>> observed by InternalTrusted tools
    trustedReads

vars == <<active, vault, owner, store, untrustedLog, trustedReads>>

TypeInvariant ==
    /\ active \in [Sessions -> BOOLEAN]
    /\ vault \in [Sessions -> [Tokens -> PIIItems \cup {None}]]
    /\ owner \in [Tokens -> Sessions \cup {None}]
    /\ store \in [Sessions -> [Tokens -> [pii: PIIItems \cup {None}, macValid: BOOLEAN]]]
    /\ untrustedLog \subseteq (PIIItems \cup Tokens \cup {"BLOCKED"})
    /\ trustedReads \subseteq (Sessions \times Tokens \times PIIItems)

Init ==
    /\ active = [s \in Sessions |-> TRUE]
    /\ vault = [s \in Sessions |-> [t \in Tokens |-> None]]
    /\ owner = [t \in Tokens |-> None]
    /\ store = [s \in Sessions |-> [t \in Tokens |-> [pii |-> None, macValid |-> TRUE]]]
    /\ untrustedLog = {}
    /\ trustedReads = {}

(* Action 1: Redact a raw PII item in an active session, assigning a fresh token *)
Redact(s, p, t) ==
    /\ active[s]
    /\ owner[t] = None
    /\ vault[s][t] = None
    /\ owner' = [owner EXCEPT ![t] = s]
    /\ vault' = [vault EXCEPT ![s][t] = p]
    /\ UNCHANGED <<active, store, untrustedLog, trustedReads>>

(* Action 2: RehydrateForTool — enforces ToolTrustLevel & session isolation *)
RehydrateForTool(s, t, trust) ==
    /\ active[s]
    /\ IF vault[s][t] # None
       THEN IF trust = "ExternalUntrusted"
            THEN /\ untrustedLog' = untrustedLog \cup {"BLOCKED"}
                 /\ UNCHANGED <<active, vault, owner, store, trustedReads>>
            ELSE /\ trustedReads' = trustedReads \cup {<<s, t, vault[s][t]>>}
                 /\ UNCHANGED <<active, vault, owner, store, untrustedLog>>
       ELSE \* Unknown token or cross-session token: never leaks PII
            /\ IF trust = "ExternalUntrusted"
               THEN untrustedLog' = untrustedLog \cup {t}
               ELSE UNCHANGED untrustedLog
            /\ UNCHANGED <<active, vault, owner, store, trustedReads>>

(* Action 3: Flush authenticated sealed entry from session vault to remote store *)
FlushToStore(s, t) ==
    /\ active[s]
    /\ vault[s][t] # None
    /\ store' = [store EXCEPT ![s][t] = [pii |-> vault[s][t], macValid |-> TRUE]]
    /\ UNCHANGED <<active, vault, owner, untrustedLog, trustedReads>>

(* Action 4: Adversary tampers with a remote store entry (invalidates HMAC) *)
TamperStore(s, t) ==
    /\ store[s][t].pii # None
    /\ store' = [store EXCEPT ![s][t].macValid = FALSE]
    /\ UNCHANGED <<active, vault, owner, untrustedLog, trustedReads>>

(* Action 5: Load from remote store — only accepts entries with valid HMAC *)
LoadFromStore(s, t) ==
    /\ active[s]
    /\ store[s][t].pii # None
    /\ store[s][t].macValid = TRUE
    /\ vault' = [vault EXCEPT ![s][t] = store[s][t].pii]
    /\ UNCHANGED <<active, owner, store, untrustedLog, trustedReads>>

(* Action 6: Drop session — immediately zeroizes in-memory raw PII map *)
DropSession(s) ==
    /\ active[s]
    /\ active' = [active EXCEPT ![s] = FALSE]
    /\ vault' = [vault EXCEPT ![s] = [t \in Tokens |-> None]]
    /\ UNCHANGED <<owner, store, untrustedLog, trustedReads>>

(* Terminal state: all sessions have been dropped and zeroized *)
Terminated ==
    /\ \A s \in Sessions : ~active[s]
    /\ UNCHANGED vars

Next ==
    \/ \E s \in Sessions, p \in PIIItems, t \in Tokens : Redact(s, p, t)
    \/ \E s \in Sessions, t \in Tokens, tr \in TrustLevels : RehydrateForTool(s, t, tr)
    \/ \E s \in Sessions, t \in Tokens : FlushToStore(s, t)
    \/ \E s \in Sessions, t \in Tokens : TamperStore(s, t)
    \/ \E s \in Sessions, t \in Tokens : LoadFromStore(s, t)
    \/ \E s \in Sessions : DropSession(s)
    \/ Terminated

Spec == Init /\ [][Next]_vars

(* ==================== SAFETY & SECURITY INVARIANTS ==================== *)

(* INV-1: ExternalUntrusted tools NEVER observe any raw PII *)
NoPiiExfiltrationToUntrusted ==
    untrustedLog \cap PIIItems = {}

(* INV-2: Session Isolation — a session's vault only ever holds tokens it owns *)
SessionIsolation ==
    \A s \in Sessions, t \in Tokens :
        vault[s][t] # None => owner[t] = s

(* INV-3: Zeroization — dropped sessions hold zero raw PII in memory *)
ZeroizedAfterDrop ==
    \A s \in Sessions, t \in Tokens :
        ~active[s] => vault[s][t] = None

(* INV-4: Trusted Rehydration Consistency — every InternalTrusted read matches the owning session *)
TrustedReadOwnership ==
    \A r \in trustedReads :
        owner[r[2]] = r[1]

=============================================================================
