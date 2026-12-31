# Varlatch Threat Model

Consolidated from Varlatch's design decisions and readable on its own. Honesty is the design
principle: every strong claim below either maps to an automated test, an
integration/E2E check, or a deployment invariant, or it explicitly states why
the property cannot be enforced.

## In plain English (TL;DR)

- **What is protected:** Every stored value is envelope-encrypted inside
  `varlatchd` (`Root KEK → Organization KEK → per-version DEK`). A stolen
  database or backup alone reveals no plaintext values. Authorization is
  default-deny, every disclosure is audited before decryption, and human logins
  are passkey-only.
- **What is protected with AI agents:** In `--agent-safe` mode, an AI agent
  holds opaque Placeholders instead of Secrets, and a local Broker injects real
  values only into HTTPS requests to allowlisted hosts and declared locations.
  In `--assisted` mode, the CLI guards against accidental leaks (output masking,
  explicit confirmations) when an agent acts with your own credential.
- **Who is trusted:** Anyone with `root` on the server host, access to the
  `varlatchd` process/container, or access to the Root KEK is an
  **Infrastructure Operator**, above application-level policy. Varlatch audits
  host interventions rather than pretending to block root.
- **What is NOT claimed:** Plain `varlatch run` hands plaintext to the child
  process (so the app can use it). Output redaction, secret scanning, and
  assisted mode guard against accidents, not a malicious process running as your
  own OS user. Organization KEK rotation (needed when both the Root KEK and a
  database copy leaked together) is not yet shipped.

Claims below carry one of three statuses:

- **SHIPPED GUARANTEE**: implemented and verified by tests/E2E/deployment invariants.
- **DESIGNED INVARIANT**: an architectural rule the implementation follows and enforces where it applies today.
- **DESIGNED / NOT SHIPPED, NOT CURRENTLY GUARANTEED**: planned architecture; no protection exists yet.

## 1. Assets

Plaintext configuration Values and Secrets; the Root KEK; Organization KEKs
and per-version DEKs; Varlatch credentials (service/CLI/browser bearers,
setup/invite grants, browser sessions and passkeys); authorization state
(identities, memberships, Grants, Requirements, Contracts);
the Security Audit history; the Backup Encryption Key; the tailnet node's
identity and the public certificate's key.

## 2. Principals and trust zones

| Zone | Members | Trust |
|---|---|---|
| **Infrastructure Operator** | Anyone with root or exec on the host or in the container, the data directory, the running binary or image, or the KEK (includes Coolify terminal access and whoever can deploy the image) | **Above the application's enforcement.** Varlatch makes operator actions explicit and audited; it never claims to prevent them. |
| **Secret Plane** (`varlatchd`) | The daemon, its SQLite database, the KEK in memory | Trusted. Its compromise may expose all secrets. |
| **Application Plane** (the dashboard's code in a browser, and its live-update stream) | The dashboard's files, which `varlatchd` embeds and serves; change signals | Untrusted for authority: can break UI, never authorization. It acts only as the signed-in person, through `/v1`. |
| **Authenticated Identities** | Humans (installation-level), machine identities (org-scoped) | Only what Grants + roles allow, per request. |
| **Network peers** | Public internet, tailnet peers | Nothing by presence. Tailnet identity is an *additional* constraint or an explicitly enrolled authentication method, never ambient authority. |
| **AI agents / untrusted subprocesses** | Anything `varlatch run` spawns | Untrusted. In agent-safe mode (§6) an Agent Run holds only placeholders and no Varlatch credential; plain `varlatch run` still injects plaintext (§5). |
| **Local Broker** | The loopback proxy `varlatch run --agent-safe` starts in the trusted parent | Trusted for mediation only: it holds the broker credential and sees plaintext at the substitution boundary, but `secret.use` authority belongs to the Agent Identity and is evaluated by `varlatchd` per exercise. |

## 3. Trust boundaries

1. **Application Plane ↔ Secret Plane.** The dashboard is static files: it holds no key material and no authorization state, and reads everything from `/v1` with the signed-in person's bearer. The live-update stream carries signals only (which Organization changed, in which domains, when, and the last audit event's ID), never data. One process serves both, so this boundary separates authority, not memory: compromise of `varlatchd` is compromise of the Secret Plane.
2. **One process, one database file.** `varlatchd` alone writes the SQLite database, through a single writer. There are no database roles: the rules the database itself holds (append-only audit, gapless audit positions, forward-only passkey counters, a session's end revoking its credentials) are triggers in the same file, which bind every statement `varlatchd` runs but not someone who can open the file. The file is the service user's alone (a data directory of mode 0700), and one running owner holds its lock. On systemd the service runs as its own user with `NoNewPrivileges`, a read-only file system but for its state directory, and no core dumps; the container image runs as uid 65532 and needs no capability and no writable path but its volume.
3. **Bearer-only `/v1`.** Cookies authenticate only the `/auth` ceremony surface; the browser exchanges its httpOnly session for a short-lived in-memory bearer, which ends with that session.
4. **Ordinary listener vs tailnet listener.** Trusted Tailnet Context can only be constructed on the dedicated tailnet listener from the true socket peer via WhoIs; headers, forwarded IPs, and CGNAT-range sources never create it. The tailnet listener is never reverse-proxied. Its optional browser endpoint (HTTPS, off by default) terminates TLS inside varlatchd with the node's own certificate, so the same socket peer reaches WhoIs, and never resumes a TLS session, so every connection is checked for the name and a valid certificate; it answers only the node's name, lets only exactly allowlisted origins read cross-origin, and only on the value-read routes, and cookies never authenticate there.
5. **Human authentication.** The passkey ceremonies and browser sessions answer "who is this human?" and nothing else: a session is an Identity's, confers no Grant, and only exchanges for that Identity's short-lived bearer.

## 4. Shipped guarantees

Each maps to its verification, in three forms:

- **A Go test**, named by its package under `go/`: `server/values.TestStrictRetrievalFromItsSnapshot`. All run in CI.
- **A replay**: the last TypeScript server's recorded answers to a table of requests, about 2,400 in all, replayed against `varlatchd`, which must give the same status, body, audit events and changed rows. *replay `access`* is `go/server/paritytest/testdata/access-v0.22.0.json` (`values`: `go/server/values/testdata`), run by a Go test of the package that serves it. Where the Go server differs on purpose, the test says so.
- **A suite** of the conformance harness (`scripts/conformance`), end to end against a running `varlatchd`, in a browser where the claim is the dashboard's: *suite `broker`*.

A claim that rests on fewer cases than the TypeScript server's tests had says
so. `scripts/conformance/test/threat-model.test.mjs` fails when a test, a
replay or a suite named here does not exist.

| Claim | Status | Verified by |
|---|---|---|
| A stolen database, backup or disk gives no stored value unless the stolen material includes the Root KEK (a host's disk does when it holds the Root KEK's file, or a copy encrypted with that disk's host key alone): in the database every value is ciphertext under its version's DEK, wrapped by its organization's KEK, wrapped by the Root KEK, and the unwrapped Root KEK is never stored in any database. An archive is also sealed as a whole under the Backup Encryption Key. This covers values and wrapped keys only: the database keeps names, Contracts, grants, identities, the audit log and other metadata in plaintext, so a stolen database shows them, as does an archive with its Backup Encryption Key | **SHIPPED GUARANTEE** | `lib/envelope.TestTypeScriptFixtures`, `lib/envelope.TestSealOpen`, `lib/envelope.TestWrongKeyOrContext`; `lib/backup.TestSealOpen`; the KEK is a file only: `server/daemon.TestServeRefusesAKeyInItsEnvironment`, `lib/keyenv.TestRefusal` |
| Ciphertext cannot be transplanted across org/secret/version rows or reused across purposes (AAD binding + purpose discriminators) | **SHIPPED GUARANTEE** | `lib/envelope.TestWrongKeyOrContext`, `lib/envelope.TestTamperedAndMalformed` |
| A wrong KEK is refused at startup and by `/readyz` (canary verification), and `admin kek verify` proves a key file without exposing key material: the configured live key, or with `--file` the copy it names, which alone proves the copy | **SHIPPED GUARANTEE** | `server/daemon.TestWrongRootKEK`, `server/daemon.TestCanaryStored`, `server/daemon.TestKeyCustodyCommands`, `server/httpserver.TestHealthReadyMeta` |
| On a systemd host whose keys are encrypted with its TPM (chosen in `varlatch setup`, or later with `admin kek protect --tpm`), none of the installation's own key files holds the Root KEK or the Backup Encryption Key in plain text: systemd decrypts them in memory when it starts `varlatchd`. The conversion removes a plain file only once its credential opens to the same key and `varlatchd` has started on it; an interrupted one can be completed; and it refuses without a recorded off-host copy of both keys. The copies an operator has setup write (`--root-kek-out`, `--backup-key-out`) or gives it for a restore are plain files, wherever the operator puts them. What a file removed then, or an older snapshot, left behind is not erased, and swap or a hibernation image can hold a key from memory. It gives no protection against root on the running host (section 5), nor against someone who has the TPM as well as the disk | **SHIPPED GUARANTEE** | `cmd/varlatch/internal/setup.TestSetupEncryptsTheKeys`, `cmd/varlatch/internal/setup.TestSetupEncryptsTheKeysInterrupted`, `cmd/varlatch/internal/setup.TestRestoreEncryptsTheKeys`, `server/daemon.TestKekProtect`, `server/daemon.TestKekProtectCrashes`, `server/daemon.TestKekProtectRefusals`, `server/daemon.TestKekProtectRollsBack`, `server/daemon.TestKekProtectNeedsAStart`, `server/daemon.TestKekProtectChecksBeforeRemoving`, `server/daemon.TestProtectedRotation`, `server/daemon.TestProtectedFinishCrashes`; `go/install/swtpm/test.sh` (a VM with a software TPM and systemd) |
| Rotating the Root KEK replaces the installation Root KEK online (rewrapping every Organization KEK, JWT signing key, and draining audit-export credential under version N+1), where paste-back verifies escrow in interactive runs (non-interactive `--out` and container `--confirm-escrow` do not verify the operator's off-host copy), gates removal of the old key on a verified backup delivered to the configured destination under the new key, is crash-safe and abortable before the switch, and ensures the retired key opens no row of database copies taken after the switch; it provides no protection against root on the running host (section 5), and a disk or database copy taken before the switch together with the old Root KEK opens everything as of that copy including Organization KEKs (values exposed at that point must be rotated at their providers; Organization KEK rotation is not yet shipped) | **SHIPPED GUARANTEE** | `lib/envelope.TestKeyRingSingleAndMultiVersion`, `server/kek.TestLoadStatesAndErrors`, `server/kek.TestRelabel`, `server/kek.TestRotationFullLifecycleAndPostFinishIsolation`, `server/kek.TestRotationVerifyFailureStaysInVerifyingAndCanAbort`, `server/kek.TestRotationAbortStates`, `server/kek.TestRotationKeyRingUpdatesAtomicallyWithinStateTx`, `server/kek.TestRotationConcurrencyOrgCreationAndHMAC`, `server/orgs.TestCreateOrganizationRootKEKVersionByState`, `server/backups.TestBackupAndRestoreAcrossRootKEKRotation`, `server/daemon.TestKekRotateCLIAndSystemdDropIn`, `server/daemon.TestKekRotateImageFlow`, `server/daemon.TestKekPromote`, `server/daemon.TestKekRotateRestartTable`, `server/daemon.TestKekRotateBeginRefusesNonTTYWithoutPrintingKey`, `server/daemon.TestKekRotateBeginPasteBack`, `server/daemon.TestKekRotateFinishAndAbortStepOrderingAndFaultInjection`, `server/daemon.TestSchema9To10UpgradeAndRelabelWindow`, `server/daemon.TestUpgradeSchemaMigrateGuardsDuringOpenRotation`, `server/daemon.TestCustodyCommandsAcrossRootKEKVersions`, `server/daemon.TestSameFilePathAndCustodyRefusalThroughSymlinks`, `server/doctor.TestDoctorKEKRotationChecksAndArchivesByVersion`, `cmd/varlatch/internal/upgrade.TestInspectKeyRotationGuards`, `cmd/varlatch/internal/upgrade.TestPlanRollbackKeyRotationGuardsAndWarning` |
| Authorization is default-deny; Grants union additively; the fixed Member bundle denies production value access; Requirements restrict and never grant; admins do not bypass Requirements | **SHIPPED GUARANTEE** | `server/authz.TestEvaluateVectors`, `server/authz.TestDecideVectors`, `server/authz.TestLoadVectors` (the TypeScript evaluator's own results) |
| Org scope derives from authenticated identity + memberships; outsiders get not-found-equivalent responses; machine identities act only inside their own org | **SHIPPED GUARANTEE** | `server/daemon.TestScopedRoutesCheckTheOrganizationFirst`, `server/authz.TestRequireVisible`; replays `core` and `access` (outsiders, other Organizations' machines) |
| Tailnet-constrained retrieval fails closed: no Tailnet Context, wrong tag, a foreign tailnet, a device shared into the tailnet (WhoIs `Sharer`), the Varlatch node itself, or a node whose tailnet is no longer the pinned one ⇒ deny with a diagnosable code; the ordinary listener can never satisfy a Tailnet Requirement; a stolen credential used off-tailnet cannot retrieve constrained resources while the Requirement is in force (a credential that may manage policy can change or remove the Requirement itself, unless the organization enforces `requirement-protection`: section 5 and the guarantee below) | **SHIPPED GUARANTEE** | `server/tailnet.TestResolve`, `server/tailnet.TestPeersThroughThePinnedNode` (shared, foreign and self peers, against a real node and its control server), `server/tailnet.TestPinLifecycle`, `server/tailnet.TestAFailedCheckClosesAccess`, `server/daemon.TestTailnetListener`, `server/daemon.TestBrowserEndpoint` (TLS, device from the connection, origin allowlist), `server/httpserver.TestTailnetListenerServesTheAPIOnly`; replay `tailnet` (origins, route allowlist, the ordinary listener) |
| The dashboard's live-update stream (`GET /auth/events`) needs a live browser session and carries signals only: an Organization's signal goes to its members, an identity's to itself, checked as each is sent; a session's end, a revoked credential of the session and removal from an Organization end the stream. An Organization frozen for an incident signals nobody, and one that enforces `passkey-verification` nobody whose sign-in it would refuse, decided as each signal is sent; a stream that loses an Organization so is closed, what it had queued with it | **SHIPPED GUARANTEE** | `server/realtime.TestSignalsStayInScope`, `server/realtime.TestMembershipCheckedAtDispatch`, `server/realtime.TestRevocationAndRemovalCloseStreams`, `server/realtime.TestAFrozenOrganizationSignalsNobody`, `server/realtime.TestPasskeyVerificationHoldsSignalsBack`, `server/httpserver.TestEventsNeedASession`; suite `realtime-events` |
| Keys reach `varlatchd` as files only: it refuses to start (exit 78) with the Root KEK or the Backup Encryption Key in its environment, as hex in any case or unbroken base64 in either alphabet (or a mix), padded or not, or under a key variable's name, and in the image the admin commands and the CLI refuse too; the refusal never shows the value. On Coolify, which passes every variable to every service, this is what keeps a key out of it | **SHIPPED GUARANTEE** | `server/daemon.TestServeRefusesAKeyInItsEnvironment`, `server/daemon.TestAdminRefusesAKeyInTheImage`, `lib/keyenv.TestRefusal`; `go/image/check-image.mjs` (the published image: the refusals, and no key in `docker inspect` or `/proc/1/environ`) |
| Security Audit Events commit transactionally with mutations and before disclosure; the database refuses an UPDATE, DELETE or REPLACE of an audit row, and every event has the next position, without a gap. The refusal is a trigger: it binds what `varlatchd` runs, not whoever can open the file (section 5) | **SHIPPED GUARANTEE** | `server/db.TestAuditEventsAreAppendOnly`, `server/db.TestAuditEventsCannotBeReplaced`, `server/db.TestAuditPositionsHaveNoGapsUnderConcurrentWrites`; `server/daemon.TestKillDuringDisclosuresLosesNoAuditRow` (killed while answering), `server/daemon.TestFullDiskRefusesWritesKeepsReads` and `server/daemon.TestDiskFullBatchAnswersEveryDisclosure` (no audit row, no value) |
| Each retrieval (Effective Configuration, disclosure, validation, Capability exercise) reads everything from one read-only database snapshot: a value write, a parent write, a Contract activation, a rotation, or a Grant change that commits during the request is invisible to it, never half-applied | **SHIPPED GUARANTEE** | `server/values.TestParentWriteBetweenReadsIsInvisible`, `server/values.TestActivationBetweenReadsIsInvisible`, `server/values.TestRevocationAfterTheSnapshotBegan`, `server/values.TestConcurrentWritesNeverAbortARetrieval`, `server/values.TestStrictRetrievalFromItsSnapshot` (writes committed between a request's reads) |
| Every retrieval decryption is preceded by a committed audit event naming its exact version, including values decrypted only to expand references (audited one reference level at a time); a failed audit commit stops the request before that decryption, and a failed decryption leaves the audit event as the record of the attempt | **SHIPPED GUARANTEE** | The audit events, their order and their version IDs: replays `values`, `core` and `capabilities`. The commit before the answer: `server/daemon.TestKillDuringDisclosuresLosesNoAuditRow`, `server/daemon.TestDiskFullBatchAnswersEveryDisclosure`. The commit before the decryption: `server/values.TestDecryptionFollowsItsAuditCommit` (versions that cannot be opened, and refused audit inserts), through the one function every operation opens values with |
| Server-side sync delivery audits before it decrypts: each reconcile that selects at least one value version commits `sync.values_decrypted` naming the exact versions before decrypting them, even when it then pushes nothing (one that selects none decrypts nothing and commits no such event); a failed commit stops the reconcile before any decryption or push | **SHIPPED GUARANTEE** | `server/syncs.TestSyncDecryptionFollowsItsAuditCommit`, `server/syncs.TestConvergedRunCommits` (a run with nothing to push), `server/syncs.TestConvergeFixture` (replay `converge`), `server/syncs.TestCrashAtEveryCommit` (a crash after each commit) |
| The state manifest and `stateDigest` contain identifiers only (environment, contract revision and semantics version, item sources and version IDs), never plaintext or anything derived from it; the digest is identical for callers with different Grants on the same state, and changes with any captured version, source, rotation window, or contract. A strict retrieval returns values, manifest, and verdicts from one snapshot, or an error with no values | **SHIPPED GUARANTEE** | `server/values.TestTypeScriptFixtures` (replay `values`: digests equal to the TypeScript server's), `server/values.TestStrictRetrievalFromItsSnapshot` |
| Strict startup (`varlatch run --strict`) starts the command only if the environment it would receive satisfies the snapshot's active Contract at a semantics version the CLI implements: no missing, withheld, parent-only, invalid, or unresolved-reference item, no required item left out with `--omit`, an active Contract, and `contract.read`; otherwise it starts nothing and exits 78. Defaults fill only items with no stored value, never withheld ones; parent values are used only for names allowed with `--allow-inherited`, and are validated; an item named with `--omit` reaches the command neither delivered nor inherited | **SHIPPED GUARANTEE** | suite `strict-run`; `cmd/varlatch/internal/cli.TestValidationVectors` |
| Agent-safe strict startup (`varlatch run --strict --agent-safe`): Secret verdicts are computed only in the operator's preflight retrieval and only when the operator holds `secret.reveal` (never on `secret.use` alone, never for the Broker), after an audit event recording the attempt and purpose with no verdicts; the Broker's issuance decrypts nothing, is bound to the preflight's state by a digest that confers no authority, and names only the categories that changed on a mismatch; a Contract Secret present only in the parent environment is a violation, and `--allow-inherited` cannot name a Secret | **SHIPPED GUARANTEE** | suites `strict-run` and `broker`; `cmd/varlatch/internal/cli.TestAgentSafeStrict`; replay `capabilities` (issuance with a precondition) |
| Type generation fetches no configuration values, and the Typed Accessor's diagnostics contain no values. `varlatch types` makes one request, for a Contract Revision (`contract.read`), and writes a module of Contract metadata only (names, types, descriptions, examples, defaults, enum values, and the environment IDs of conditions); it rewrites the file only when its content changes, never writes through a symbolic link, and cleans Contract text so it cannot end a comment or hide in one. The accessor reads `process.env` and never writes to it or adds a variable; it converts with the revision's semantics version under the shared golden vectors; any problem throws one error naming items and reasons, never values, and an item that failed never reads as `undefined`; its object is read-only in strict and sloppy code. It applies no default unless asked, never after a strict run, and never to an item the run context records as withheld. The run context (`--strict` or `--export-context`) holds names and identifiers only. An exported context describes the same server state as the values the run delivers: `--export-context` compares the state digests of its two requests, retries, and starts nothing when they never agree. An unknown context version, malformed JSON, or a semantics version other than the module's throws; a Contract content hash other than the module's warns that the types are stale, and throws only when the application asks for that | **SHIPPED GUARANTEE** | `cmd/varlatch/internal/typegen.TestTypesVectors` (both generators, byte for byte), `cmd/varlatch/internal/typegen.TestRuntimesAreTheTypeScriptOnes`, `cmd/varlatch/internal/cli.TestTypesNeverWritesThroughALink`; the accessor runtimes' own tests (`packages/accessor`, `packages/accessor-python`); suite `client-runtime` (generated from the active revision, compiled, run under `--export-context`) |
| Audit events contain identifiers only: no plaintext, key/credential material, or value-derived hashes; value changes are expressed as version-ID transitions | **DESIGNED INVARIANT** | `server/audit.TestRecordAndSerializeVectors`; `server/audit.TestRecordRefusesUnknownTypes`; suites `server-logs` and `client-runtime` (no value in the logs or the audit export); reviewed, not schema-proven |
| Human authentication is passkey-only: no password database, no SMTP; setup/invite grants are high-entropy, single-use, expiring; replay is rejected; sign-in without an authenticator fails | **SHIPPED GUARANTEE** | suite `passkey`; `server/auth.TestEnrollmentConsumesGrantOnce`, `server/auth.TestEnrollmentRaceConsumesOnce`, `server/auth.TestChallengesSingleUseAndBound`, `server/auth.TestOriginAndRPID`, `server/auth.TestConcurrentAssertionsNeverMoveCounterBack`; `server/httpserver.TestIngressOriginsAndRPID`, `server/httpserver.TestTailnetListenerRunsNoCeremony` |
| Break-glass is narrow: recovery targets a named Installation Admin; disabled admins need explicit `--enable`; `--new-admin` only when zero enabled admins exist; every issuance/consumption is audited | **SHIPPED GUARANTEE** | `server/auth.TestRecovery`, `server/daemon.TestAdminThroughTheDaemonAndOffline`, `server/daemon.TestRecoverTakesItsSubjectsGate`; a recovery with `--cli-credential` makes a CLI credential with no expiry: it lasts until it is revoked |
| Opaque credentials are hashed at rest, shown once, individually revocable with immediate effect; expiry and disabled-identity checks apply on every request | **SHIPPED GUARANTEE** | `server/auth.TestCredentialRefusals`; replay `identities`; `server/identities.TestRetireWaitsForAnIssuanceAndRevokesItsCredential`, `server/identities.TestIssueAndRetireRaceToNoLiveCredential` |
| A dashboard bearer ends with the browser session it was minted from: deleting a session row, by any writer (sign-out, the removal of an expired session, a deleted user, the public-URL change), revokes that session's live `browser` credentials in the same transaction and records each as `credential.revoked` with the reason `session-ended` (the public-URL change revokes them first, with its own reason); a bearer is issued only while its session row exists, holding it, and never for longer than the session has left, so a sign-out racing an issue never leaves a live bearer. The CLI credential from the browser handoff keeps its own lifetime (12 hours by default, at most 24) and is revoked by `varlatch logout` | **SHIPPED GUARANTEE** | `server/db.TestSessionEndRevokesItsBrowserCredentials`, `server/db.TestSessionEndCoversBulkDeletesAndTheUserCascade`, `server/db.TestSessionEndIsInTheDeletingTransaction`, `server/db.TestSessionEndAfterAnotherRevocationRecordsOnce`, `server/auth.TestSessionEndRevokesBrowserCredentialsOnly`, `server/auth.TestSessionExpiry` |
| Expired preview environments fail closed for retrieval and mutation, synchronously, with no dependence on a cleanup worker | **SHIPPED GUARANTEE** | replays `core` and `values` (reads, writes, change sets, validation, strict retrieval and rotations in an expired environment) |
| Contract authority is server-side: revisions are content-hashed server-side (client hashes untrusted), activation is a separate audited action with a semantic diff; unknown environment names in a schema file's `env(...)` fail loudly before anything is pushed | **SHIPPED GUARANTEE** | replay `core`; `lib/contract.TestNormalizeVectors`, `lib/contract.TestDiffVectors`, `lib/contract.TestParseVectors`; `server/contracts.TestConcurrentPushesMakeOneRevision`, `server/contracts.TestConcurrentActivationsDiffWhatTheyReplace`; `packages/env-schema` tests |
| `secret.use` is distinct from `secret.reveal`, never in the Member bundle, arrives only via explicit Grants, and is tailnet-constrained | **SHIPPED GUARANTEE** | `server/authz.TestEvaluateVectors`, `server/authz.TestActionsMatchTypeScript`; replay `capabilities` |
| Capability issuance never expands authority: exercise re-evaluates the Agent's `secret.use` (incl. Tailnet Requirements against the exercise request) against current state; Grant revocation, Capability revocation, and expiry all deny the very next exercise; rotation resolves at exercise (Model B) | **SHIPPED GUARANTEE** | `server/capabilities.TestTypeScriptFixture` (replay `capabilities`); suite `broker` |
| Capabilities are unforgeable handles: exercise needs the ID, the hash-at-rest capability secret, and the bound Broker's bearer, all agreeing; mismatches are existence-hidden | **SHIPPED GUARANTEE** | replay `capabilities` (a wrong secret, another Broker, a person, another environment) |
| A Capability issued for another Broker (Go server) widens nothing: issuing needs an explicit `capability.issue` Grant in scope (no built-in role holds it; it counts for service, workload, ci and broker identities only), the named identity must be a live Broker of the same Organization, only that Broker can exercise it, the Agent's `secret.use` is still evaluated at exercise, and so is the issuer's `capability.issue`; callers without the right are told `Not found`. Issuer and Broker are both in the audit events | **SHIPPED GUARANTEE** | `server/capabilities.TestIssueForAnotherBroker`, `server/capabilities.TestIssuingForAnotherWidensNothing`, `server/capabilities.TestWhoMayNotIssueForAnother`, `server/capabilities.TestTheIssuersRightIsEvaluatedAtExercise`, `server/capabilities.TestRevokeOfRetiredEndsAnIssuersCapability`, `server/capabilities.TestListAndRevokeWhatWasIssued` |
| An exercise-only credential (Go server) exercises Capabilities issued for its Broker, of its run when its binding names one, and is refused every other `/v1` operation, reads included: one check at authentication lets through one route pattern, so a route added later refuses it too | **SHIPPED GUARANTEE** | `server/capabilities.TestEveryOtherOperationRefusesAnExerciseOnlyCredential` (every operation), `server/capabilities.TestExerciseOnlyCredential`, `server/capabilities.TestRunIDClaim` |
| A token exchanged under a binding with `singleExchange` (always on for exercise-only bindings) is exchanged once, across restarts and concurrent requests; a single-use Capability is exercised once, likewise | **SHIPPED GUARANTEE** | `server/capabilities.TestATokenIsExchangedOnce`, `server/capabilities.TestATokenIsExchangedOnceUnderConcurrency`, `server/capabilities.TestSingleUse`, `server/capabilities.TestSingleUseUnderConcurrency`, `server/capabilities.TestARevocationHoldsThroughARefusedSingleUse` |
| An OIDC binding's limits (Go server, ADR-0060) are never exchanged away: a verified token that carries a claim whose name starts with `varlatch:` is refused before any binding is matched (`reserved-claim`); a binding whose stored limits this server does not understand (a later release's, or damaged) matches no token, and still counts as limited for its identity; `varlatch upgrade --rollback` to a release before 0.51.0 refuses while a limited binding is live (checked again after the stop). Residual: a release before 0.51.0 reached another way (an archive restored by hand) matches the stored limits as a plain claim, so the identity provider must not let a workload set a `varlatch:` claim | **SHIPPED GUARANTEE** | `server/capabilities.TestReservedClaimsInTokensAndUnknownLimits`, `server/oidc.TestABindingWithAnUnknownLimitMatchesNothing`, `server/oidc/limits.TestAnUnknownLimitIsNotUnderstood`, `server/oidc/limits.TestHasReserved`, `cmd/varlatch/internal/upgrade.TestARollbackBelowLimitsWaitsForLimitedBindings`, `cmd/varlatch/internal/upgrade.TestLimitedBindingsBlockARollbackBelowLimits`, `server/daemon.TestAdminSchemaIdentityCountsLimitedBindings` |
| A seed of one-time codes (Go server) is delivered by no path but an explicit disclosure that names its item and asks for seeds (`secret.reveal`, audited): retrievals, runs, effective configuration, bulk and named disclosures, exports, scans, sync targets, references, search, events, audit and logs leave it out, and a version marked as a seed is refused by the code that opens values | **SHIPPED GUARANTEE** | `server/capabilities.TestNoOtherPathDeliversASeed`, `server/capabilities.TestNoOperationAnswersWithASeed` (every GET and POST), `server/capabilities.TestASeedAndTheContract`, `server/capabilities.TestTamperedSeedsFailClosed`; `server/syncs.TestSeedsAreNeverPushed`; `cmd/varlatch/internal/cli.TestASeedIsListedAndNotDelivered`, `cmd/varlatch/internal/cli.TestValuesSetTOTP`; `apps/web` `oneTimeCodes.test.tsx` |
| A code asked for as `fresh` is of a period for which this server gave none under the stored seed, across restarts and concurrent requests, until the seed is written again or a backup restored | **SHIPPED GUARANTEE** | `server/capabilities.TestFresh`, `server/capabilities.TestFreshUnderConcurrency` |
| On a server that does not know seeds (an earlier release after a rollback) an item that holds one has no value, and a write meant as a seed is refused, never stored as a value | **SHIPPED GUARANTEE** | `server/capabilities.TestAnOlderServerReadsNoSeed` |
| An OAuth connection's refresh token and client secret (Go server) are delivered by no path, `secret.reveal` included, and its access token by the exercise of a Capability alone: retrievals, runs, disclosures, exports, scans, sync targets, references, search, the connection's own operations, events, audit, logs and errors hold none of them, nor text the provider wrote | **SHIPPED GUARANTEE** | `server/capabilities.TestNoOtherPathDeliversAToken`, `server/capabilities.TestNoOperationAnswersWithAToken` (every GET and POST), `server/capabilities.TestAnEchoingProvider`, `server/capabilities.TestConnectAndExercise` (every row and the log); `server/syncs.TestConnectionsAreNeverPushed`; `cmd/varlatch/internal/cli.TestAConnectionIsListedAndNotDelivered`; `apps/web` `oauthConnections.test.tsx` |
| A connection's client secret, codes and tokens go to the endpoints pinned when it was made and to no other host; those are all on one host, or on hosts that were named when it was made, are in its redirect URI and in its events, and are shown before a client secret is typed and before a browser goes to a generic provider: metadata read again is not believed, redirects are not followed, plain http is refused, every connection is decided by the outbound policy when it opens, and parameters changed in the database open neither the secret nor a token | **SHIPPED GUARANTEE** | `server/capabilities.TestEveryAddressIsOnANamedHost`, `server/capabilities.TestAProviderOnSeveralHosts`, `server/capabilities.TestAPresetsHosts`, `server/capabilities.TestAClientSecretIsForItsServer`, `server/capabilities.TestDiscoveryIsOnceAtTheStart`, `server/capabilities.TestEndpointsArePinned`, `server/capabilities.TestProvidersInside`, `server/capabilities.TestMixUp`, `server/capabilities.TestARefreshThatFails`; `server/oauth/oauthparams.TestEndpointHosts`; `apps/web` `oauthConnections.test.tsx` |
| Connecting needs the person and the browser session that began it: the state and the code are good once, PKCE is always S256, and the redirect URI, the issuer (RFC 9207), the ID token and the account are checked before anything is kept; another account than before is refused unless confirmed, after a change of the provider or the client too | **SHIPPED GUARANTEE** | `server/capabilities.TestTheStateIsOneSessionsAndOnce`, `server/capabilities.TestWhatIsWrongWithAnAnswer`, `server/capabilities.TestMixUp`, `server/capabilities.TestAnotherAccount`, `server/capabilities.TestAnotherAccountAfterAChange` |
| A connection to a person's account is made, and once connected deleted, by a person; a machine with `config.value.write` can pause or disconnect it and replace its client secret, and makes a client's own | **SHIPPED GUARANTEE** | `server/capabilities.TestWhatAMachineMayDoToAConnection`, `server/capabilities.TestEndpointsArePinned` |
| A connection is refreshed by one request at a time, in this process and across processes on one database; the answer's refresh token is stored in the same job as its access token, before anyone gets that, and the one that was used stays stored until then, through a crash at any point; an answer is kept however long its request waited before it was sent, and the request that asked for it may be gone | **SHIPPED GUARANTEE** | `server/capabilities.TestAnAnswerAfterALongWaitIsKept`, `server/capabilities.TestOneRefreshServesAll`, `server/capabilities.TestTwoProcessesRefreshOnce`, `server/capabilities.TestAProcessThatEndsDuringARefresh`, `server/capabilities.TestALostAnswer`, `server/capabilities.TestRacesWithARefresh` |
| Refreshes are bounded: for a longer validity alone one is asked for once a minute at most (or a quarter of a shorter life), and one nobody asked for keeps a refresh token within its announced life alone, every ten minutes at most; connections that cannot be refreshed, or are slow, hold up no other Organization's | **SHIPPED GUARANTEE** | `server/capabilities.TestMinValidityAsksOnceAMinute`, `server/capabilities.TestKeepaliveEndsWithTheToken`, `server/capabilities.TestKeepaliveIsNotHeldUp` |
| A connection's hosts bound where its access token may go, at issuing and again at each exercise; nothing is refreshed while the Organization is frozen or the connection is paused, disconnected or deleted | **SHIPPED GUARANTEE** | `server/capabilities.TestHosts`, `server/capabilities.TestAnInheritedConnection`, `server/capabilities.TestFrozenPausedAndDeleted`, `server/capabilities.TestRacesWithARefresh` |
| On a server that does not know OAuth connections such an item has no value, and nothing of it is refreshed | **SHIPPED GUARANTEE** | `server/capabilities.TestAnOlderServerReadsNoConnection` |
| An entry link (Go server) writes one item's value, once, while the item's value is the one there was when the link was made, its parent's included; of several submissions at once, one is taken, in the job that writes the value; nothing reads through a link, and looking at one, a scanner that runs the page included, uses nothing up | **SHIPPED GUARANTEE** | `server/capabilities.TestAValueIsEnteredOnce`, `server/capabilities.TestSubmittedByManyAtOnce` (`-race`), `server/capabilities.TestAChangedValueEndsTheLink`, `server/capabilities.TestReplacing`, `server/capabilities.TestAnInheritedValueIsNotOverridden`, `server/capabilities.TestAnEntryLinkIsDurable` |
| Who makes an entry link gains no read, reveal or overwrite by it: `entry-link.create` and `entry-link.create-open` are in no role, count for no agent and no person, and replacing needs `config.value.write`, of the maker or, for a link made `asEnterer`, of who enters the value; the maker's right, the freeze, and who the link is for are decided again when the value is entered | **SHIPPED GUARANTEE** | `server/capabilities.TestWhoMayMakeEntryLinks`, `server/capabilities.TestEntryLinkActionsAreNoBuiltInRoles`, `server/capabilities.TestWhoMayEnter`, `server/capabilities.TestWhatEndsWithItsMaker`, `server/capabilities.TestFrozenAndDeleted`, `server/capabilities.TestPasskeyVerification` |
| A link made `asEnterer` is made only by an identity whose approval on `/connect` said that it can ask for changes, while `connect_apps` names that app: `entry-link.create` alone, or an approval from before, asks for missing values only. It is entered only by a signed-in member who holds `config.value.write` there when the value is written, and is never open to anyone; no other link ever uses the right of who enters. The entry page leads back only to the address of the app that an approval on `/connect` made the link's identity for, and shows only that app's words as its own label; nothing in a link says either | **SHIPPED GUARANTEE** | `server/capabilities.TestWithTheRightOfWhoeverEnters`, `server/httpserver.TestConnectAppWithEntryLinks`, `server/db.TestVersion24MarksAppsThatAskForValues`; `apps/web` `entryLinks.test.tsx` |
| An entry link ends with the credential that made it, decided in the job that writes the value: a machine's when it is revoked, its identity retired, a service credential expired or an exchanged one's binding revoked; a person's when they revoke any of their credentials from elsewhere than the browser session or login it was made with, sign out their other browsers from another session, or lose the membership. The expiry of a short credential and signing out end none. Its holder is not told why | **SHIPPED GUARANTEE** | `server/capabilities.TestAMachinesLinkEndsWithItsCredential`, `server/capabilities.TestALinkOutlivesNoServiceCredential`, `server/capabilities.TestALinkOfAnExchangedCredential`, `server/capabilities.TestAPersonsLinkEndsWithAWithdrawal`, `server/capabilities.TestAPersonsOrdinaryEndsEndNoLink`, `server/capabilities.TestRevokedWhileALinkIsUsed`, `server/capabilities.TestRevokedWhileLinksAreMade` (`-race`) |
| An app connected on `/connect` (Go server) gets one credential that reads one environment (and those derived from it), after the approval of a person holding `identity.manage` and `policy.manage` with a trusted passkey, whatever the Security Controls; the approval is for exactly that app, its words, its key and that environment; an app the operator did not name in `connect_apps` is refused, and so is every caller but the dashboard's session (a machine, a stolen CLI sign-in), which would be given the credential in the app's name; the credential is in the answer only sealed to the app's key and bound to the environment's names | **SHIPPED GUARANTEE** | `server/httpserver.TestConnectApp`, `server/httpserver.TestWhoCannotConnectAnApp`, `server/config.TestParseErrors` |
| An app that signs in with its own tokens is connected with the same approval, and no credential is made. Its own identity issues Capabilities and lists names; only an Agent that exists for it has `secret.use`, in the chosen environments; its machines' sign-ins only exercise, for one run. Its issuers must be at its own address, and no token signs in without the value that was answered to the approver's browser | **SHIPPED GUARANTEE** | `server/httpserver.TestConnectAppWithTokens`, `server/httpserver.TestWhatAnAppWithTokensCannotAsk`, `server/capabilities.TestAConnectedAppUsesASecret` |
| Unknown entry links, however many somebody asks for, stop no link that there is, behind the same address either | **SHIPPED GUARANTEE** | `server/capabilities.TestUnknownLinks` |
| An entry link's secret is in no request's address or header, no log, audit event, webhook or table (its hash is), and the value entered is in none of them and in no answer; the entry page loads nothing from another origin, sends no referrer, cannot be framed, and shows the caller's words as text without links, marked as the caller's, and never one link's words over another's secret | **SHIPPED GUARANTEE** | `server/capabilities.TestAValueIsEnteredOnce` (every row); `server/httpserver.TestTheEntryPagesHeaders`; `server/entry.TestDescriptions`, `FuzzDescription`; `apps/web` `entryLinks.test.tsx` |
| These limits fail closed on a server that does not know them (an earlier release after a rollback): it accepts neither the credential, nor an exchange under the binding, nor the Capability | **SHIPPED GUARANTEE** | `server/capabilities.TestLimitsFailClosedOnAnOlderServer` |
| Reference expansion at exercise is strict and capability-bound: referenced Secrets must be named in the Capability, non-sensitive pull-ins require the Agent's `config.value.read` and are audited before use, and any unresolvable reference denies the exercise rather than sending literal `${NAME}` upstream | **SHIPPED GUARANTEE** | replay `capabilities`; `server/values.TestExpandReferences`; suite `broker` |
| Destination constraints are canonical host+port; wildcards never match the apex; every hop is independently checked and successful exercise is audited (host+port + `item@versionId`) before decryption | **SHIPPED GUARANTEE** | `server/authz.TestDestinationVectors`; replay `capabilities`; suite `broker` |
| For a Broker that types (Go server), a Capability's destinations are pages (scheme, host, port, path prefix of whole segments) or applications on the Broker's own machine. What the Broker reports is compared and recorded, refusals included; an address that could be read two ways (credentials, dot segments, encoded or doubly encoded separators, backslashes, control characters, another scheme) matches nothing; queries and fragments are neither compared nor recorded, nor are credentials, path parameters and window titles ever recorded, refusals included; a frame's page and the page around it both have to be named; the machine of an application is the authenticated Broker. Issuing never mixes these with hosts, and a value is released only for a target that its destination takes. **The report is the Broker's word: this is not containment** (§6) | **SHIPPED GUARANTEE** | `server/authz.TestParsePlace`, `server/authz.TestPagesMatch`, `server/authz.TestApplicationsMatch`, `server/authz.TestWhatIsRecordedOfAPage`, `FuzzPageMatch`, `FuzzPlace`; `server/capabilities.TestNothingElseOfAReportIsKept` (`places_test.go`: every row and the log) |
| The audit log's `targets` and `placements` have one entry for each there is, whatever the names in them | **SHIPPED GUARANTEE** | `lib/targets.TestRecorded`, `FuzzRecorded`, `lib/targets.TestParseAny`; `server/capabilities.TestPlacementsAreRecordedAsTheyAre` |
| On a server that does not know pages and applications, a Capability for them is neither issued nor exercised | **SHIPPED GUARANTEE** | `server/capabilities.TestAnOlderServerMatchesNoPage`; `server/authz.TestHostsMatch`, `FuzzPlace` |
| In agent-safe runs the Agent Run's environment holds opaque placeholders and no reusable Varlatch credential; substitution happens only in broker-originated, TLS-verified requests to allowlisted destinations, at the Substitution Targets recorded on the Capability; redirects are relayed, never followed with substituted material; CONNECT to secret-using destinations is refused (no MITM) | **SHIPPED GUARANTEE** | `cmd/varlatch/internal/broker.TestBrokerScenarios`, `cmd/varlatch/internal/broker.TestWireVectors`, `cmd/varlatch/internal/broker.TestWrongCredentialReachesNothing`; suite `broker` (real TLS upstream, redirect and decoy targets) |
| Substitution targets: a Placeholder is substituted only at a target the operator gave on the command line and varlatchd recorded on the Capability (a named header, query parameter, JSON pointer, or form field; never a transport-owned header), at most once per target; the Agent cannot add or widen a target. A secret-bearing agent-safe run without a target or `--omit` for every stored Secret does not start, and varlatchd refuses both issuance and exercise of a Capability without targets, including one issued before the upgrade. Ambiguity in a targeted surface blocks the request (stray or repeated Placeholders, repeated or folded headers, repeated names under any spelling, encoded Placeholders, duplicate JSON keys, mismatched content types, coded bodies). A request the Broker refuses before forwarding (a target, ambiguity, issuance, exercise or connection check that fails) sends zero bytes of it to the destination: before exercise nothing is decrypted, after exercise the value is dropped. A failure after forwarding began (a lost connection, an idle cutoff, a response the Broker will not relay) reaches the Agent as a `502` although the destination may have received and acted on the request. Exercise returns only the placed Secrets, and every version it decrypts, reference dependencies included, is named by a committed audit event first. Stored and Contract Secrets inherited from the operator's shell never reach the Agent, and with an active Contract the run needs `contract.read` | **SHIPPED GUARANTEE** | `cmd/varlatch/internal/broker.TestPlacementVectors`, `cmd/varlatch/internal/broker.TestSameTargetsVectors`, `cmd/varlatch/internal/broker.TestBrokerScenarios`; replay `capabilities`; suites `broker` and `strict-run` |
| Response scrubbing (defense in depth, never part of the confidentiality guarantee): in the response to a Broker-substituted request, every value of 8 bytes or more exercised for that request (and a rotating item's retiring value; a shorter one is not scrubbed and is named, never shown) is replaced, where it appears complete, with a Placeholder in the status line, every header, and every body byte, as written, JSON-escaped, percent-encoded, and in base64/base64url at every alignment; an overlap region becomes one Placeholder and no byte of any match survives, at every chunking; framing is decided before any header is sent (a small identity body is read whole and relayed exactly when nothing matched; anything else is decoded from `gzip`/`deflate`/`br` and streamed; any other coding is a `502`); a failure after headers aborts without a terminating chunk; held bytes are never released on a timer or an error; substituted responses are bounded at 64 MiB of decoded content and 120 seconds idle; no value is held after a response ends | **SHIPPED GUARANTEE** | `cmd/varlatch/internal/matcher.TestStreamVectors` (every split, against the TypeScript output), `cmd/varlatch/internal/broker.TestBrokerScenarios`, `cmd/varlatch/internal/broker.TestWireVectors`, `cmd/varlatch/internal/broker.TestLimitsKeepTheirDefaults`; suite `broker` |
| Output redaction (`varlatch run --redact`; a guard against accidents, never part of the confidentiality guarantee): in the command's piped stdout and stderr, each Secret delivered to the command in this run, and nothing fetched to build the filter, is replaced with `[REDACTED:<name>]` as written, JSON-escaped, percent-encoded, and in base64/base64url at every alignment; an overlap region becomes one marker and no byte of any match survives, at every chunking, including a multi-byte character split across writes; output is matched as bytes, so output with no match (binary included) is relayed byte-exact; held bytes are never released on a timer, are released unchanged only when a stream ends cleanly, and are discarded when the run is interrupted or its output closes; no sequence in the output disables masking; values under 8 bytes are not registered and are named, never shown; stdin, signals, and the exit code pass through; a terminal stdout or stderr, and `--agent-safe`, are refused before anything is fetched | **SHIPPED GUARANTEE** | `cmd/varlatch/internal/matcher.TestStreamVectors`, `cmd/varlatch/internal/matcher.TestRelayVectors`, `cmd/varlatch/internal/matcher.TestRelayNeverReleasesOnATimer`, `cmd/varlatch/internal/matcher.TestRelayInterruptDiscardsHeld`; suite `client-runtime` (a Secret the server delivered never appears in piped output, split across writes or on stderr) |
| Local secret scanning (`varlatch scan`; a guardrail against accidents, not data-loss prevention): the values are the selected environment's Secrets this identity may retrieve, at their current and retiring versions, from one ordinary disclosure that needs `secret.reveal` and whose audit event, committed before any decryption as for every disclosure, records `purpose: "scan"`; a purpose outside the allowlist is refused before anything is audited, and a purpose grants nothing; nothing is disclosed when no file would be read; values are held in memory for the scan only, and no value, fragment, hash, or fingerprint of one reaches the output, the baseline, or any file; `--staged` reads the blobs the Git index records, never the working tree, including Git's temporary index inside a hook; content is scanned as bytes across the whole file, so values spanning lines are found, in the forms output redaction uses, and only complete occurrences are findings; a finding carries the file, line, byte column, item, version, and form, never the value or anything else from its line, even with two Secrets on one line; a file over a size bound, unreadable, a symbolic link, a submodule, or an unmerged path is listed as not scanned and makes the scan exit non-zero, never clean; allow markers and baseline entries hold item names, paths, and version IDs only, and a baseline with any other field is refused; the pre-commit hook is installed only by `--install-hook` and never replaces a hook it did not write | **SHIPPED GUARANTEE** | `cmd/varlatch/internal/matcher.TestScanVectors`, `cmd/varlatch/internal/scan.TestEngineVectors`, `cmd/varlatch/internal/scan.TestSourceVectors`, `cmd/varlatch/internal/scan.TestBoundsBeforeReading`, `cmd/varlatch/internal/cli.TestScanNeverShowsAValue`, `cmd/varlatch/internal/cli.TestScanDisclosesOnce`, `cmd/varlatch/internal/cli.TestInstallHookRefusesALink`; replay `values` (the purpose, audited); suite `client-runtime` |
| Sync Targets are opt-in standing disclosures: creation/widening passes a write-time gate (`secret.reveal`/`config.value.read`, decision-time provenance recorded); every push commits `sync.push_attempted` before material leaves; a destination has exactly one writer; Platform Adapters are a closed allowlist (no generic push-to-URL); Platform Credentials rest KEK-wrapped and are never redisplayed; credential replacement re-authorizes every referencing Target atomically; access checks only read, send a stored credential only to its Connection's base identity, return Varlatch's own verdict instead of platform text, and are audited | **SHIPPED GUARANTEE** | replays `targets`, `connections` and `converge`; `server/syncs.TestFenceAtEveryProviderCall`, `server/syncs.TestCrashAfterProviderAccepts`, `server/syncs.TestSyncOffRefusesTargetWrites`; `lib/sync.TestTypeScriptExchanges`, `lib/sync.TestSealedBoxAsTypeScript`; suite `sync` |
| GitHub App connections store no token: the App's private key rests KEK-wrapped, bound to its App row and purpose, and is never returned; each push, check, or listing gets an installation token minted for that use and never stored (one repository with secrets or environments write for a push, read for a destination check; installation-wide metadata read for a Connection-only check or a listing); registration state is stored only as a hash, single-use, bound to the actor, Organization, and intended GitHub account, and an App GitHub created on another account is refused and never stored; key rotation re-authorizes every non-revoked Target on the App's Connections atomically, behind each Target's write-time gate; removal revokes every Connection on the App and deletes the key | **SHIPPED GUARANTEE** | replays `github-app` and `github-mint`; `server/githubapps.TestTwoCompletionsOneReachesGitHub`, `server/githubapps.TestControlChangeWaitsForAnImport`, `server/syncs.TestAppRekeyedBetweenTheCallAndTheFinalJob`, `server/syncs.TestAppConnectionTargetsConverge` (the narrowed token); suite `sync` |
| Deletion erases from the live database. Deleting a Project erases every version of its values (payload and wrapped key cleared, under a check constraint), those of environments deleted earlier included, and revokes its Capabilities and Sync Targets, in one transaction. Deleting an Organization is a request: it freezes the Organization at once (every operational change is refused inside the writer's own transaction, so a write in progress finishes first and a later one sees it) and, after a waiting period of 1 to 30 days and another admin's approval when there were several, ends every membership, retires machine identities, erases every value, and destroys the Organization KEK, so nothing it protected can be read through the key hierarchy. The deleted Organization's audit log stays readable only by the people who held Organization-level `audit.read` at that moment; an Installation Admin can remove such a reader, never add one or read the events | **SHIPPED GUARANTEE** | replays `project-deletion` and `org-deletion`; `server/daemon.TestKillDuringOrganizationDeletion`, `server/githubapps.TestOrganizationDeletionEndsTheApp`, `server/identities.TestReactivateRefusesAnIdentitySuspendedByADeletion`, `server/auth.TestInvitationNeedsALiveOrganization`; suite `deletion` |
| Organization authority does not extend to the host's network. Every request varlatchd makes for an Organization (webhook delivery; the Coolify and Convex adapters, their checks, listings and redeploys; GitHub; OIDC discovery and JWKS) goes through one outbound policy: public addresses over https are allowed; private addresses (RFC 1918, carrier-grade NAT, unique-local) need the host operator's `outbound_allow`; loopback, link-local, metadata and the other host-only ranges open only through a CIDR entry inside them; unspecified, multicast and reserved addresses never open. Every DNS answer must be allowed; the check runs inside the connection, so a socket only receives addresses that were checked and a changed DNS answer cannot move it; redirects are never followed and no environment proxy applies. The allow list is host configuration only, never in the database or the API. A refusal loses nothing: webhooks keep their position and Sync Targets neither spend their failure budget nor get disabled. OIDC discovery and JWKS fetches are bounded per issuer (one at a time, a negative cache with backoff, bad tokens never touch the caches). | **SHIPPED GUARANTEE** | `server/outbound.TestTSVectors`, `server/outbound.TestConnectionCheck`, `server/outbound.TestRebinding`, `server/outbound.TestNoRedirectsProxiesOrCredentials`, `server/outbound.TestControlRefusesUncheckedAddresses`; `server/oidc.TestTypeScriptBoundsVectors`; `server/syncs.TestRefusedRunIsNotAFailure`, `server/webhooks.TestOutboundRefusals`; `server/outbound.TestNoRequestOutsideThePolicy` fails the build on a request made outside the policy, apart from its counted exceptions (destinations the host configured) |
| Sync ledger content identity is a keyed fingerprint (HKDF from the Org KEK, per Target), never a bare hash; fingerprints appear in no audit event or log | **DESIGNED INVARIANT** | Enforced by the ledger's only writer and the audit input shape; replay `converge`; reviewed, not schema-proven |
| An organization frozen for an incident refuses every request of its members and machine identities, reads included, except named exceptions: sign-in and the lift, the audit log (recording, reading, export, webhook delivery), metadata reads that find what to revoke (never a value), and operations that only take authority away. The freeze is checked at the organization's entry for every request, inside retrieval and Capability snapshots, and inside each writer's transaction on the single writer, so once it commits no new request reads or changes anything outside the exceptions; work that had already passed its check finishes, at most one request each. Outsiders get their usual answers. Sync Targets take no lease and a run stops at its next send check; the deletion worker waits for the lift; Freezing needs a person's credential with `organization.manage`; lifting always needs that person's step-up approval with a trusted passkey, bound to the freeze, or the host operator (section 5). Each refusal is audited once | **SHIPPED GUARANTEE** | `server/freeze.TestFreezeAndLift`, `server/freeze.TestOrganizationTakersWaitForAnEffect`, `server/authz.TestFreezeVectors`; replays `security` (freeze, lift) and every other one that names a frozen Organization (about 100 requests); `server/syncs.TestFreezeMidRunYields`, `server/orgs.TestRenameWaitsForAFreeze`. Every route is not enumerated by a Go test |
| Loosening an organization's security control (its mode towards off, a longer credential lifetime, or cleared lifetimes, alone or within a mixed change) needs `organization.manage`, a person's credential, and a step-up approval: a fresh WebAuthn assertion with user verification by a trusted passkey of the person who asked, through a challenge bound to the approval and their dashboard session, for exactly that change (operation, organization, control, normalized request, expected version) and the requester that asked: the exact CLI credential, or a live browser credential of the same dashboard session. Only that person can see or approve it; it is used at most once, inside the change's transaction, and expires 2 minutes (dashboard) or 10 minutes (CLI) after it was asked for. Machine credentials can never change a control. Only a control the release unlocks can be set to `enforce` (capability `security.enforce.<control>`; this release: all four, `requirement-protection`, `credential-lifetime`, `passkey-verification` and `admin-step-up`; every control stays off until an admin turns it on), and turning it on needs no approval; the host operator's reset bypasses all of this (section 5) | **SHIPPED GUARANTEE** | `server/security.TestLooseningConsumesItsApproval`, `server/security.TestNoIntentForAMachine`, `server/security.TestClassifyChange`, `server/security.TestApprovalVectors`, `server/auth.TestApprovalSessionEndedAndCancel`, `server/auth.TestMachineCredentialCannotAskForApproval`; replay `security`; suite `security` |
| While an organization enforces `requirement-protection`, editing or revoking one of its Tailnet Requirements needs the requester's step-up approval (a trusted passkey with user verification, as above) for exactly that request: the Requirement, its resulting target and selector and the version the edit expects, or for a revocation the version the server read, checked again in the edit's transaction. A stolen sign-in or session, or a machine credential holding `policy.manage`, cannot edit or remove a Requirement without the person's passkey: a machine credential is refused outright. The mode is read inside the edit's transaction on the single writer, so an edit either commits before a mode change or sees it. The approval is used once, in the edit's transaction; a failed edit leaves it usable until it expires. Creating a Requirement, and an edit that changes nothing, need none. While any organization of a person enforces a control, removing that person's trusted passkey needs an approval too | **SHIPPED GUARANTEE** | replay `requirements` (binding by person, target, body, operation and version; machine refusal; Idempotency-Key); `server/access.TestRequirementsFixture`, `server/auth.TestRemovingATrustedPasskeyNeedsAStepUpApproval`, `server/httpserver.TestPasskeyRemovalStepUpOverHTTP` |
| While an organization enforces `credential-lifetime`, every machine credential issued in it from then on expires: creating a service, workload or broker identity with its first credential, and issuing another credential for one, give a credential asked for without a lifetime the organization's default lifetime, and refuse a lifetime above its maximum (`CREDENTIAL_LIFETIME_EXCEEDED`) before anything is created or issued, whoever asks, a person or a machine credential. The mode and lifetimes are read inside the issuing transaction on the single writer, so an issuance either commits before a change of the control or follows it; lengthening the lifetimes or turning the control down needs a step-up approval (above). Credentials issued before it was enforced keep their expiry, possibly none; people's sign-ins and OIDC-exchanged and agent-run credentials keep their own, shorter bounds and are not affected | **SHIPPED GUARANTEE** | replay `identities` (off, report and enforce; the default applied, above the maximum refused); `server/db.TestCredentialLifetimeConfigCheck`, `server/security.TestChangeWaitsForAnEffect` |
| While an organization enforces `passkey-verification`, a request by any credential of a person (a kind other than browser or CLI counts as having no evidence) is refused in that organization (`PASSKEY_VERIFICATION_REQUIRED`) unless the credential carries sign-in evidence that the authenticator verified the person (PIN or biometric) with a passkey that is trusted when the request arrives (an unconfirmed passkey counts only once confirmed; a removed one no longer counts). The evidence belongs to the session or credential of the ceremony that produced it: a sign-in, a device sign-in approval, or the browser session a CLI handoff came from; another session of the same person does not inherit it. The requester is identified when the request arrives; the decision is taken at the request's consistency point: a write decides in the transaction that writes, on the single writer (so it commits before a control change or reads the new mode); a retrieval, validation or disclosure decides in its snapshot and reads nothing again; a metadata read decides after its lookups, before it answers; an operation that decrypts or uses a credential, calls out or spends a one-use artifact decides after its local lookups, holding the organization's gate until the effect and the state change that goes with it are done (a control change waits for it; while the control is at report or enforce the effect is stopped at a 90-second deadline and Varlatch keeps none of its changes, though what a call already did outside Varlatch may have happened). The refusal comes after every other denial and after the checks that the requested resources exist (an outsider and a missing project, revision, grant or value get the same answer as with the control off), and before any write, approval intent, disclosure audit, decryption or outbound call. An `Idempotency-Key` replay is decided too. Each refusal is audited once. It covers every `/v1/organizations/{org}` route, retrieval, validation and disclosure. It never applies to machine credentials (Capability exercise is a broker's), never to other organizations, and never to the computation of other people's authority (a member's removal, the exposure report, machine reach). Turning it on from a sign-in it would refuse is refused | **SHIPPED GUARANTEE** | replays `core` (51 requests under this control, at report or at enforce), `security` and `values`; `server/write.TestEffectDeadline`, `server/write.TestEffectFinalChecksAgain`, `server/syncs.TestCheckPastItsDeadlineKeepsNothing`, `server/syncs.TestControlChangeWaitsForAnAppConnection`, `server/security.TestChangeWaitsForAnEffect`, `server/githubapps.TestProtectedOperationsReportTheirCounts`. Not every route has a Go case under this control: the replays cover what they list |
| While an organization enforces `admin-step-up`, each of its 42 operations (creating a machine identity, issuing a machine credential, reactivating an identity, creating or deleting an OIDC binding; creating, replacing or revoking a Grant; creating, changing or deleting a role, a group or a team, changing their members and a team's projects; inviting an admin, promoting, demoting or removing a member; creating, changing or deleting a webhook; creating a Connection, replacing its credential or revoking it; creating a Sync Target or pointing one at another destination or Connection; registering, importing, re-keying or removing a GitHub App; deleting a Project, scheduling the organization's deletion, and a Secret export) needs the requester's step-up approval (a trusted passkey with user verification, as above) for exactly that request: the operation, its stable target ids, the normalized request (secret-bearing input through the keyed hash only, never stored in plaintext) and the target's version where it has one, checked again in the operation's transaction. Every route that performs an operation asks for it, a team reached through a `/groups/` route included; the handover of a moved app also creates a Sync Target, under its own approval (`sync.move.handover`), which it needs whatever the control's mode. A stolen sign-in or session cannot make these changes without the person's passkey, and a machine credential is refused outright (`PERMISSION_DENIED`, reason `machine-credential`) without an approval being created. The mode is read inside the operation's transaction on the single writer, so an operation commits before a mode change or sees it. The approval is used once, in the operation's transaction, after which the requester's authority is checked again there; a failed or refused attempt leaves it usable until it expires, and a refusal by that recheck is audited once (`authorization.denied`), after the rollback. Refusals that do not depend on an approval (validation, a deleting or frozen organization, `credential-lifetime`'s maximum, not-found, `passkey-verification`, the last-admin rule) come first and create no approval. While the organization is frozen for an incident, only the operations that take authority away can be asked for. A request that changes nothing needs none. Secret export is decided in two phases: nothing is written in the retrieval snapshot, and a capture that went stale before the approval is used is refused before any decryption, with the approval left usable | **SHIPPED GUARANTEE** | replays `access`, `identities`, `oidc`, `people`, `webhooks`, `connections`, `github-app`, `github-mint`, `project-deletion`, `org-deletion` and `security` (refused without an approval, used once, another request's approval refused, machine refusal); `server/daemon.TestEveryAdminStepUpOperationAsks` (all 42: a replay holds the refusal, or the test makes it), `server/security.TestPrepare`, `server/values.TestExportUnderEnforce`, `server/values.TestExportStaleCapture`, `server/values.TestSimultaneousExportsShareOneApproval`, `server/syncs.TestCreatingATargetAsksForAnApproval`, `server/syncs.TestRepointingATargetAsksForAnApproval`, `server/syncs.TestAimingATargetRechecksAuthority`; suite `security` |
| Every security control is off on every installation and in every organization, new ones included, until an admin of the organization changes it: a control without a stored state is off, and nothing but a control change writes one (no installation step, upgrade, setting or environment variable does). With every control off, every organization route answers as before and changes the same tables; credentials are issued with the lifetime asked for; nothing is counted; no approval is asked for except to connect an app, lift an incident freeze, weaken an audit export, or lengthen or clear lifetimes that `credential-lifetime` kept when it was turned off or saved while it was off, which need one whatever the modes; and a refusal found by an in-transaction recheck records what it recorded before, nothing. What is added regardless: passkey provenance and each sign-in's user-verification evidence are recorded, passkeys are removed through Varlatch's own route, and read-only views exist | **SHIPPED GUARANTEE** | replay `security` (every control off), and every other replay, recorded with the controls off unless it says otherwise; `server/security.TestPrepare` |
| In `report` mode a control refuses nothing and changes nothing issued; it counts. A write that would have been refused, asked for an approval or changed is counted in its own transaction, so a refused, failed or rolled-back attempt, or one that changed nothing, leaves no count. A `passkey-verification` access is counted only after the request was allowed and succeeded, best-effort (a count that cannot be made within about a second is dropped, so its counts are a lower bound). Counters hold only the organization, control, control version, operation, actor, reason and hour, never a target, body, URL, token or value; each closed hour becomes one immutable `security_control.would_block` audit event, once across concurrent workers and crashes, a late increment going to the current hour; counters are deleted 35 days after their summary | **SHIPPED GUARANTEE** | `server/security.TestSummaries`, `server/security.TestTypeScriptSummaries`, `server/security.TestSummariesResumeAfterAnyJob`, `server/security.TestCountsSurviveAClockMovedBack`, `server/security.TestControlReport`, `server/values.TestConcurrentExportsUnderReportCountExactly`, `server/values.TestReportCountEntersMaintenanceAdmission` |
| Freezing an organization, lifting its freeze, changing a security control, and creating, checking, changing, re-keying or removing its audit export recheck the requester's `organization.manage` inside their transaction, on the single writer, whatever the controls' modes: a requester who lost it meanwhile is refused and nothing changes (a lift's approval stays unused). The refusal is audited once as `authorization.denied`, after the rollback, when at least one control is at `report` or `enforce` in the state read there (for a control change, the state before it); otherwise it records nothing, as before the controls. The operator's reset takes the same gate, so a request waiting for it decides on the state the reset committed. If the controls cannot be read there, the request still gets the same refusal | **SHIPPED GUARANTEE** | replay `security`; `server/freeze.TestOperatorUnfreezeAndReset`, `server/daemon.TestOperatorCommandsWaitForAnEffect`, `server/access.TestMemberAndProjectWritesRecheckTheGroup`. **Not proven by a Go test:** a concurrent demotion between the check and the transaction for each of these operations; they recheck through the same code |
| Validation verdicts are value-derived, so `POST …/validate` evaluates an item only if the caller may read what the verdict describes: presence needs `config.metadata.read`, non-sensitive verdicts `config.value.read`, Secret verdicts `secret.reveal` including its Requirements (`secret.use` alone is not enough). Everything else is reported as not evaluated, with an authorization-derived reason only, and a partial evaluation is never valid. Validation decryption is audited before it happens (`secret.validated`/`value.validated`, `item@versionId`, no verdicts). Residual: a `secret.reveal` holder who can also change the Contract can probe by repeated activation, but can already read the value, and each probe is audited | **SHIPPED GUARANTEE** | replay `core` (validation by permission); `cmd/varlatch/internal/cli.TestValidationVectors`; `apps/web/test/validationSummary.test.ts` |
| `varlatchd serve` refuses to start (exit 78) when the Root KEK's or the backup key's file is not a regular file, before it reads either or opens the database. One its group or others may read is said at each start and fails `varlatch doctor` (`files.keys`); it still serves, so a mount that gives looser modes survives the upgrade that brought the check. A systemd credential is judged by its type only: systemd makes that copy for the unit's user alone, and its source in `/etc/varlatch` is root's 0600 file, which doctor checks | **SHIPPED GUARANTEE** | `server/daemon.TestServeRefusesAKeyFileThatIsNoFile`, `server/daemon.TestServeWarnsOfALooseKeyFile`, `server/daemon.TestKeyFileProblem`, `server/doctor.TestFailingChecks` |
| No tailnet join key stays where setup put it once the node has joined: setup removes its copy (`/etc/varlatch/tailnet-auth-key`) at the end of a run once the node's pin is taken, and `varlatch doctor` reports any auth key file still on disk after the join (`tailnet.auth-key`, advisory: a migration, its rollback or a name takeover on the host may still need it) | **SHIPPED GUARANTEE** | `cmd/varlatch/internal/setup.TestTheJoinedNodesKeyIsRemoved`, `server/doctor.TestTailnetAuthKeyOnDisk` |
| The bucket key file is read by the service's user only: `varlatch doctor` fails a file that is open to others, writable by its group, or readable by another group than the service's (`files.bucket-key`), each upload says the same, and doctor reports a bucket key that may read archives (`backups.bucket-key-read`, advisory), asked with one `HEAD` that downloads nothing | **SHIPPED GUARANTEE** | `lib/backup.TestCredentialsModeProblem`, `server/doctor.TestBucketKeyFile`, `server/doctor.TestBucketKeyRead`, `server/backups.TestKeyAccess`, `server/backups.TestUploadWarnsOfALooseBucketKeyFile` |
| With `varlatch session protection enable` (Macs with a Secure Enclave, off by default), every credential, waiting sign-in and remote renewal file the CLI stores is sealed with AES-256-GCM under a key that only that Mac's Secure Enclave can unwrap, bound to its configuration directory and to what it is. A value that cannot be opened is an error, never a missing credential; nothing is stored in plain because the key cannot be used; and turning it on or off can be interrupted at any step | **SHIPPED GUARANTEE** | `cmd/varlatch/internal/credseal.TestSecureEnclave` (on a Mac), `cmd/varlatch/internal/clientctx.TestProtection`, `cmd/varlatch/internal/clientctx.TestProtectionUnavailable`, `cmd/varlatch/internal/clientctx.TestProtectionKeyLost`, `cmd/varlatch/internal/clientctx.TestProtectionInterrupted` |

### At rest: what the host's disk holds

What a self-hosted installation keeps on disk, and what a copy of it gives.
Paths are a systemd host's; in the container image the keys are under
`/keys` and the configuration's directory is mounted read-only.

**Encrypted:**

- Every stored Value and Secret version: ciphertext under its own DEK,
  wrapped by its Organization KEK, wrapped by the Root KEK (AES-256-GCM,
  with associated data that binds each envelope to its purpose and record).
- Under an Organization KEK as well: TOTP seeds and OAuth client secrets
  (inside their Values), OAuth access and refresh tokens and PKCE
  verifiers, webhook signing secrets, **webhook URLs** (schema version 9;
  see the plaintext copy below), Platform Credentials, GitHub App private
  keys, audit export credentials.
- Under the Root KEK: the Organization KEKs, the KEK canary, and an audit
  export's credential while a deleted organization's export drains.
- Backup archives (`backups/*.vltbak`, an upgrade's
  `upgrades/<id>/snapshot.vltbak`, and the root-owned copy of that
  snapshot the upgrade keeps beside the binaries): sealed as a whole under
  the Backup Encryption Key.

**Hashed:** bearer credentials, browser sessions, setup, invite and
recovery links, device sign-in codes, entry links and Capability secrets
are stored as SHA-256 digests of 32 random bytes; approval bodies and
idempotency bodies as HMACs keyed by the Root KEK.

**Plaintext:**

- In the database: names (Organizations, Projects, Environments, items),
  Contracts (their defaults and examples included), Grants and other
  authorization state, people's names and email addresses, session IP
  addresses and user agents, passkeys' public keys, the audit log, sync
  destinations and mappings, OAuth endpoints and client IDs, TOTP issuers
  and accounts.
- **A plaintext copy of every webhook URL**, which may embed a token, for
  one release more. varlatchd seals the URL of a row that has none when it
  starts and on every delivery pass, but it still writes the plaintext
  `url` column beside it, so that the release before, which reads only
  that column, works after a rollback. Every reader opens the envelope and
  refuses a URL whose envelope does not open; when the envelope opens to
  another URL than `url`, it reads `url`, because only the release before
  writes `url` alone, so `url` is the newer value, and the envelope is
  sealed again. This gives no more to someone who can write the database
  than before: `url` is written only by varlatchd, and anyone who can
  write it could already clear the envelope. The next release removes the
  plaintext copy, and the envelope becomes the only source. Audit events recorded
  before webhook URLs were redacted in them may still hold a full URL.
- In the data directory: the tailnet node's state (`tailnet/`, its private
  keys), public HTTPS's ACME account key, certificate and private key
  (`acme/`), the backups' status records, and **plain copies of the
  database** while some operations run: a backup's snapshot
  (`backups/.work-*`), a restore's (`.restore-*`,
  `varlatch.db.restore`), an upgrade's (`upgrades/<id>/db`,
  `upgrades/<id>/original`) and a reverse migration's frozen copy. Each
  is removed when its operation ends (what a killed restore left, when
  the next one completes or `varlatchd` next starts), except a rollback's
  `upgrades/<id>/original`, the database it replaced, kept 30 days
  ([Upgrading](operations/upgrade.md#what-is-kept)). All are 0600
  in the 0700 data directory.
- In `/etc/varlatch`: **the Root KEK and the backup key** (`root-kek`,
  `backup-key`: root, 0600; `root-kek.cred` and `backup-key.cred` once the
  operator encrypted them), the configuration (no secrets), setup's
  journal (no key), the destinations file, the **bucket key**
  (`writeCredentialsFile`, root and the service's group, 0640), and, until
  the node has joined, the **tailnet auth key**. When setup creates the
  bucket files, it reads both parts of the upload key without echo, signs
  a test upload over HTTPS and stages the files as root-only until the
  service group exists. The journal records a temporary file identifier
  during this step. It never contains either part of the key. The upload
  leaves a text marker containing no installation data in the bucket.

**What a copy gives:**

- **A whole disk of a systemd host**, with the keys as plain files:
  everything the installation holds. The Root KEK opens every envelope;
  the backup key opens every local archive and upgrade snapshot; the tsnet
  keys and the ACME key let the copy pose as the node and as the public
  name until they are replaced; the bucket key can write to the bucket,
  and, if it may read, download every archive the bucket keeps, older ones
  included (so give it write access only:
  [backups](operations/backup.md#scoping-destination-credentials-per-provider)).
  The hashes do not give a sign-in. Keeping the two keys off that disk
  (another volume, or a host that hands them in at start) is the
  operator's choice; Varlatch does not do it.
- **A whole disk of a systemd host with the keys encrypted with its TPM:**
  what the data directory alone gives (below), and the bucket key. The two
  keys open only with that TPM, so Values and archives stay closed. A disk
  image that comes with the virtual machine's TPM state gives everything, as
  does an image from before the conversion. With `--host-key` alone, the key
  that opens them is on the same disk: it gives everything.
- **The data directory alone** (the keys elsewhere): no Value and no
  envelope's content, but all the plaintext metadata above, any plain
  database copy that is there, the tailnet node's keys and the public
  certificate's key. Archives stay closed.
- **One archive alone:** nothing without the backup key. With it, the
  database as it was, under the same envelopes: the Root KEK is still
  needed for any Value. An archive never holds the keys, the tailnet
  state or the ACME material.

## 5. Explicit assumptions and non-guarantees

These are the boundaries of the model. None of them is a bug.

- **The Infrastructure Operator is outside enforcement.** Root, exec, data-directory, binary or KEK access defeats everything, including audit: the database's own rules are triggers in its file, which hold against what `varlatchd` runs, **not** against an operator who can open the file elsewhere, restore old state, or replace the binary. Operator-resistant audit evidence would require an external trust anchor and does not exist yet.
- **`varlatchd` compromise may expose all plaintext** the process can decrypt, plus the KEK in memory. The Secret Plane is the trusted computing base.
- **KEK loss is permanent data loss.** An archive, its backup key and the matching Root KEK are recoverable together; none alone is. The *raw* keys stored with the backup weaken theft protection to nothing. `admin kek export` produces a passphrase-wrapped escrow blob (scrypt + AES-256-GCM, KDF parameters AAD-bound) that IS safe to store with backups; loss then reduces to passphrase loss. `admin kek split`/`combine` provide k-of-n Shamir sharing for multi-custodian setups; fewer than k shares reveal nothing. Both recovery paths verify against the installation canary before writing a key file when the database can be read; on a fresh host, before the database is restored, they warn that the key was not checked and write it, and `admin kek verify` checks it afterwards.
- **Organization isolation is tenant isolation, not protection from the operator** of the installation.
- **Installation Admins have a real escalation path**: recovery mediation can take over any human identity, including Organization Admins. It is allowed, single-admin, and loud (high-severity audit), not prevented.
- **Code running in an allowlisted page on an approved device can read what that device may read.** With the tailnet browser endpoint, the device check binds to the device, not to the page: once a person has connected in a tab, a script injected into the dashboard can use its bearer against the endpoint exactly as the dashboard does. The dashboard's strict Content-Security-Policy (scripts and styles from its own origin only, nothing inline, connections only to its own origin and the endpoint) makes injection harder; it does not make injected code safe. The CLI on that device has the same exposure; audit names the device and the client.
- **Tailscale limitations**: revocation is bounded by local netmap freshness (a removed node may retain access until the netmap syncs); tag enrollment delegates identity issuance to whoever assigns that tag in the tailnet; a compromised machine that legitimately satisfies identity and policy can exercise whatever that machine is allowed. Tailnet identity is a constraint layer, never the sole credential.
- **A Tailnet Requirement does not protect itself unless `requirement-protection` is enforced.** With the control `off` or in `report` (the default), revoking or editing a Requirement needs `policy.manage` and nothing more: no Tailnet Context and no fresh passkey. A stolen credential that carries `policy.manage`, such as an Organization Admin's CLI sign-in, can remove the Requirement from off the tailnet and then retrieve what it constrained. Each change is audited (`requirement.updated`, `requirement.revoked`), so it is visible afterwards, not prevented. Under `enforce` such a change also needs the person's trusted passkey (section 4). What it still does not stop: someone who holds both the sign-in and one of the person's trusted passkeys (an approval is the requester's own, not a second person's); changes to Grants, roles and memberships, which reach the same values by other paths unless the organization also enforces `admin-step-up`; and the host operator's reset, which turns the control off from the host.
- **A machine credential may never expire unless `credential-lifetime` is enforced.** With the control `off` or in `report` (the default), a service credential issued without a lifetime lasts until it is revoked, and a lifetime of up to ten years is accepted. Under `enforce` new machine credentials get the organization's default lifetime and none lasts longer than its maximum (section 4). What it still does not do: change credentials issued before it was enforced (the credential review lists those without expiry), revoke a stolen credential before it expires, or bound a use budget; and the host operator's reset turns it off.
- **Administrative changes need only an admin's sign-in unless `admin-step-up` is enforced.** With the control `off` or in `report` (the default), a stolen admin credential (a CLI sign-in or a dashboard session) can mint machine credentials, widen Grants, promote itself, redirect webhooks, replace integration credentials, aim an integration at a repository or application of its own, delete projects and export Secrets, each audited, none prevented. Under `enforce` each of these 42 operations also needs the person's trusted passkey (section 4). What it still does not stop: someone who holds both the sign-in and one of the person's trusted passkeys (an approval is the requester's own, not a second person's); the operations outside its list (value writes and rotations, which values an existing Sync Target pushes, under ADR-0031's own gate, Capabilities, member invitations, retiring and renaming machines, revoking credentials); value reads, `varlatch run`, sync, Capability exercise, OIDC exchange and a broker's agent-run credentials, so whoever holds `secret.reveal` can still read what an export would contain by those paths; what GitHub did before the approval was asked for (an App created by its manifest stays on GitHub); automation that makes these changes with a machine credential, which stops; and the host operator's reset (`admin security reset --control admin-step-up`), which turns it off from the host and closes the open approvals of all 42 operations. A person without a trusted passkey cannot approve and gets one back through `admin reenroll`.
- **The host operator can turn security controls off.** `admin security reset` runs on the host, needs nobody's passkey, and sets an organization's controls back to off (audited as `security_control.reset`). It is the way back when nobody can approve, and it means whoever controls the host or the deployment, including through deployment credentials that Varlatch itself serves, bypasses every control.
- **`passkey-verification` trusts the authenticator's own report, and only from the next request.** Whether a passkey verified the person is what the authenticator signed; Varlatch cannot tell a PIN from a skipped one beyond that flag. Sign-in still asks for user verification as `preferred`, so an authenticator without a PIN or biometric set up signs in unverified and is refused in an organization that enforces the control. A credential stolen after a verified sign-in is still accepted: the evidence describes the ceremony, not who holds the credential now. A request already past its decision point (a write's transaction, a retrieval's snapshot) finishes under the mode it read. What only decryption or an outside call can reveal (a value reference that cannot be expanded, a platform rejecting a credential) is never told to a refused request, since a refused request never decrypts or calls out. A person whose passkeys cannot verify them, admins included, gets back in only through the host operator's reset (`admin security reset --control passkey-verification`) or a trusted passkey enrolled with `admin reenroll`; turning the control down otherwise needs a step-up approval, which needs a passkey that verifies them. Turning it on from a sign-in it would refuse is refused, so its author cannot lock themselves out by accident; other admins can be, and report mode shows who first.
- **The incident freeze stops new requests, not what already ran.** The host operator can lift it from the host with `admin unfreeze`, with no passkey (audited as `organization.unfrozen` with no actor); `admin security reset` does not lift it. Processes that already hold values keep them, effects already sent stay sent, and credentials are not revoked. A stolen admin credential can freeze an organization, a denial of service it could already cause by revoking grants, but cannot lift it. Restoring a backup taken before a freeze lifts it. If the deploy or rollback credentials of an installation are served by Varlatch, freezing their organization stops deploys and rollbacks, Varlatch's own included: keep a break-glass credential outside Varlatch.
- **A signed-in session can add a passkey.** Adding a passkey from the dashboard needs a session, not a fresh assertion with an existing passkey, so a stolen session can add a passkey of its own and sign in with it later. Such a passkey is recorded as unconfirmed until the person confirms it with a trusted passkey, with user verification; passkeys enrolled through a setup or recovery link, and those that existed before the upgrade that introduced this record, are trusted. Only step-up approvals refuse on that basis: an unconfirmed passkey cannot approve one. Sign-in and device sign-in approval accept any passkey of the person; removing a trusted passkey needs a step-up approval while one of the person's organizations enforces a control, and otherwise accepts the session alone. Each session records whether the authenticator verified the user and which passkey signed in, which `passkey-verification` uses: such a sign-in is accepted in an organization that enforces it only once its passkey is confirmed.
- **A compromised `varlatchd` can ask its host to upgrade.** On a systemd host whose operator ran `sudo varlatch upgrade --enable-web` (off by default), `varlatchd` can write an upgrade request naming a version into its data directory, and a root helper acts on it. The helper cannot check the admin's passkey (the passkeys are in the database `varlatchd` controls), so a compromised `varlatchd` can file a request no admin made. What it gets is bounded by the helper alone: the next genuine release on the way to the newest, which the helper reads from the signed releases itself, signed by the release workflow of the pinned repository, one step from the installed release and declared rollback-safe for it, after a snapshot that reached the backup destination and checked out, with the health checks and the undo armed; never another version, repository, image or flag, never a release the host undid, and never while an upgrade, a restore's hold or a maintenance gate is in the way. On a host that is several releases behind it can file those steps one after the other, up to the newest release; going back over more than the last step needs a restore, which loses every change made since. The request file is untrusted input to the helper (taken by a rename into a root-only directory, then read once: a regular file of the service user's, one link, at most 4 KiB, an exact schema). A compromised browser session gets less: each request needs a fresh step-up approval with a trusted passkey, for that request. The actor recorded with a request is as trustworthy as `varlatchd`.
- **One approval can cover several upgrades.** An Installation Admin approves up to 10 releases with one passkey approval, bound to the installation, the running release, and each release with the SHA-256 of its signed `SHA256SUMS`, in order. `varlatchd` then files the steps itself, for two hours at most, and each is an ordinary request to the container launcher or the host helper, which verifies it, backs up and undoes it as always and knows no plan. Only steps that need no second approval are covered. Before each step `varlatchd` checks again that the approval is on record, that the person who gave it is still an Installation Admin, that the release is the approved one and that the pre-flight passes; anything else ends the plan, and so does a restore. These checks are `varlatchd`'s, so they bound a stolen session or an outdated approval, not a compromised `varlatchd`: that one can file such requests anyway, and the launcher or the helper alone bounds them. On a host the helper verifies each release itself, but cannot compare it with the approval, which it does not see: `varlatchd` verifies the signed `SHA256SUMS` just before it files the request, and compares it. Once two steps are done, going back over both needs a restore, which loses every change made since; the approval says so.
- **Installing the CLI from the installation trusts the installation.** With `serve_cli = on` (off by default), the installation serves `/install.sh`, `/install.ps1` and the CLI file without a sign-in. Whoever controls the installation's host or its address can then run code on the machine of anyone who installs from it, beyond the values a compromise of the installation already exposes. The SHA-256 each script carries comes from the same server, so it only catches a damaged download. The scripts take the address from `public_url`, never from the request, and download only over https or loopback http; they follow no redirect, never use `sudo`, and replace an existing copy only after an answer in a terminal. The verified route, the GitHub release with its signature, stays documented beside it.
- **Memory cannot be reliably zeroized.** `varlatchd` clears the key material it read into buffers of its own and forbids core dumps and ptrace by other processes of its user, but Go's garbage collector copies and frees without erasing: no precise-erasure guarantee holds for plaintext or key material that has passed through the process.
- **Protected sign-ins resist being copied, not a program running as you.** The CLI stores its credentials in files only the OS user can read, in plain text unless the user runs `varlatch session protection enable` on a Mac with a Secure Enclave. Then a copied file cannot be opened elsewhere (section 4). A program running as the same OS user on that Mac can still run the CLI or have the Secure Enclave open the files: there is no prompt. Copies made before it was enabled stay in plain text, and an older CLI that signs in stores that sign-in in plain text, which `varlatch status` reports.
- **Environment injection is disclosure.** Anything `varlatch run` places in a child's environment is fully readable by that process and everything it spawns. Varlatch cannot control what an arbitrary process does with plaintext it was handed.
- **Strict startup is a startup check, not a confidentiality control.** It validates what the command receives when it starts; values the command reads later, or changes itself, are outside it.
- **The Typed Accessor is a correctness check, not a confidentiality control.** A process can read everything in its environment, and the accessor's object is inspectable: logging it prints Secrets, as logging `process.env` would. Without a run context it cannot tell a withheld item from one that is not stored. Generated modules carry Contract metadata, defaults and examples included, so neither may hold a secret.
- **The agent-safe preflight does not establish the Agent's reference resolvability.** A matching state digest shows the same configuration, not the same permissions. Every exercise evaluates the Agent's authorization and resolves every reference or denies, and a later exercise may use a version the preflight never checked.
- **`varlatch run` cannot stop a process from leaking what it was given.** It is a plain injector. Output redaction (`--redact`, opt-in) is a guard against accidents, not a control: it masks only complete matches of the delivered Secrets, in the stated forms, in the command's stdout and stderr. Output that ends with part of a Secret, values under 8 bytes, hex or other transformed values, values split by other text, files the command writes, sockets, and `/dev/tty` are not covered, and terminal output is not redacted at all. It protects where output is written, not the command's own view, so it is not an agent protection. Agent-safe mode (§6) is the protection for untrusted processes.
- **Secret scanning is a guardrail, not data-loss prevention.** `varlatch scan` finds only complete occurrences of one environment's current and retiring Secret versions, in the stated forms. It does not find values under 8 bytes, hex or other transformed values, compressed content (archives and Git's packed objects included), a value with changed line endings, partial or split values, older versions, or other environments' Secrets. `--staged` checks what the next commit records, not Git history, and file names are not checked. A scan is a disclosure: it needs `secret.reveal`, so an identity without it, an Agent by default, cannot scan.
- **Authorization is effective at the snapshot boundary.** A retrieval is authorized by the Grants, Roles, Groups, Requirements, and Capability state in its database snapshot, and by nothing later. A revocation that commits after a request's snapshot began does not affect that request: it may still complete and return what the snapshot authorized. The next request sees the revocation. The window is one request, with no network call inside it. The audit event records the decision the snapshot produced, so it can follow the revocation's own event in audit order.
- **An audit event's client is what the caller says.** Events a request records for its own identity name the credential that authenticated it, which varlatchd verified, and a client summarized from the request's User-Agent (`Firefox on Linux`, `varlatch CLI 0.16.0 on Linux, assisted`), which it did not. Anyone holding a credential can send any User-Agent, so the client tells you which tool the credential holder used, the dashboard, the CLI, a coding agent in assisted mode, or the MCP server, not proof of it, and no authorization depends on it. A label holds only fixed words and a release version, never free text from the header.
- **Denial-of-service and side channels** (timing, traffic analysis) are out of scope for the MVP model.
- **Outbound sync is a deliberate egress class.** With a Sync Target configured, `varlatchd` initiates TLS connections carrying plaintext Values to allowlisted third-party APIs, authenticated by stored Platform Credentials. The mitigations (the closed adapter allowlist, KEK-wrapped org-level credentials scoped as narrowly as each platform honestly allows, audit-before-disclosure, the write-time disclosure gate, and the installation switch, `sync = off`) bound the egress; they are not a claim that it is riskless. Sync delivery is a server-side convergence loop, not a caller's retrieval: it decrypts values to detect what changed, and audits twice: before it decrypts (`sync.values_decrypted`, naming exact versions, even when nothing is pushed) and before any value leaves the process (`sync.push_attempted`). A stored Platform Credential can confer authority beyond reading Varlatch's secrets. Access checks, run before a credential is saved or a Target created, add read-only requests and no new destinations: no Value leaves, a stored credential goes only to its Connection's base identity, the reply is reduced to Varlatch's own verdict, and every check is audited. Choosing a Connection's host is a trust decision about where the Organization's Values go, never about the host's network: every request varlatchd makes for an Organization goes through the outbound policy described below. Destination listings, for the dashboard's pickers, follow the same rules and show that holder the names of the repositories or applications a credential can see; they could already attach the Connection to any of them, so the names disclose less than that authority. Listings keep only names and addresses, and are audited with a count.
- **The outbound policy's limits.** A hostname entry in `outbound_allow` trusts whoever controls that name's DNS records; an allowed destination is open to every Organization on the installation; the host's own public addresses stay reachable, as they are from the internet. Saving a refused destination tells the caller that the name exists in the host's DNS and its address class, never the address: less than the reachability answer earlier releases gave. `varlatch sync push` and the Broker run with the network access of the person's own machine and are outside the policy.
- **A GitHub App's key confers the App's whole authority.** Varlatch narrows every token it mints to one use, but the stored private key can mint any token the App's installations allow: for an App Varlatch registered, Secrets and Environments write and Metadata read on the installed repositories; for an imported App, whatever it holds (the import records extra permissions in the audit log). A `varlatchd` compromise with the Organization KEK reaches that key. Removing the App from Varlatch deletes the key there and nothing on GitHub: a key copied before removal stays valid until it is deleted on GitHub, and the App until its owner deletes it. Registration runs through the person's browser: the dashboard posts GitHub's form (its Content-Security-Policy allows forms to `https://github.com`), and GitHub sends a one-time code back to the dashboard, which the same actor completes with their own session; the key arrives from `api.github.com` over TLS in the code exchange.
- **The platform-facing copy is outside Varlatch's authority.** Once pushed, a Value's protection is the destination platform's: revocation and crypto-shredding do not extend there, an abandoned destination (after a destination change or Target revocation) is not cleaned up, and Varlatch never claims a pushed value was *adopted* by running workloads. Rotation completion stays a human decision informed by per-target sync status.
- **Deletion covers the live database, not its copies.** When a deletion completes, the current rows hold no envelope of the deleted values and no usable wrapped Organization KEK. SQLite does not overwrite the space it frees, so the file and its write-ahead log may hold deleted ciphertext and the destroyed key's wrapped form until the space is used again, as may the disk and its snapshots (the Root KEK is still needed to read any of it); a process may still hold keys or values in memory for requests already authorized, and a request in flight at finalization may still complete. Backups taken before the deletion completed hold the data until their retention removes them (a bucket with Object Lock keeps them for its whole term), and restoring one restores the whole installation, deleted data included. Values pushed to platforms, and copies people revealed, downloaded or exported, are not reached: rotate them at their provider. Removing a GitHub App's registration does not uninstall or delete the App on GitHub, revoke copies of its key, or revoke installation tokens already issued.

## 6. Agent safety: the credential broker (SHIPPED)

`varlatch run --agent-safe` spawns the untrusted Agent with opaque per-run
placeholders instead of Secrets and **no reusable Varlatch credential**
(the explicit `--agent-metadata` mode substitutes exactly one:
a ≤1h, revocable, HTTP-layer-read-only agent-run bearer whose authority is
still the Agent's Grants, so sensitive plaintext stays unreachable); a
trusted local Broker substitutes real material only in requests it
originates itself over verified TLS to Capability-allowlisted destinations;
`varlatchd` remains the `secret.use` authorization/Capability/audit
authority, re-evaluated on every exercise. Its guarantees are in the §4
table with their test mappings. The governing invariant:

> `secret.use` authorizes mediated use of secret material for an explicitly
> constrained destination. It does not imply `secret.reveal`.

And the honest limits, stated with the same discipline:

- **Same-user process escape is outside the boundary.** A process running as
  the same OS user may inspect the parent/Broker's memory, credential file,
  environment, or sockets. The Broker is not an OS sandbox.
- **Mediation, not a network sandbox.** Non-allowlisted traffic passes
  through unchanged by default (placeholders intact, useless);
  `--agent-network=strict` blocks it. An agent can still make arbitrary
  outbound requests unless separately sandboxed, and a `NO_PROXY` or
  `no_proxy` exemption inherited from the operator's shell sends matching
  requests around the Broker even in strict mode (the run adds only the
  Broker's own address to each spelling, and removes an inherited entry
  that would exempt every host).
- **Opaque CONNECT tunnels cannot carry substitution** without MITM, which
  Varlatch deliberately does not do (no local CA). Clients must send
  inspectable absolute-URI HTTP requests to the Broker; CONNECT to a
  secret-using destination is refused with a precise diagnostic. This is
  narrower than generic `HTTPS_PROXY` compatibility.
- **No response guarantee.** Varlatch prevents direct delivery of stored
  Secret plaintext to the Agent during credential injection. It does not
  guarantee that an authorized destination will never return secret-derived
  or plaintext data to the Agent. Response scrubbing is defense in depth:
  it replaces complete values exercised for the same request, in the forms
  listed in §4, and misses values under 8 bytes, hex, arbitrary `\uXXXX`,
  other character sets, compression inside a body, values split across
  fields, reflections in responses to other requests, and anything derived
  from a secret. When two Secrets share a region, only one Placeholder
  shows. A trailing prefix at a clean end is released unchanged, and output
  stalls while a possible match is pending.
- **Destination granularity is host+port**, not path or method.
- **Substitution targets bound where a Secret goes, not what it does.** A
  Placeholder is substituted only at the targets recorded on the
  Capability, but a correctly placed credential can still call any endpoint
  and method the destination permits, and a destination that logs or echoes
  the target header, or logs URLs with a query target, sees the value. Only
  the local Broker sees outbound requests, so varlatchd records what was
  authorized but cannot verify where a value was placed. Keep allowlists
  narrow and upstream credentials narrowly scoped.
- **Body targets are JSON and form bodies** of at most 2 MiB; the Broker
  cannot repair application signatures computed over placeholder-bearing
  payloads, the body, or its length.
- **A stray Placeholder is forwarded inert.** A Placeholder outside a
  targeted surface is sent unchanged and reported, not blocked.
- **The Agent inherits the rest of the operator's environment.** Stored
  Secrets and Contract Secrets are removed from it, but a secret Varlatch
  does not know about (not stored, not in the Contract) still reaches the
  Agent. Start agent-safe runs from a clean environment.
- **Plain `varlatch run` (without `--agent-safe`) still injects plaintext**
  into the child environment (§5); agent safety is opt-in per run.

**OAuth connections** (the Go server) put somebody's account behind that
boundary. The limits:

- **An access token is a bearer secret** until it ends, commonly an hour.
  Whoever got it can use it wherever the provider accepts it: Varlatch checks
  the destination the Broker reports, and cannot take a token back. Pausing,
  revoking the Capability or the Agent's Grant stops the next one; only the
  provider ends this one (disconnecting asks it to, and some keep access
  tokens good all the same).
- **A compromised broker machine** can get an access token for every live
  Capability it was given the secret of. It gets neither the refresh token
  nor the client secret, so nothing once its tokens have ended and the
  Capability is gone. By asking for long `minValiditySeconds` it can make
  Varlatch refresh, once a minute at most (more often only where tokens last
  less than four minutes).
  Narrow scopes, hosts and single-use Capabilities keep it small.
- **A compromised orchestrator** can issue Capabilities for connections as
  for any item, for their hosts only. It can start no connection.
- **Whoever holds `config.value.write`** in the environment can disconnect,
  pause or delete a connection, replace its client secret (which breaks it,
  until it is replaced again), and make new ones; it cannot read one, nor
  send one's tokens elsewhere. Only a person makes a connection to a person's
  account, deletes one that was connected, and changes a connection's
  provider, client, scopes or hosts, the first two only while it holds no
  tokens and with the client secret given anew.
- **A connection somebody else made** may name hosts that are not the
  provider's. All of them are in its redirect URI, so nobody connects it at a
  provider where that URI is not registered with the client, and until it is
  connected nothing is sent to any but the token endpoint. That rests on the
  provider comparing redirect URIs exactly (RFC 9700 section 2.1), and on
  whoever registers one, or types a client secret, reading the hosts the
  dashboard shows: a client secret given to a connection whose *token
  endpoint* is another party's goes there. Parties that share a host by path
  are one host.
- **A person who connects** decides whose account is used, and consents to
  it at the provider: Varlatch records who and which. Somebody else's
  connection can be connected again by any person with the right, to the same
  account, or, confirmed and recorded, to another. When the provider never
  says whose account it is, a swap cannot be told.
- **A malicious or compromised provider** has its own client's secret and
  tokens. It can hand out tokens that are useless or somebody else's, name
  any account, and refuse. It gets nothing of another connection, reaches no
  address the outbound policy does not allow, and cannot put what it was sent
  into what is shown, recorded or handed out: errors are a fixed list of
  words, and an answer that repeats a secret as a token, a scope or a name is
  not kept.
- **Discovery** asks the host a person or machine with `config.value.write`
  named, within the outbound policy, and says only whether its metadata was
  usable and why not.
- **The browser's way back** carries the code in the address. The dashboard
  takes it out at once and Varlatch logs no query; a proxy in front of it may.
  That address is in no request the page makes (`Referrer-Policy:
  no-referrer`) and the page in no cache. The code is good once, for this
  client, with a verifier only the server has.
- **A lost answer** to a refresh may cost the connection, at a provider that
  takes the second use of a replaced refresh token for a theft: it then needs
  a person. So does **a restored backup**, and **a second server** on a copy
  of the database ends the first one's grants.
- **A stolen database** holds tokens and client secrets encrypted under the
  installation's Root KEK, and the endpoints, client IDs, scopes, hosts and
  accounts in plaintext. With the Root KEK, or a stolen backup archive with
  its key and the Root KEK, every refresh token in it can be used: disconnect
  the connections (or withdraw the consent at the providers) and replace the
  client secrets there. A changed row opens nothing. Whoever can write the
  database can put back an older token set of the same version, which the
  provider decides about, or delete one.
- **The provider's account** is outside Varlatch: consent withdrawn there, a
  changed password or an administrator's policy ends a connection.

**Destinations of a Broker that types** (the Go server: pages, applications)
are compared with what the Broker *reports*. The limits:

- **A Broker that lies** has the value once it is exercised, and can put it
  anywhere: report the portal and type into a form of its own, or send it. No
  destination of any kind contains such a Broker; Varlatch sees neither its
  network nor its screen. What limits it is how many live Capabilities it was
  given the secret of, how long they live, whether they work once, and what a
  value is worth elsewhere (a one-time code or an access token ends by itself).
- **A partly compromised Broker**, whose exercising part reports what the
  browser or the window system says while something else drives the screen (a
  model, a script, a person's remote session), is held to the rule: a page, an
  application or a field the Capability does not name gets no value, and the
  attempt is recorded with what was there. That is what this is for, and it
  holds only while the report does not come from what drives the screen.
- **Between the report and the typing** the page may navigate, a window may
  come in front, an overlay may cover the field. Varlatch cannot see that; the
  Broker has to look again after the answer.
- **An application's name is a name.** Anything on the machine can show a
  window called the same. The machine is not in question: it is the Broker that
  authenticated, as far as each machine has an identity of its own.
- **A page under the right address** can be the attacker's: a path the site lets
  its users write to, a script injected there, a certificate the machine was
  made to trust, a hosts file. A longer path prefix and an exact host narrow
  it. `http:` pages are whoever is on the network's: they are allowed where
  they are written out, and the dashboard warns of them.
- **An orchestrator** holding `capability.issue` chooses destinations, as it
  does for hosts.
- **The audit log**, and so webhooks and exports, has the page's path, of a
  refused page too, and the application's name. Never a window's title, which
  no report has room for, nor a query, a fragment, a path parameter,
  credentials in an address, or a value. A path can say something about a
  person.

**Connected apps** (the Go server) are as trusted as whoever runs them. The
limits:

- **A stolen dashboard session can ask in an app's name** and would get the
  credential, sealed to its own key, if the person then approves it with their
  passkey. The browser hand-off of the CLI's sign-in gives such a session's
  bearer to a program on the person's machine. The page and the approval say to
  go on only with what one started oneself.
- **The app keeps the token** and reads the environment until its identity is
  retired. Whoever takes the app over reads it too, as with any machine
  credential.
- **What the values are for is the app's word**, and the page says so. An app
  the operator named could ask for one thing and use it for another.
- **An answer handed to somebody else's session** connects that person's app
  to an environment they did not choose, unless the app takes an answer only
  from who asked. That is the app's to check; the sealed credential opens only
  with the key of the request it answers.
- **An app that signs in with its own tokens** gets no credential, but it issues
  Capabilities for every secret in the environments that were chosen, to
  machines of its own: the app and those machines can come to have the values.
  Whoever holds its signing key, or can make it sign any claim, is the app. Its
  issuer must be at the address the operator named, so a crafted link can't let
  in somebody else's issuer. A crafted link can name *another customer* of the
  same app: every binding therefore needs a random value that Varlatch answers
  to the approver's browser; otherwise only who manages identities in that
  organization can read it. It protects only when the app takes an answer
  from the session that asked, and lets no customer set that claim.

**Entry links** (the Go server) let somebody write one value without being
given the right. What is entered is never a reference (`${NAME}`), so it draws
no other Secret out with it. The limits:

- **A link open to anyone** is a bearer secret. Whoever has it first, the
  person it was sent to or anybody who read the message, can enter a value of
  their own choosing: what uses the item then uses *their* account or key, and
  the audit log says only that it was somebody with the link. Its maker can
  use it too, so `entry-link.create-open` is the right to write new Secrets.
  It is an action of its own, and passkey-verification's enforce refuses such
  links. A link for
  a member or one person takes their sign-in, and is refused to anybody else.
- **A compromised application** holding `entry-link.create` can make links for
  items without a value (any name where the Project has no Contract, else
  what the Contract names), with words of its choice, and send them to people. It reads nothing that is entered. It can get a person to
  put a value where it does not belong, for what else may read that item; it
  learns whether a name has a value there; and it can make 100 links at a time.
  An app whose approval on `/connect` said so can also ask who may write
  values to replace one, or to set a name that the Contract doesn't have, in a
  window that shows the app's words as a label. When such an app is
  compromised, it can get them to spoil a value, or to fill in a name such as
  `NODE_OPTIONS`, which reaches every process that gets the environment and can
  change what code it runs. They see the name, and it takes their own right.
  Its words can mislead, but hold no link, address or markup, and the page
  says whose they are. Removing the grant ends all its links, and so does
  revoking the credential they were made with.
- **A stolen credential** makes links that end with it. Revoke it, also if it
  has expired: an exchanged OIDC credential's own expiry ends no link, which
  lives up to an hour past it. Revoking its binding does too.
- **A stolen login** of a person: "Sign out everywhere else", in another
  session, ends every link made with any other login or session of theirs,
  one that was given up before included. Where nothing else is live there is
  nothing to sign out: the links are cancelled one by one, or end within the
  hour. Removing a passkey ends none.
- **A compromised orchestrator or broker** that also holds `config.value.write`
  can write values anyway; a link adds that a person's key replaces one.
- **Whoever may read the item** reads what was entered: a link says nothing
  about that. Grant the right to make links in an environment whose readers
  are meant to have such values.
- **Phishing** uses a page that looks like Varlatch's on another address. Nothing
  here can stop it: the page shows the address it is served from, and people
  have to look at their browser's.
- **The browser**: an extension, malware or a shared screen sees what is typed.
  The page keeps the link's secret and the value in memory, until they are
  sent or the page is left.
- **Guessing** a link takes guessing 256 random bits, at one read of an index a
  try. After 20 unknown ones from an address the next ones are told to wait ten
  minutes; a link that there is works for everybody all the same.
- **A proxy in front of Varlatch** sees the requests' bodies if it terminates
  TLS: the link's secret and the value, as it sees every value written. It sees
  nothing in an address.
- **A restored backup** holds links, and credentials revoked since, as they were. One that was used since, and
  has not expired, can be used once more.
- **Refused entries** are recorded, twenty of one link, so that nobody fills
  the log with one.

**One-time codes** (TOTP seeds; the Go server) put a second factor behind the
same boundary as the first, and change what it proves: a sign-in whose
password and code both come from Varlatch rests on Varlatch alone. The
limits:

- **A code is a bearer secret** for its period (30 or 60 seconds), and for as
  long as the site accepts late ones. Asked for ahead (`minValiditySeconds`,
  `fresh`), the next period's code is out up to one period early, never
  earlier. Varlatch cannot see whether a code was used, nor take one back.
- **A compromised broker machine** can get a code for every live Capability
  it was given the secret of, as often as the Capability allows, and with a
  password from the same Capability it can sign in. It never gets the seed,
  so it cannot make codes once the Capability is revoked or expired.
  Single-use Capabilities per job keep that to one sign-in. Exercising often
  enough it can also use up the codes `fresh` has left, so others are told to
  retry.
- **A compromised orchestrator** can issue Capabilities for seeds as for any
  item (above), and gets neither codes nor seeds itself.
- **Whoever holds `secret.reveal`** in the environment can disclose the seed,
  audited, and then makes codes anywhere until it is replaced at the issuer.
  Where a person should not be able to, do not grant it there: a role that
  uses Secrets does not need it.
- **A stolen database** holds the seed encrypted under the installation's
  Root KEK, as every value, and the issuer and account in plaintext, as item
  names. With the Root KEK, or a stolen backup archive with its key and the
  Root KEK, every seed in it can be read: replace the seeds at their issuers,
  as any value. A code in itself is nowhere stored.
- **A changed database row** gives no seed: what is sealed as the value is
  another envelope, for a seed's purpose, so a row made to look like a value
  opens to that envelope; and a seed whose readable part was changed gives
  no code.
  Like every value, a whole version can be replaced by an older one of the
  same item by whoever can write the database.
- **The issuer** knows the seed. A leak there is outside Varlatch; so is a
  copy on a phone, whose codes `fresh` does not know of.
- **`fresh` is this installation's memory**, per stored seed: it survives a
  restart, not a restored backup (codes given since it, at most two periods'
  worth, can be given once more), nor writing the seed again.
- **On an earlier server** (after a rollback or reverse migration), a seed's
  row reads as deleted: it yields no value or code, and deleting that item
  returns 404 rather than erasing the seed. The seed returns live when a
  newer server comes back unless a new value was written under that name
  meanwhile.
- **Response scrubbing does not cover codes**: they are shorter than the 8
  bytes it needs.

A setup where an orchestrator issues Capabilities for brokers on other
machines (`capability.issue`, exercise-only OIDC bindings; the Go server)
limits each party, and no further than this:

- **A compromised broker machine** can exercise every live Capability it was
  given the secret of (with `runIdClaim`, of its run), at any recorded
  placement, for a destination it reports itself, and keep the values. It
  can use up a single-use Capability. It cannot list, read, issue, revoke or
  sign in as anything else with its credential, which lasts an hour at most;
  revoking the Capability, the credential or the broker stops it at its next
  request. Revoking an OIDC binding stops new token exchanges immediately,
  but credentials already exchanged from it (exercise-only or ordinary) keep
  working until they expire (at most an hour) unless you also revoke the
  credential or retire the identity.
- **A compromised orchestrator** can issue, in the Environments of its Grant,
  Capabilities naming any item, any Agent of the Organization and any live
  broker, and hand their secrets out. It cannot exercise one itself. What
  they reach is bounded by the Agents' `secret.use` Grants: an Agent of its
  own for what the orchestrator schedules keeps that small. Removing its
  Grant refuses every Capability it issued from the next exercise on;
  retiring it revokes them, and reactivating it brings none back. On an
  earlier server without delegation checks (after a
  rollback or reverse migration), delegated Capabilities fail closed and
  cannot be exercised at all, and a retirement of the issuer there is caught
  up on return: varlatchd's start revokes what it left live.
- **An orchestrator that also signs the brokers' OIDC tokens is both at
  once**: it can exchange a token for any broker whose binding trusts its
  issuer, and exercise what it issues. Keep the issuer's signing key out of
  reach of the credential that holds `capability.issue`, or the limit is the
  Agents' Grants alone.
- **A replayed token** exchanges nothing under a binding with
  `singleExchange`, for as long as the token is valid. Whoever exchanges it
  first gets the credential: a thief that wins leaves the rightful holder
  refused (`token-already-exchanged` in the audit log). Restoring a backup
  restores what it knew of exchanged tokens: those exchanged after it, and
  still valid, can be exchanged once more. So can a token of which the use
  was pruned while the server's clock was more than a day ahead. Bindings without the limit accept
  a token until it expires, as before. An identity's live bindings for one
  issuer are either all limited or all unlimited, so a rollback to an earlier
  server does not find an unlimited binding to exchange a limited one's tokens
  by. That server knows no limits and can add one: the tokens of that issuer
  then exchange as the identity there without limits, and not at all here
  (`mixed-bindings` in the audit log) until the bindings of one kind are
  revoked. A rollback below 0.51.0, or a migration back to the TypeScript
  release, refuses while a limited binding is live. A migration back and
  forward again forgets which tokens were exchanged: a token exchanged
  before it, and still valid (at most 24 hours and 60 seconds after its
  exchange), can be exchanged once more.
- **A guessed Capability ID** is told `Capability not found`, as another
  broker's, another run's or a wrong secret's is; the secret is 32 random
  bytes. Each attempt is in the audit log.
- **A granted exercise of a single-use Capability uses it up** even when the
  broker never receives the answer. A refused exercise, or one that delivers
  no item (none of the placed items has a value), does not.
  Restoring a backup restores single-use Capabilities to their state when the
  backup was taken: one exercised since then, and not yet expired, can be
  exercised once more.

## 7. Reviewing a claim

The rule this document lives by: **a strong security claim must map to an
automated test, an integration/E2E check, or a deployment invariant, or
explicitly say that the property cannot be enforced (usually: against the
Infrastructure Operator) and why.** If you find a claim here without one of
those, that is a documentation bug; file it as such.

## Bounds

Every write goes through one writer, which gives each audit event its position in commit order. Delivery to a webhook is at least once: a crash after a remote receiver accepts a batch but before the cursor is stored can replay it. Consumers must deduplicate event IDs.

On every listener, a request to the API with a body is capped at 1 MiB; the body of a GET, HEAD or TRACE request is discarded unread and not measured. A bounded process-local limiter permits 600 API requests per minute per client, excluding health checks: the connection's own address, the address `X-Forwarded-For` gives when the connection is a `trusted_proxies` entry (an address a caller writes into the header is not used), and on the tailnet listeners the recognized device. This is a basic abuse bound, not a distributed denial-of-service guarantee. Reference expansion is capped at 1 MiB, 10,000 substitutions, and eight reference levels.

Human recovery codes and Organization KEK rotation remain planned.
