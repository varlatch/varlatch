-- Remote renewal (ADR-0074): enrollments, requests, their passkey
-- challenges, chains and the installation's settings. Times are
-- microseconds since the Unix epoch, read from varlatchd's clock inside the
-- write job. Nothing here deletes a row: a chain's credentials and requests
-- are kept (the retention invariant of ADR-0074 Decision 2).

-- name: RemoteRenewalSettings :one
SELECT id, remote_renewal, remote_renewal_length, remote_renewal_chain_max_age, remote_renewal_settings_version,
       remembered_machines, remembered_period, remembered_session_length
FROM installation LIMIT 1;

-- name: SetRemoteRenewalSettings :execrows
UPDATE installation
SET remote_renewal = @mode, remote_renewal_length = @length, remote_renewal_chain_max_age = @chain_max_age,
    remembered_machines = @remembered_machines, remembered_period = @remembered_period, remembered_session_length = @remembered_session_length,
    remote_renewal_settings_version = remote_renewal_settings_version + 1
WHERE remote_renewal_settings_version = @expected_version;

-- name: RenewalCredential :one
-- A credential and its identity, as a write job re-reads them.
SELECT c.id, c.identity_id, c.kind, c.name, c.client, c.created_at, c.expires_at, c.revoked_at, c.max_uses,
       c.renewal_key, c.chain_id, c.chain_started_at, c.renewed_from, c.activated_at, c.superseded_at,
       c.renewal_disabled_at, i.kind AS identity_kind, i.disabled, e.machine_name, e.remembered_at
FROM credentials c JOIN identities i ON i.id = c.identity_id
LEFT JOIN renewal_enrollments e ON e.chain_id = c.chain_id
WHERE c.id = ?;

-- name: CLICredentialsOfIdentity :many
-- A person's CLI credentials that are not revoked, oldest first, with
-- their chain's machine name (ADR-0082 Decision 1).
SELECT c.id, c.kind, c.name, c.client, c.created_at, c.expires_at, c.max_uses, c.last_used_at, c.renewal_key, c.chain_id,
       c.chain_started_at, c.renewed_from, c.activated_at, c.superseded_at, c.renewal_disabled_at,
       i.kind AS identity_kind, i.disabled, e.machine_name, e.remembered_at, e.public_key_mldsa65
FROM credentials c JOIN identities i ON i.id = c.identity_id
LEFT JOIN renewal_enrollments e ON e.chain_id = c.chain_id
WHERE c.identity_id = ? AND c.kind = 'cli' AND c.revoked_at IS NULL
ORDER BY c.created_at, c.id;

-- name: MachineOfIdentity :one
SELECT e.id, e.credential_id, e.machine_name, c.name, c.client
FROM renewal_enrollments e JOIN credentials c ON c.id = e.credential_id
WHERE e.chain_id = ? AND e.identity_id = ?
  AND EXISTS (SELECT 1 FROM credentials m WHERE m.chain_id = e.chain_id AND m.revoked_at IS NULL);

-- name: SetMachineName :exec
UPDATE renewal_enrollments SET machine_name = ? WHERE id = ?;

-- name: RememberChain :execrows
UPDATE renewal_enrollments SET remembered_at = @now
WHERE chain_id = @chain_id AND identity_id = @identity_id AND remembered_at IS NULL;

-- name: ForgetChain :execrows
UPDATE renewal_enrollments SET remembered_at = NULL
WHERE chain_id = @chain_id AND identity_id = @identity_id AND remembered_at IS NOT NULL;

-- name: ActivateCredential :execrows
-- A renewed credential's first use: only once, only while it is
-- unrevoked and unexpired.
UPDATE credentials SET activated_at = sqlc.arg(now)
WHERE id = sqlc.arg(id) AND renewed_from IS NOT NULL AND activated_at IS NULL AND revoked_at IS NULL
  AND (expires_at IS NULL OR expires_at > sqlc.arg(now));

-- name: SupersedeCredential :execrows
-- A row update, not a revocation: a source revoked by itself is
-- superseded all the same.
UPDATE credentials SET superseded_at = sqlc.arg(now)
WHERE id = sqlc.arg(id) AND superseded_at IS NULL;

-- name: EnrollCredential :execrows
UPDATE credentials SET renewal_key = @renewal_key, chain_id = @chain_id, chain_started_at = @now
WHERE id = @id AND renewal_key IS NULL AND chain_id IS NULL AND revoked_at IS NULL;

-- name: LowerCredentialExpiry :one
-- Lowers a credential's expiry to expires_at when it is later (or has
-- none), never raising it; no row when it was not later.
UPDATE credentials SET expires_at = @expires_at
WHERE id = @id AND (expires_at IS NULL OR expires_at > @expires_at)
RETURNING id;

-- name: InsertRenewedCredential :exec
INSERT INTO credentials (id, identity_id, kind, name, token_hash, created_at, expires_at, client, issued_by,
                         evidence_user_verified, evidence_passkey_id, renewal_key, chain_id, chain_started_at,
                         renewed_from, renewal_disabled_at)
VALUES (?, ?, 'cli', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: TokenHashTaken :one
SELECT (SELECT count(*) FROM credentials WHERE token_hash = sqlc.arg(token_hash))
     + (SELECT count(*) FROM renewal_requests WHERE candidate_hash = sqlc.arg(token_hash)) AS taken;

-- name: ChainCredentials :many
-- A chain's credentials, oldest first.
SELECT id, identity_id, created_at, expires_at, revoked_at, renewed_from, activated_at, superseded_at
FROM credentials WHERE chain_id = ?
ORDER BY created_at, id;

-- name: SuccessorOfCredential :one
SELECT id, created_at, expires_at, revoked_at, activated_at FROM credentials WHERE renewed_from = ?;

-- name: DisableChain :execrows
UPDATE credentials SET renewal_disabled_at = sqlc.arg(now)
WHERE chain_id = sqlc.arg(chain_id) AND renewal_disabled_at IS NULL;

-- name: InsertRenewalEnrollment :exec
INSERT INTO renewal_enrollments (id, credential_id, identity_id, operation_id, body_hash, public_key, public_key_mldsa65, machine_name, created_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: RenewalEnrollmentByOperation :one
SELECT * FROM renewal_enrollments WHERE credential_id = ? AND operation_id = ?;

-- name: RenewalEnrollment :one
SELECT * FROM renewal_enrollments WHERE id = ?;

-- name: RenewalChainMLDSA65Key :one
-- The ML-DSA-65 key of a chain, from the one enrollment that started it.
SELECT public_key_mldsa65 FROM renewal_enrollments WHERE chain_id = ? LIMIT 1;

-- name: ExpireRenewalEnrollments :exec
UPDATE renewal_enrollments SET status = 'expired', decided_at = expires_at
WHERE status = 'pending' AND expires_at <= sqlc.arg(now);

-- name: ConfirmRenewalEnrollment :execrows
UPDATE renewal_enrollments
SET status = 'confirmed', decided_at = @now, chain_id = @chain_id, passkey_id = @passkey_id, user_verified = @user_verified,
    machine_name = @machine_name
WHERE id = @id AND status = 'pending' AND expires_at > @now;

-- name: CancelRenewalEnrollment :execrows
UPDATE renewal_enrollments SET status = 'cancelled', decided_at = sqlc.arg(now)
WHERE id = sqlc.arg(id) AND status = 'pending';

-- name: CancelPendingEnrollmentsOfCredential :execrows
UPDATE renewal_enrollments SET status = 'cancelled', decided_at = sqlc.arg(now)
WHERE credential_id = sqlc.arg(credential_id) AND status = 'pending';

-- name: PendingEnrollmentsOfCredential :one
SELECT count(*) FROM renewal_enrollments
WHERE credential_id = sqlc.arg(credential_id) AND status = 'pending' AND expires_at > sqlc.arg(now);

-- name: InsertRenewalRequest :exec
INSERT INTO renewal_requests (id, source_credential_id, identity_id, chain_id, operation_id, body_hash, candidate_hash,
                              requester_ip, requester_user_agent, estimate_expires_at, created_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: RenewalRequestByOperation :one
SELECT * FROM renewal_requests WHERE source_credential_id = ? AND operation_id = ?;

-- name: RenewalRequestBySuccessor :one
SELECT * FROM renewal_requests WHERE new_credential_id = ? AND operation_id = ?;

-- name: RenewalRequest :one
SELECT * FROM renewal_requests WHERE id = ?;

-- name: ExpireRenewalRequests :many
-- Pending requests past their 10 minutes become expired.
UPDATE renewal_requests SET status = 'expired', decided_at = expires_at
WHERE status = 'pending' AND expires_at <= sqlc.arg(now)
RETURNING id, source_credential_id, identity_id, chain_id;

-- name: CloseRenewalRequest :execrows
UPDATE renewal_requests SET status = @status, close_rule = @close_rule, decided_at = @now
WHERE id = @id AND status = 'pending';

-- name: ApproveRenewalRequest :execrows
UPDATE renewal_requests
SET status = 'approved', decided_at = @now, new_credential_id = @new_credential_id, passkey_id = @passkey_id, user_verified = @user_verified
WHERE id = @id AND status = 'pending';

-- name: ClosePendingRequestsOfChain :many
UPDATE renewal_requests SET status = @status, close_rule = @close_rule, decided_at = @now
WHERE chain_id = @chain_id AND status = 'pending'
RETURNING id, source_credential_id, identity_id;

-- name: RenewalAdmissionCounts :one
-- What admission reads of a source, its machine (the chain) and its person.
SELECT
  (SELECT count(*) FROM renewal_requests r1 WHERE r1.source_credential_id = sqlc.arg(credential_id) AND r1.status = 'pending') AS pending_of_credential,
  (SELECT count(*) FROM renewal_requests r2 WHERE r2.source_credential_id = sqlc.arg(credential_id) AND r2.status = 'approved') AS successors,
  (SELECT max(r3.decided_at) FROM renewal_requests r3 WHERE r3.source_credential_id = sqlc.arg(credential_id) AND r3.status = 'denied'
     AND r3.decided_at > sqlc.arg(denied_since)) AS last_denied_at,
  (SELECT count(*) FROM renewal_requests r4 WHERE r4.identity_id = sqlc.arg(identity_id) AND r4.status = 'pending') AS pending_of_identity,
  (SELECT min(r5.expires_at) FROM renewal_requests r5 WHERE r5.identity_id = sqlc.arg(identity_id) AND r5.status = 'pending') AS first_pending_expiry,
  (SELECT count(*) FROM renewal_requests r6 WHERE r6.identity_id = sqlc.arg(identity_id) AND r6.created_at > sqlc.arg(made_since)) AS made_of_identity,
  (SELECT min(r7.created_at) FROM renewal_requests r7 WHERE r7.identity_id = sqlc.arg(identity_id) AND r7.created_at > sqlc.arg(made_since)) AS first_made_at,
  (SELECT count(*) FROM renewal_requests r8 WHERE r8.identity_id = sqlc.arg(identity_id) AND r8.chain_id = sqlc.arg(chain_id) AND r8.created_at > sqlc.arg(made_since)) AS made_of_machine,
  (SELECT min(r9.created_at) FROM renewal_requests r9 WHERE r9.identity_id = sqlc.arg(identity_id) AND r9.chain_id = sqlc.arg(chain_id) AND r9.created_at > sqlc.arg(made_since)) AS first_made_of_machine;

-- name: RecordRenewalLapse :execrows
UPDATE renewal_requests SET lapse_recorded_at = sqlc.arg(now)
WHERE id = sqlc.arg(id) AND lapse_recorded_at IS NULL;

-- name: PendingRenewalRequestsOfIdentity :many
-- A person's pending requests, newest first, with their machine.
SELECT r.id, r.source_credential_id, r.created_at, r.expires_at, r.estimate_expires_at, r.requester_ip, r.requester_user_agent,
       c.name, c.client, e.machine_name
FROM renewal_requests r JOIN credentials c ON c.id = r.source_credential_id
LEFT JOIN renewal_enrollments e ON e.chain_id = r.chain_id
WHERE r.identity_id = sqlc.arg(identity_id) AND r.status = 'pending' AND r.expires_at > sqlc.arg(now)
ORDER BY r.created_at DESC, r.id DESC;

-- name: LastApprovedRenewalAddress :one
-- Where a machine's last approved request came from (ADR-0082 Decision 4).
SELECT requester_ip FROM renewal_requests
WHERE identity_id = ? AND chain_id = ? AND status = 'approved'
ORDER BY decided_at DESC, id DESC LIMIT 1;

-- name: InsertRenewalChallenge :exec
INSERT INTO renewal_challenges (id, kind, target_id, identity_id, auth_session_id, challenge, candidate_hash,
                                quoted_expires_at, settings_version, created_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: SupersedeRenewalChallenges :exec
-- An earlier unused challenge of the same target, person and session is
-- spent, not deleted.
UPDATE renewal_challenges SET consumed_at = sqlc.arg(now)
WHERE kind = sqlc.arg(kind) AND target_id = sqlc.arg(target_id) AND identity_id = sqlc.arg(identity_id)
  AND auth_session_id = sqlc.arg(auth_session_id) AND consumed_at IS NULL;

-- name: BoundRenewalChallenge :one
SELECT id, candidate_hash, quoted_expires_at, settings_version, created_at FROM renewal_challenges
WHERE challenge = ? AND kind = ? AND target_id = ? AND identity_id = ? AND auth_session_id = ?;

-- name: ConsumeRenewalChallenge :execrows
UPDATE renewal_challenges SET consumed_at = sqlc.arg(now)
WHERE id = sqlc.arg(id) AND consumed_at IS NULL AND expires_at > sqlc.arg(now);
