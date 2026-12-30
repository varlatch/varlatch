-- Platform Connections and the Sync Target reads they need (domain/sync.ts,
-- integrationstepup.ts' readConnection; ADR-0031, ADR-0047, ADR-0050;
-- ADR-0059 step 4.9b). Every time written is varlatchd's clock, passed in.

-- name: OrganizationConnections :many
-- listConnections: the live Connections with their live Targets' count,
-- oldest first.
SELECT c.id, c.organization_id, c.platform, c.base_identity, c.name, c.created_at, c.revoked_at, c.version, c.updated_at,
       c.credential_expires_at, c.credential_expiry_seen_at, c.credential_kind, c.github_app_id, c.github_installation_id,
       (SELECT count(*) FROM sync_targets t WHERE t.connection_id = c.id AND t.revoked_at IS NULL) AS target_count
FROM platform_connections c
WHERE c.organization_id = ? AND c.revoked_at IS NULL
ORDER BY c.created_at, c.id;

-- name: LiveConnection :one
-- getConnection and readConnection: a live Connection of the Organization.
SELECT id, organization_id, platform, base_identity, name, created_at, revoked_at, version, updated_at,
       credential_expires_at, credential_expiry_seen_at, credential_kind, github_app_id, github_installation_id
FROM platform_connections WHERE id = ? AND organization_id = ? AND revoked_at IS NULL;

-- name: ConnectionCredential :one
-- resolveCredential: the stored credential and the version it was read at.
SELECT credential_envelope, version, credential_expires_at FROM platform_connections WHERE id = ?;

-- name: InsertConnection :exec
INSERT INTO platform_connections (id, organization_id, platform, base_identity, name, credential_envelope, created_by, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?);

-- name: ReplaceConnectionCredential :exec
UPDATE platform_connections
SET credential_envelope = sqlc.arg(credential_envelope), version = version + 1, updated_at = sqlc.arg(updated_at),
    credential_expires_at = NULL, credential_expiry_seen_at = NULL
WHERE id = sqlc.arg(id);

-- name: RevokeConnection :one
UPDATE platform_connections SET revoked_at = sqlc.arg(at), version = version + 1, updated_at = sqlc.arg(at)
WHERE id = sqlc.arg(id) AND organization_id = sqlc.arg(organization_id) AND revoked_at IS NULL RETURNING id;

-- name: RecordCredentialExpiry :exec
-- recordCredentialExpiry: only while the Connection holds the credential
-- read at version; not a Connection change.
UPDATE platform_connections SET credential_expires_at = sqlc.arg(expires_at), credential_expiry_seen_at = sqlc.arg(seen_at)
WHERE id = sqlc.arg(id) AND version = sqlc.arg(version) AND revoked_at IS NULL;

-- name: ConnectionTargets :many
-- readConnectionTargets: a Connection's live Targets, in id order.
SELECT id, organization_id, project_id, environment_id, connection_id, destination, canonical_destination, mapping,
       remove_orphans, redeploy, state, disabled_reason, failure_count, needs_sync, next_attempt_at, last_attempt_at,
       last_result, last_notes, last_repair_at, created_at, revoked_at, version, updated_at, redeploy_owed, redeploy_paid,
       last_drift_at, last_drift_count, last_drift_names, last_drift_event_id
FROM sync_targets WHERE connection_id = ? AND revoked_at IS NULL ORDER BY id;

-- name: OrganizationConnectionTargets :many
-- listTargets of one Connection: oldest first.
SELECT id, organization_id, project_id, environment_id, connection_id, destination, canonical_destination, mapping,
       remove_orphans, redeploy, state, disabled_reason, failure_count, needs_sync, next_attempt_at, last_attempt_at,
       last_result, last_notes, last_repair_at, created_at, revoked_at, version, updated_at, redeploy_owed, redeploy_paid,
       last_drift_at, last_drift_count, last_drift_names, last_drift_event_id
FROM sync_targets WHERE organization_id = ? AND connection_id = ? AND revoked_at IS NULL ORDER BY created_at, id;

-- name: CountConnectionTargets :one
SELECT count(*) FROM sync_targets WHERE connection_id = ? AND revoked_at IS NULL;

-- name: LiveRunStarts :many
-- liveRunStarts: each Target's earliest run that has not passed its deadline.
SELECT target_id, CAST(min(started_at) AS INTEGER) AS started_at FROM sync_runs
WHERE target_id IN (SELECT value FROM json_each(sqlc.arg(target_ids))) AND deadline > sqlc.arg(now)
GROUP BY target_id;

-- name: ResumeTarget :exec
-- A Target the old credential stopped resumes with the new one.
UPDATE sync_targets SET state = 'active', disabled_reason = NULL, version = version + 1, updated_at = sqlc.arg(at)
WHERE id = sqlc.arg(id);

-- name: ResetTargetFailures :exec
UPDATE sync_targets SET failure_count = 0 WHERE id = ?;

-- name: QueueConnectionTargets :exec
-- A credential replacement enqueues every live Target directly.
UPDATE sync_targets SET needs_sync = 1, next_attempt_at = NULL WHERE connection_id = ? AND revoked_at IS NULL;

-- name: DisableTarget :one
-- Revoking a Connection disables each live Target it feeds: fenced (a new
-- generation), its lease and repair cycle cleared.
UPDATE sync_targets
SET state = 'disabled', disabled_reason = 'connection-revoked', generation = generation + 1, lease_expires_at = NULL,
    repair_cycle_started_at = NULL, version = version + 1, updated_at = sqlc.arg(at)
WHERE id = sqlc.arg(id) AND revoked_at IS NULL RETURNING id;

-- name: TargetScope :one
-- The re-authorization gate's Project and Environment of a Target, read
-- whatever their state (SELECT * FROM projects / environments there).
SELECT p.id AS project_id, p.active_contract_revision_id, e.id AS environment_id, e.parent_environment_id, e.tier
FROM projects p, environments e WHERE p.id = sqlc.arg(project_id) AND e.id = sqlc.arg(environment_id);

-- name: UpsertIntegration :exec
-- indexIntegrations, one row: changes (a sorted set, given sorted) is
-- the sorted union, and the times only widen.
INSERT INTO member_integrations (organization_id, identity_id, kind, resource_id, changes, first_at, last_at)
VALUES (sqlc.arg(organization_id), sqlc.arg(identity_id), sqlc.arg(kind), sqlc.arg(resource_id), sqlc.arg(changes), sqlc.arg(at), sqlc.arg(at))
ON CONFLICT (organization_id, identity_id, kind, resource_id) DO UPDATE SET
  changes = (SELECT json_group_array(value) FROM (
    SELECT DISTINCT value FROM (
      SELECT value FROM json_each(member_integrations.changes) UNION ALL SELECT value FROM json_each(excluded.changes))
    ORDER BY value)),
  first_at = min(member_integrations.first_at, excluded.first_at),
  last_at = max(member_integrations.last_at, excluded.last_at);

-- Sync Targets (ADR-0031 sections 1 to 6, ADR-0050; ADR-0059 step 4.9c).

-- name: OrganizationTargets :many
-- listTargets of an Organization: oldest first.
SELECT id, organization_id, project_id, environment_id, connection_id, destination, canonical_destination, mapping,
       remove_orphans, redeploy, state, disabled_reason, failure_count, needs_sync, next_attempt_at, last_attempt_at,
       last_result, last_notes, last_repair_at, created_at, revoked_at, version, updated_at, redeploy_owed, redeploy_paid,
       last_drift_at, last_drift_count, last_drift_names, last_drift_event_id
FROM sync_targets WHERE organization_id = ? AND revoked_at IS NULL ORDER BY created_at, id;

-- name: EnvironmentTargets :many
-- listTargets of an environment: oldest first.
SELECT id, organization_id, project_id, environment_id, connection_id, destination, canonical_destination, mapping,
       remove_orphans, redeploy, state, disabled_reason, failure_count, needs_sync, next_attempt_at, last_attempt_at,
       last_result, last_notes, last_repair_at, created_at, revoked_at, version, updated_at, redeploy_owed, redeploy_paid,
       last_drift_at, last_drift_count, last_drift_names, last_drift_event_id
FROM sync_targets WHERE organization_id = ? AND environment_id = ? AND revoked_at IS NULL ORDER BY created_at, id;

-- name: LiveTarget :one
-- getTarget: a live Target of the Organization.
SELECT id, organization_id, project_id, environment_id, connection_id, destination, canonical_destination, mapping,
       remove_orphans, redeploy, state, disabled_reason, failure_count, needs_sync, next_attempt_at, last_attempt_at,
       last_result, last_notes, last_repair_at, created_at, revoked_at, version, updated_at, redeploy_owed, redeploy_paid,
       last_drift_at, last_drift_count, last_drift_names, last_drift_event_id
FROM sync_targets WHERE id = ? AND organization_id = ? AND revoked_at IS NULL;

-- name: TargetLedger :many
-- targetLedger: per-name delivery state, never fingerprints or values.
SELECT dest_name, state, updated_at, last_error FROM sync_ledger WHERE target_id = ? ORDER BY dest_name;

-- name: AnyConnection :one
-- lockConnectionsAndApps' read of one Connection, revoked or not.
SELECT id, organization_id, platform, base_identity, name, created_at, revoked_at, version, updated_at,
       credential_expires_at, credential_expiry_seen_at, credential_kind, github_app_id, github_installation_id
FROM platform_connections WHERE id = ? AND organization_id = ?;

-- name: LiveGitHubApp :one
SELECT count(*) FROM github_apps WHERE id = ? AND organization_id = ? AND removed_at IS NULL;

-- name: DestinationClaimed :one
-- The destination claim (sync_targets_destination_claim): another live
-- Target with the canonical destination.
SELECT count(*) FROM sync_targets WHERE canonical_destination = sqlc.arg(canonical) AND revoked_at IS NULL AND id <> sqlc.arg(id);

-- name: InsertTarget :exec
INSERT INTO sync_targets (id, organization_id, project_id, environment_id, connection_id, destination, canonical_destination,
  mapping, remove_orphans, redeploy, created_by, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: UpdateTarget :exec
-- updateTarget: queued for a converge; a destination change takes the
-- notes and drift observed at the old one, and settles an owed redeploy
-- (as does turning redeploys off).
UPDATE sync_targets
SET connection_id = sqlc.arg(connection_id), destination = sqlc.arg(destination), canonical_destination = sqlc.arg(canonical),
    mapping = sqlc.arg(mapping), remove_orphans = sqlc.arg(remove_orphans), redeploy = sqlc.arg(redeploy), needs_sync = 1,
    next_attempt_at = NULL, version = version + 1, updated_at = sqlc.arg(at),
    last_notes = CASE WHEN CAST(sqlc.arg(changed) AS INTEGER) <> 0 THEN NULL ELSE last_notes END,
    last_drift_at = CASE WHEN CAST(sqlc.arg(changed) AS INTEGER) <> 0 THEN NULL ELSE last_drift_at END,
    last_drift_count = CASE WHEN CAST(sqlc.arg(changed) AS INTEGER) <> 0 THEN NULL ELSE last_drift_count END,
    last_drift_names = CASE WHEN CAST(sqlc.arg(changed) AS INTEGER) <> 0 THEN NULL ELSE last_drift_names END,
    last_drift_event_id = CASE WHEN CAST(sqlc.arg(changed) AS INTEGER) <> 0 THEN NULL ELSE last_drift_event_id END,
    redeploy_paid = CASE WHEN CAST(sqlc.arg(changed) AS INTEGER) <> 0 OR NOT sqlc.arg(redeploy) THEN redeploy_owed ELSE redeploy_paid END
WHERE id = sqlc.arg(id);

-- name: FenceTarget :exec
-- A fence: a run holding the old generation sends and records nothing more.
UPDATE sync_targets SET generation = generation + 1, lease_expires_at = NULL WHERE id = ?;

-- name: FenceTargetCycle :exec
UPDATE sync_targets SET generation = generation + 1, lease_expires_at = NULL, repair_cycle_started_at = NULL WHERE id = ?;

-- name: ClearLedger :exec
DELETE FROM sync_ledger WHERE target_id = ?;

-- name: PauseTarget :exec
UPDATE sync_targets
SET state = 'paused', generation = generation + 1, lease_expires_at = NULL, repair_cycle_started_at = NULL,
    version = version + 1, updated_at = sqlc.arg(at)
WHERE id = sqlc.arg(id);

-- name: ResumeTargetState :exec
-- Resumption queues an immediate converge (ADR-0031 section 5).
UPDATE sync_targets
SET state = 'active', disabled_reason = NULL, failure_count = 0, needs_sync = 1, next_attempt_at = NULL,
    version = version + 1, updated_at = sqlc.arg(at)
WHERE id = sqlc.arg(id);

-- name: RevokeTarget :exec
UPDATE sync_targets
SET revoked_at = sqlc.arg(at), generation = generation + 1, lease_expires_at = NULL, repair_cycle_started_at = NULL,
    version = version + 1, updated_at = sqlc.arg(at)
WHERE id = sqlc.arg(id);

-- ---------------------------------------------------------------------------
-- The converge engine (domain/syncdelivery.ts; server/syncs/CONVERGE.md).

-- name: SyncProject :one
-- reconcileUnderLease: the Target's Project, live.
SELECT id, active_contract_revision_id FROM projects WHERE id = ? AND deleted_at IS NULL;

-- name: SyncEnvironment :one
-- reconcileUnderLease: the Target's environment, live.
SELECT id, parent_environment_id, expires_at FROM environments WHERE id = ? AND deleted_at IS NULL;

-- name: SyncCursor :one
SELECT cursor_order FROM sync_cursor WHERE singleton = 1;

-- name: InsertSyncCursor :exec
-- T1: scanSyncTriggers' cursor row.
INSERT INTO sync_cursor (singleton, occurred_at, event_id) VALUES (1, ?, '') ON CONFLICT (singleton) DO NOTHING;

-- name: TriggerEvents :many
-- scanSyncTriggers: the next events after the cursor, in order, delivery's
-- own excluded. The TypeScript query orders them as text (TypeScript
-- defect 8, fixed here: CONVERGE.md).
SELECT id, event_order, event_type, decision, resource FROM audit_events
WHERE event_order > ? AND substr(event_type, 1, 5) <> 'sync.'
ORDER BY event_order LIMIT ?;

-- name: MarkTriggeredTargets :exec
-- T2: Targets of the environments the events name, of their derived
-- children, and of the Projects whose Contract changed.
UPDATE sync_targets SET needs_sync = 1
WHERE revoked_at IS NULL AND needs_sync = 0 AND (
  environment_id IN (SELECT value FROM json_each(sqlc.arg(environment_ids)))
  OR environment_id IN (SELECT id FROM environments WHERE parent_environment_id IN (SELECT value FROM json_each(sqlc.arg(environment_ids))))
  OR project_id IN (SELECT value FROM json_each(sqlc.arg(project_ids)))
);

-- name: AdvanceSyncCursor :exec
-- T3.
UPDATE sync_cursor SET cursor_order = max(cursor_order, sqlc.arg(event_order)), event_id = sqlc.arg(event_id) WHERE singleton = 1;

-- name: ExpiredRunExists :one
SELECT EXISTS (SELECT 1 FROM sync_runs WHERE deadline <= ?);

-- name: DeleteExpiredRuns :exec
-- T4.
DELETE FROM sync_runs WHERE deadline <= ?;

-- name: DueTargets :many
-- runSyncOnce's candidates: ids only, every fact is read at the lease.
SELECT t.id FROM sync_targets t
JOIN organizations o ON o.id = t.organization_id
JOIN platform_connections c ON c.id = t.connection_id
WHERE t.revoked_at IS NULL AND t.state = 'active' AND o.deleted_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM organization_freezes f WHERE f.organization_id = t.organization_id AND f.lifted_at IS NULL)
  AND (t.next_attempt_at IS NULL OR t.next_attempt_at <= sqlc.arg(now))
  AND (t.needs_sync = 1 OR t.last_repair_at IS NULL OR t.last_repair_at < sqlc.arg(repair_before))
ORDER BY t.created_at, t.id;

-- name: LeaseTarget :one
-- C1: the lease; the configuration snapshot the run acts on.
UPDATE sync_targets
SET generation = generation + 1, lease_expires_at = sqlc.arg(lease_expires_at), needs_sync = 0, last_attempt_at = sqlc.arg(now)
WHERE sync_targets.id = sqlc.arg(id) AND sync_targets.revoked_at IS NULL AND sync_targets.state = 'active'
  AND (sync_targets.lease_expires_at IS NULL OR sync_targets.lease_expires_at < sqlc.arg(now))
  AND NOT EXISTS (SELECT 1 FROM organization_freezes f WHERE f.organization_id = sync_targets.organization_id AND f.lifted_at IS NULL)
RETURNING id, organization_id, project_id, environment_id, connection_id, destination, canonical_destination, mapping,
          remove_orphans, redeploy, last_repair_at, generation;

-- name: InsertSyncRun :exec
-- C1: the run's row, with its deadline.
INSERT INTO sync_runs (target_id, generation, started_at, deadline) VALUES (?, ?, ?, ?);

-- name: RunConnection :one
-- reconcileTarget: the Connection and the Organization's key, after the lease.
SELECT c.platform, c.base_identity, c.credential_envelope, c.version, c.revoked_at, c.credential_kind, c.github_app_id, c.github_installation_id,
       o.wrapped_org_kek, o.root_kek_version
FROM platform_connections c
JOIN organizations o ON o.id = sqlc.arg(organization_id) AND o.deleted_at IS NULL
WHERE c.id = sqlc.arg(id);

-- name: OpenRepairCycle :one
-- C4.
UPDATE sync_targets SET repair_cycle_started_at = COALESCE(repair_cycle_started_at, sqlc.arg(now))
WHERE id = sqlc.arg(id) AND generation = sqlc.arg(generation)
RETURNING repair_cycle_started_at;

-- name: TargetGeneration :one
SELECT generation FROM sync_targets WHERE id = ?;

-- name: RunLedger :many
-- reconcileUnderLease's ledger read. TypeScript reads it in the table's row
-- order, unspecified, which for a small PostgreSQL table is the order of
-- each row's last write; this is that order, made explicit.
SELECT dest_name, fingerprint, state, generation, repaired_at FROM sync_ledger WHERE target_id = ? ORDER BY updated_at, dest_name;

-- name: SetLedger :exec
-- ledgerSet: a confirmed write or deletion earns repair credit (repaired_at
-- is the time then); an intent or a failure clears it (NULL).
INSERT INTO sync_ledger (target_id, dest_name, fingerprint, state, generation, last_error, updated_at, repaired_at)
VALUES (sqlc.arg(target_id), sqlc.arg(dest_name), sqlc.arg(fingerprint), sqlc.arg(state), sqlc.arg(generation), sqlc.arg(last_error),
        sqlc.arg(now), sqlc.narg(repaired_at))
ON CONFLICT (target_id, dest_name) DO UPDATE
SET fingerprint = excluded.fingerprint, state = excluded.state, generation = excluded.generation, last_error = excluded.last_error,
    updated_at = excluded.updated_at, repaired_at = excluded.repaired_at;

-- name: OweRedeploy :exec
-- Only while the Target still wants redeploys.
UPDATE sync_targets SET redeploy_owed = redeploy_owed + 1 WHERE id = ? AND redeploy = 1;

-- name: CreditVerified :exec
-- C7.
UPDATE sync_ledger SET repaired_at = sqlc.arg(now)
WHERE target_id = sqlc.arg(target_id) AND dest_name IN (SELECT value FROM json_each(sqlc.arg(names))) AND state IN ('written', 'tombstone');

-- name: RecordDrift :exec
-- C9: the Target's last drift.
UPDATE sync_targets SET last_drift_at = sqlc.arg(now), last_drift_count = sqlc.arg(count), last_drift_names = sqlc.arg(names),
       last_drift_event_id = sqlc.arg(event_id)
WHERE id = sqlc.arg(id);

-- name: RedeployDebt :one
-- payRedeploy: the current setting and debt, under the run's generation.
SELECT redeploy, redeploy_owed, redeploy_paid FROM sync_targets WHERE id = ? AND generation = ?;

-- name: SettleRedeploy :exec
-- C16.
UPDATE sync_targets SET redeploy_paid = max(redeploy_paid, sqlc.arg(owed)) WHERE id = sqlc.arg(id) AND generation = sqlc.arg(generation);

-- name: SendCheck :one
-- SEND_CHECK_SQL: the generation, the run's deadline, the freeze.
SELECT t.generation,
       CAST(COALESCE((SELECT r.deadline FROM sync_runs r WHERE r.target_id = t.id AND r.generation = sqlc.arg(generation)), 0) AS INTEGER) AS deadline,
       EXISTS (SELECT 1 FROM organization_freezes f WHERE f.organization_id = t.organization_id AND f.lifted_at IS NULL) AS frozen
FROM sync_targets t WHERE t.id = sqlc.arg(id);

-- name: YieldTarget :exec
-- C18.
UPDATE sync_targets SET needs_sync = 1 WHERE id = ? AND generation = ?;

-- name: RefuseTarget :exec
-- C20: recordRefusal.
UPDATE sync_targets
SET last_result = sqlc.arg(result), needs_sync = 1, next_attempt_at = sqlc.arg(next_attempt_at),
    last_notes = CASE WHEN CAST(sqlc.arg(set_notes) AS INTEGER) <> 0 THEN sqlc.arg(notes) ELSE last_notes END
WHERE id = sqlc.arg(id) AND generation = sqlc.arg(generation) AND revoked_at IS NULL;

-- name: CloseRepairCycle :exec
-- C22.
UPDATE sync_targets SET last_repair_at = COALESCE(repair_cycle_started_at, sqlc.arg(now)), repair_cycle_started_at = NULL
WHERE id = sqlc.arg(id) AND generation = sqlc.arg(generation);

-- name: TargetSucceeded :exec
-- C23.
UPDATE sync_targets
SET failure_count = 0, next_attempt_at = NULL, last_result = sqlc.arg(result),
    last_notes = CASE WHEN CAST(sqlc.arg(set_notes) AS INTEGER) <> 0 THEN sqlc.arg(notes) ELSE last_notes END
WHERE id = sqlc.arg(id) AND generation = sqlc.arg(generation);

-- name: ConnectionVersion :one
SELECT version FROM platform_connections WHERE id = ?;

-- name: GuardedFailureCount :one
-- recordFailure: the count as it is now, under the run's generation.
SELECT failure_count FROM sync_targets WHERE id = ? AND revoked_at IS NULL AND generation = ?;

-- name: TargetFailed :exec
-- recordFailure.
UPDATE sync_targets
SET failure_count = sqlc.arg(failures), last_result = sqlc.arg(result), needs_sync = 1, next_attempt_at = sqlc.arg(next_attempt_at),
    state = CASE WHEN CAST(sqlc.arg(disable) AS INTEGER) <> 0 THEN 'disabled' ELSE state END,
    disabled_reason = CASE WHEN CAST(sqlc.arg(disable) AS INTEGER) <> 0 THEN 'failure-budget-exhausted' ELSE disabled_reason END,
    last_notes = CASE WHEN CAST(sqlc.arg(set_notes) AS INTEGER) <> 0 THEN sqlc.arg(notes) ELSE last_notes END
WHERE id = sqlc.arg(id);

-- name: ReleaseLease :exec
-- C25.
UPDATE sync_targets SET lease_expires_at = NULL WHERE id = ? AND generation = ?;

-- name: DeleteRun :exec
-- C26.
DELETE FROM sync_runs WHERE target_id = ? AND generation = ?;

-- name: ClearRefusedBackoff :exec
-- At startup, Targets the outbound policy refused are due again at once.
UPDATE sync_targets SET next_attempt_at = NULL
WHERE revoked_at IS NULL AND next_attempt_at IS NOT NULL AND substr(last_result, 1, 17) = 'outbound_refused:';

-- name: RequestPush :one
-- requestPush.
UPDATE sync_targets SET needs_sync = 1, next_attempt_at = NULL
WHERE id = ? AND organization_id = ? AND revoked_at IS NULL RETURNING id;

-- name: InsertAppConnection :exec
-- An App Connection: no stored credential, the App and the installation.
INSERT INTO platform_connections (id, organization_id, platform, base_identity, name, credential_envelope, created_by, created_at,
  credential_kind, github_app_id, github_installation_id)
VALUES (?, ?, ?, ?, ?, NULL, ?, ?, 'github-app', ?, ?);

-- name: InsertSyncMove :exec
-- A staged move (moving an app in): its record, sealed, at plan time;
-- allowance_id is the import allowance a member planned it through.
INSERT INTO sync_moves (id, organization_id, project_id, environment_name, environment_tier, connection_id, connection_version,
  canonical_destination, app_uuid, coolify_version, allowance_id, created_by, created_at, expires_at, plan, staged_ciphertext,
  safety_ciphertext, row_fingerprints, binding)
VALUES (@id, @organization_id, @project_id, @environment_name, @environment_tier, @connection_id, @connection_version,
  @canonical_destination, @app_uuid, @coolify_version, @allowance_id, @created_by, @created_at, @expires_at, @plan, @staged_ciphertext,
  @safety_ciphertext, @row_fingerprints, @binding);

-- name: SyncMove :one
-- One move of a Project, as its API shows it: never its sealed records.
SELECT id, organization_id, project_id, environment_id, environment_name, environment_tier, connection_id, connection_version,
  canonical_destination, app_uuid, coolify_version, allowance_id, state, version, created_by, created_at, expires_at,
  target_id, invalid_reason, plan
FROM sync_moves
WHERE organization_id = @organization_id AND project_id = @project_id AND id = @id;

-- name: ProjectMoves :many
-- One page of a Project's moves as the API shows them (never their sealed
-- records), newest first by (created_at, id), at most page_size rows: the
-- moves whose records live at now (not expired; once handed over, their
-- environment not deleted), after the cursor when after_set is 1, that the
-- reader may see: with member_id set, only the moves that identity planned
-- through an import allowance; otherwise the moves of the tiers whose flag
-- is 1. Every filter is applied before the page is cut.
SELECT m.id, m.organization_id, m.project_id, m.environment_id, m.environment_name, m.environment_tier, m.connection_id,
  m.connection_version, m.canonical_destination, m.app_uuid, m.coolify_version, m.allowance_id, m.state, m.version,
  m.created_by, m.created_at, m.expires_at, m.target_id, m.invalid_reason, m.plan
FROM sync_moves m
WHERE m.organization_id = @organization_id AND m.project_id = @project_id AND m.expires_at > @now
  AND (m.environment_id IS NULL OR EXISTS (
    SELECT 1 FROM environments e WHERE e.id = m.environment_id AND e.project_id = m.project_id AND e.deleted_at IS NULL))
  AND (CAST(@after_set AS INTEGER) = 0 OR m.created_at < @after_created_at OR (m.created_at = @after_created_at AND m.id < @after_id))
  AND (CASE WHEN CAST(@member_id AS TEXT) <> '' THEN m.allowance_id IS NOT NULL AND m.created_by = @member_id
    ELSE (m.environment_tier = 'development' AND CAST(@development AS INTEGER) = 1)
      OR (m.environment_tier = 'staging' AND CAST(@staging AS INTEGER) = 1)
      OR (m.environment_tier = 'production' AND CAST(@production AS INTEGER) = 1) END)
ORDER BY m.created_at DESC, m.id DESC
LIMIT @page_size;

-- name: StagedMoveRecord :one
-- What a staged move's handover checks the read against: its staged
-- values (sealed), its row fingerprints and its binding.
SELECT staged_ciphertext, row_fingerprints, binding FROM sync_moves
WHERE organization_id = @organization_id AND id = @id AND state = 'staged';

-- name: AdoptMove :execrows
-- A handover's publish: the staged move, at the version it was approved
-- at, becomes adopted with the environment, the Target and the value
-- versions it wrote; its staged values are no longer kept.
UPDATE sync_moves
SET state = 'adopted', version = version + 1, environment_id = @environment_id, target_id = @target_id,
    imported_versions = @imported_versions, staged_ciphertext = NULL
WHERE id = @id AND state = 'staged' AND version = @version;

-- name: InvalidateMove :execrows
-- A handover that found the move changed: invalidated with the reason, at
-- a new version, its staged values no longer kept.
UPDATE sync_moves
SET state = 'invalidated', version = version + 1, invalid_reason = @reason, staged_ciphertext = NULL
WHERE id = @id AND state = 'staged' AND version = @version;

-- name: SeedMovedTarget :exec
-- A moved app's Target, created converged: its repair done at the read
-- the handover verified, the cycle closed, at generation 1 (its ledger's).
UPDATE sync_targets SET generation = 1, last_repair_at = @read_at, repair_cycle_started_at = NULL WHERE id = @id;

-- name: InsertImportAllowance :exec
-- An import allowance, as its admin approved it.
INSERT INTO sync_import_allowances (id, organization_id, connection_id, app_uuid, canonical_destination, project_id, environment_name,
  environment_tier, audience, audience_digest, approval_id, created_by, created_at, expires_at)
VALUES (@id, @organization_id, @connection_id, @app_uuid, @canonical_destination, @project_id, @environment_name,
  @environment_tier, @audience, @audience_digest, @approval_id, @created_by, @created_at, @expires_at);

-- name: ImportAllowance :one
-- One import allowance of the Organization, in whatever state.
SELECT id, organization_id, connection_id, app_uuid, canonical_destination, project_id, environment_name, environment_tier,
  audience, audience_digest, approval_id, created_by, created_at, expires_at, consumed_by_move, consumed_at, revoked_at, revoked_by
FROM sync_import_allowances WHERE organization_id = @organization_id AND id = @id;

-- name: ProjectImportAllowances :many
-- A Project's import allowances, newest first.
SELECT id, organization_id, connection_id, app_uuid, canonical_destination, project_id, environment_name, environment_tier,
  audience, audience_digest, approval_id, created_by, created_at, expires_at, consumed_by_move, consumed_at, revoked_at, revoked_by
FROM sync_import_allowances WHERE organization_id = @organization_id AND project_id = @project_id
ORDER BY created_at DESC, id DESC;

-- name: ConnectionImportAllowances :many
-- A Connection's import allowances, newest first.
SELECT id, organization_id, connection_id, app_uuid, canonical_destination, project_id, environment_name, environment_tier,
  audience, audience_digest, approval_id, created_by, created_at, expires_at, consumed_by_move, consumed_at, revoked_at, revoked_by
FROM sync_import_allowances WHERE organization_id = @organization_id AND connection_id = @connection_id
ORDER BY created_at DESC, id DESC;

-- name: RevokeImportAllowance :execrows
-- An admin revokes an allowance nobody used yet.
UPDATE sync_import_allowances SET revoked_at = @now, revoked_by = @revoked_by
WHERE organization_id = @organization_id AND project_id = @project_id AND id = @id
  AND revoked_at IS NULL AND consumed_by_move IS NULL;

-- name: ConsumeImportAllowance :execrows
-- The conditional consume: one move uses the allowance, only while it is
-- unrevoked, unexpired, unconsumed and the move's Project's.
UPDATE sync_import_allowances SET consumed_by_move = @move_id, consumed_at = @now
WHERE organization_id = @organization_id AND project_id = @project_id AND id = @id
  AND consumed_by_move IS NULL AND revoked_at IS NULL AND expires_at > @now;

-- name: ImportAudienceCandidates :many
-- Who could hold access to a new environment of the Organization: its
-- people with a live membership (their role), and its machine identities.
-- Disabled or suspended identities hold none now; enabling one again
-- widens the audience.
SELECT i.id, i.kind, i.name, m.role FROM identities i
JOIN org_memberships m ON m.identity_id = i.id AND m.organization_id = @organization_id AND m.removed_at IS NULL
WHERE i.kind = 'human' AND i.disabled = 0
UNION ALL
SELECT i.id, i.kind, i.name, '' AS role FROM identities i
WHERE i.organization_id = @organization_id AND i.kind <> 'human' AND i.disabled = 0 AND i.suspended_by_deletion IS NULL
ORDER BY 1;

-- name: AdoptedMoveRecord :one
-- What an adopted move's Undo works from: its binding (the Target it
-- created, as it created it) and the value version it wrote for each item.
SELECT binding, imported_versions FROM sync_moves
WHERE organization_id = @organization_id AND id = @id AND state IN ('adopted', 'undone');

-- name: MovedTarget :one
-- A move's Target, revoked or not: what Undo compares and revokes.
SELECT id, organization_id, environment_id, connection_id, destination, canonical_destination, mapping, remove_orphans,
  redeploy, revoked_at
FROM sync_targets WHERE organization_id = @organization_id AND id = @id;

-- name: UndoMove :execrows
-- Undo's last step: the adopted move, at the version Undo started from,
-- becomes undone at a new version.
UPDATE sync_moves SET state = 'undone', version = version + 1
WHERE id = @id AND state = 'adopted' AND version = @version;

-- name: DiscardMove :execrows
-- A move discarded before its handover (staged or invalidated): at a new
-- version, its staged values no longer kept.
UPDATE sync_moves SET state = 'discarded', version = version + 1, invalid_reason = NULL, staged_ciphertext = NULL
WHERE id = @id AND state IN ('staged', 'invalidated') AND version = @version;

-- name: ImportedValue :one
-- An imported item's live value in the move's environment, if any: its
-- current version.
SELECT current_version_id FROM env_values
WHERE environment_id = @environment_id AND item_name = @item_name AND deleted_at IS NULL;

-- name: DeleteImportedValue :execrows
-- Undo of one imported item: deleted only while its current version is
-- still the one the move wrote.
UPDATE env_values SET deleted_at = @deleted_at, current_version_id = NULL,
  retiring_version_id = NULL, rotation_deadline = NULL, rotation_started_at = NULL
WHERE environment_id = @environment_id AND item_name = @item_name AND deleted_at IS NULL
  AND current_version_id = @version_id AND retiring_version_id IS NULL;

-- name: EnvironmentHoldings :many
-- What an environment holds: every value row that is live or still points
-- at a version (seeds of one-time codes included), with that version.
SELECT item_name, current_version_id, retiring_version_id FROM env_values
WHERE environment_id = @environment_id AND (deleted_at IS NULL OR current_version_id IS NOT NULL)
ORDER BY item_name;

-- name: EnvironmentTargetsAny :many
-- Every Target of an environment, revoked or not.
SELECT id, revoked_at FROM sync_targets WHERE environment_id = @environment_id ORDER BY id;

-- name: OtherLiveTargetsReaching :many
-- Undo of one imported item: every live Target other than the move's of
-- the move's environment or of an environment derived from it (at any
-- depth), paused and disabled ones included: its current mapping, whether
-- its ledger holds any row (the ledger keeps destination names only, so a
-- row cannot be tied to the source name it was written from), and whether
-- a run holds its lease (a leased run acts on the configuration it read
-- at its lease, which a later change of the mapping does not fence; a
-- lease is released at the run's end, and a pause or revocation clears
-- it).
WITH RECURSIVE reach(id) AS (
  SELECT CAST(@environment_id AS TEXT)
  UNION
  SELECT e.id FROM environments e JOIN reach r ON e.parent_environment_id = r.id WHERE e.deleted_at IS NULL
)
SELECT t.id, t.mapping,
  EXISTS (SELECT 1 FROM sync_ledger l WHERE l.target_id = t.id) AS has_ledger,
  t.lease_expires_at IS NOT NULL AS leased
FROM sync_targets t
WHERE t.revoked_at IS NULL AND t.id <> @target_id AND t.environment_id IN (SELECT id FROM reach)
ORDER BY t.id;

-- name: EnvironmentBindings :one
-- What removing an environment would revoke or forget beyond its values
-- and Targets: its unrevoked capabilities, its values' OAuth connections
-- and its pending entry links.
SELECT
  (SELECT count(*) FROM capabilities c WHERE c.environment_id = @environment_id AND c.revoked_at IS NULL) AS capabilities,
  (SELECT count(*) FROM oauth_connections o JOIN env_values v ON v.id = o.value_id WHERE v.environment_id = @environment_id) AS oauth_connections,
  (SELECT count(*) FROM entry_links l WHERE l.environment_id = @environment_id AND l.status = 'pending') AS entry_links;

-- name: TargetPushAttempts :many
-- A Target's push attempts since a time, oldest first: each run's names
-- (destination name and version) and its generation.
SELECT metadata FROM audit_events
WHERE organization_id = @organization_id AND occurred_at >= @since AND event_type = 'sync.push_attempted'
  AND json_extract(resource, '$.targetId') = CAST(@target_id AS TEXT)
ORDER BY event_order;

-- name: TargetLedgerGenerations :many
-- A Target's ledger with each name's generation: never a fingerprint.
SELECT dest_name, state, generation FROM sync_ledger WHERE target_id = ? ORDER BY dest_name;

-- name: ExpiringMoves :many
-- The sweep: moves whose 30 days ended and that are not marked expired yet.
SELECT id, organization_id, project_id, connection_id, allowance_id, state, environment_id, target_id FROM sync_moves
WHERE expires_at <= @now AND state <> 'expired'
ORDER BY expires_at, id LIMIT @page_size;

-- name: ExpireMove :execrows
-- A move whose 30 days ended: expired at a new version, every sealed part
-- (the staged values, the safety record, the row fingerprints) dropped.
UPDATE sync_moves SET state = 'expired', version = version + 1, invalid_reason = NULL,
  staged_ciphertext = NULL, safety_ciphertext = NULL, row_fingerprints = NULL
WHERE id = @id AND expires_at <= @now AND state <> 'expired';

-- name: RemovableMoves :many
-- The sweep: moves to remove, an expired one or one whose Project or (once
-- handed over) environment was deleted.
SELECT m.id FROM sync_moves m
WHERE m.state = 'expired'
  OR EXISTS (SELECT 1 FROM projects p WHERE p.id = m.project_id AND p.deleted_at IS NOT NULL)
  OR EXISTS (SELECT 1 FROM environments e WHERE e.id = m.environment_id AND e.deleted_at IS NOT NULL)
ORDER BY m.id LIMIT @page_size;

-- name: DeleteAllowancesConsumedBy :exec
-- The allowance a removed move consumed goes with it.
DELETE FROM sync_import_allowances WHERE consumed_by_move = @move_id;

-- name: DeleteMove :exec
DELETE FROM sync_moves WHERE id = @id;

-- name: ExpiringAllowances :many
-- The sweep: allowances whose 30 days ended, or whose Project was deleted.
SELECT a.id, a.organization_id, a.connection_id, a.project_id, a.consumed_by_move, a.revoked_at, a.expires_at
FROM sync_import_allowances a
WHERE a.expires_at <= @now
  OR EXISTS (SELECT 1 FROM projects p WHERE p.id = a.project_id AND p.deleted_at IS NOT NULL)
ORDER BY a.expires_at, a.id LIMIT @page_size;

-- name: DeleteImportAllowance :exec
DELETE FROM sync_import_allowances WHERE id = @id;

-- Destination names (schema version 23).

-- name: RememberDestinationNames :exec
-- names is a JSON object: canonical destination to what the platform calls
-- it now.
INSERT INTO sync_destination_names (organization_id, canonical_destination, name, seen_at)
SELECT sqlc.arg(organization_id), n.key, n.value, sqlc.arg(now) FROM json_each(sqlc.arg(names)) n WHERE true
ON CONFLICT (organization_id, canonical_destination) DO UPDATE SET name = excluded.name, seen_at = excluded.seen_at;

-- name: ForgetDestinationNames :exec
DELETE FROM sync_destination_names
WHERE organization_id = sqlc.arg(organization_id) AND canonical_destination IN (SELECT value FROM json_each(sqlc.arg(destinations)));

-- name: DestinationNames :many
SELECT canonical_destination, name FROM sync_destination_names
WHERE organization_id = sqlc.arg(organization_id) AND canonical_destination IN (SELECT value FROM json_each(sqlc.arg(destinations)));
