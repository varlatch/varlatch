-- The installation row, its Root KEK canary (ADR-0011, ADR-0019), and its
-- Root KEK versions (ADR-0066 Decision 1a).

-- name: GetInstallation :one
SELECT id, kek_canary, bootstrapped_at, root_kek_version, key_rotation_state FROM installation LIMIT 1;

-- name: CreateInstallation :exec
INSERT INTO installation (id, kek_canary) VALUES (?, ?);

-- name: InsertRootKEKVersion :exec
INSERT INTO root_kek_versions (version, canary, state, created_at, activated_at, retired_at)
VALUES (?, ?, ?, ?, ?, ?);

-- name: ListRootKEKVersions :many
SELECT version, canary, state, created_at, activated_at, retired_at
FROM root_kek_versions
ORDER BY version;

-- name: GetInFlightRootKEKVersion :one
SELECT version, canary, state, created_at, activated_at, retired_at
FROM root_kek_versions
WHERE state IN ('pending', 'aborting')
LIMIT 1;

-- name: UpdateRootKEKVersionState :execrows
UPDATE root_kek_versions
SET state = sqlc.arg(state), activated_at = sqlc.arg(activated_at), retired_at = sqlc.arg(retired_at)
WHERE version = sqlc.arg(version);

-- name: DeleteInFlightRootKEKVersion :execrows
DELETE FROM root_kek_versions
WHERE version = sqlc.arg(version) AND state IN ('pending', 'aborting');

-- name: UpdateInstallationRotationState :exec
UPDATE installation SET key_rotation_state = ?;

-- name: SwitchInstallationRootKEK :exec
UPDATE installation SET kek_canary = ?, root_kek_version = ?, key_rotation_state = 'idle';

-- name: ListOrganizationsForKEK :many
SELECT id, wrapped_org_kek, root_kek_version, org_kek_destroyed_at
FROM organizations
ORDER BY id;

-- name: UpdateOrganizationKEK :execrows
UPDATE organizations
SET wrapped_org_kek = sqlc.arg(wrapped_org_kek), root_kek_version = sqlc.arg(root_kek_version)
WHERE id = sqlc.arg(id) AND root_kek_version = sqlc.arg(expected_version) AND wrapped_org_kek IS NOT NULL;

-- name: UpdateDestroyedOrganizationKEKVersion :execrows
UPDATE organizations
SET root_kek_version = sqlc.arg(root_kek_version)
WHERE id = sqlc.arg(id) AND root_kek_version = sqlc.arg(expected_version) AND wrapped_org_kek IS NULL;

-- name: RelabelOrganizationKEKVersion :execrows
UPDATE organizations
SET root_kek_version = sqlc.arg(root_kek_version)
WHERE id = sqlc.arg(id) AND root_kek_version = sqlc.arg(expected_version);

-- name: ListSigningKeysForKEK :many
SELECT id, private_key_wrapped
FROM signing_keys
ORDER BY id;

-- name: UpdateSigningKeyWrapped :exec
UPDATE signing_keys
SET private_key_wrapped = ?
WHERE id = ?;

-- name: ListDrainingAuditExportsForKEK :many
SELECT id, organization_id, credential_envelope
FROM audit_exports
WHERE state = 'draining' AND credential_envelope IS NOT NULL
ORDER BY id;

-- name: UpdateAuditExportCredential :exec
UPDATE audit_exports
SET credential_envelope = ?
WHERE id = ?;
