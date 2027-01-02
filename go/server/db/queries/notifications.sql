-- Personal notification URLs (schema version 17).

-- name: NotificationURLOf :one
SELECT identity_id, url_envelope, root_kek_version, created_at, updated_at
FROM notification_urls WHERE identity_id = ?;

-- name: UpsertNotificationURL :exec
INSERT INTO notification_urls (identity_id, url_envelope, root_kek_version, created_at, updated_at)
VALUES (sqlc.arg(identity_id), sqlc.arg(url_envelope), sqlc.arg(root_kek_version), sqlc.arg(now), sqlc.arg(now))
ON CONFLICT (identity_id) DO UPDATE SET
  url_envelope = excluded.url_envelope, root_kek_version = excluded.root_kek_version,
  updated_at = excluded.updated_at;

-- name: DeleteNotificationURL :execrows
DELETE FROM notification_urls WHERE identity_id = ?;

-- name: ListNotificationURLsForKEK :many
SELECT identity_id, url_envelope, root_kek_version FROM notification_urls ORDER BY identity_id;

-- name: UpdateNotificationURLWrapped :exec
UPDATE notification_urls SET url_envelope = sqlc.arg(url_envelope), root_kek_version = sqlc.arg(root_kek_version)
WHERE identity_id = sqlc.arg(identity_id);

-- name: NotificationURLChallengeWindow :one
SELECT count(*) AS issued, CAST(coalesce(min(created_at), 0) AS INTEGER) AS oldest
FROM notification_url_challenges
WHERE identity_id = sqlc.arg(identity_id) AND created_at > sqlc.arg(since);

-- name: PruneNotificationURLChallenges :exec
DELETE FROM notification_url_challenges
WHERE identity_id = sqlc.arg(identity_id) AND created_at <= sqlc.arg(before);

-- name: SupersedeNotificationURLChallenges :exec
UPDATE notification_url_challenges SET consumed_at = sqlc.arg(now)
WHERE identity_id = sqlc.arg(identity_id) AND auth_session_id = sqlc.arg(auth_session_id) AND consumed_at IS NULL;

-- name: InsertNotificationURLChallenge :exec
INSERT INTO notification_url_challenges (id, identity_id, auth_session_id, url_hash, challenge, created_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: BoundNotificationURLChallenge :one
SELECT id, url_hash FROM notification_url_challenges
WHERE challenge = ? AND identity_id = ? AND auth_session_id = ?;

-- name: ConsumeNotificationURLChallenge :execrows
UPDATE notification_url_challenges SET consumed_at = sqlc.arg(now)
WHERE id = sqlc.arg(id) AND consumed_at IS NULL AND expires_at > sqlc.arg(now);
