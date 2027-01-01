-- Phone notifications (schema version 26).

-- name: PushKey :one
SELECT * FROM push_keys WHERE id = 1;

-- name: PutPushKey :exec
INSERT INTO push_keys (id, public_key, private_envelope, root_kek_version, created_at)
VALUES (1, sqlc.arg(public_key), sqlc.arg(private_envelope), sqlc.arg(root_kek_version), sqlc.arg(now))
ON CONFLICT (id) DO UPDATE SET public_key = excluded.public_key, private_envelope = excluded.private_envelope,
  root_kek_version = excluded.root_kek_version, created_at = excluded.created_at;

-- name: UpdatePushKeyWrapped :exec
UPDATE push_keys SET private_envelope = sqlc.arg(private_envelope), root_kek_version = sqlc.arg(root_kek_version) WHERE id = 1;

-- name: DeleteAllPushSubscriptions :execrows
DELETE FROM push_subscriptions;

-- name: PushSubscriptionsOf :many
SELECT * FROM push_subscriptions WHERE identity_id = ? ORDER BY created_at, id;

-- name: PushSubscriptionByEndpoint :one
SELECT * FROM push_subscriptions WHERE endpoint_hash = ?;

-- name: InsertPushSubscription :exec
INSERT INTO push_subscriptions (id, identity_id, auth_session_id, endpoint_hash, subscription_envelope, root_kek_version, name, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?);

-- name: MovePushSubscription :execrows
-- The browser signed in again: its subscription goes with the new session.
UPDATE push_subscriptions SET auth_session_id = sqlc.arg(auth_session_id)
WHERE endpoint_hash = sqlc.arg(endpoint_hash) AND identity_id = sqlc.arg(identity_id);

-- name: NamePushSubscription :exec
-- What the device says it is replaces the name made from its User-Agent, never
-- one its person chose.
UPDATE push_subscriptions SET name = sqlc.arg(name)
WHERE endpoint_hash = sqlc.arg(endpoint_hash) AND identity_id = sqlc.arg(identity_id)
  AND (name IS NULL OR name = sqlc.arg(label));

-- name: RenamePushSubscription :execrows
UPDATE push_subscriptions SET name = sqlc.arg(name) WHERE id = sqlc.arg(id) AND identity_id = sqlc.arg(identity_id);

-- name: RecordPushResult :exec
UPDATE push_subscriptions SET last_sent_at = sqlc.arg(now), last_result = sqlc.arg(result) WHERE id = sqlc.arg(id);

-- name: DeletePushSubscription :execrows
DELETE FROM push_subscriptions WHERE id = ? AND identity_id = ?;

-- name: DeletePushSubscriptionsOfSession :execrows
DELETE FROM push_subscriptions WHERE auth_session_id = ?;

-- name: DeletePushSubscriptionsOfOtherSessions :execrows
DELETE FROM push_subscriptions WHERE identity_id = sqlc.arg(identity_id) AND auth_session_id <> sqlc.arg(keep);

-- name: ListPushSubscriptionsForKEK :many
SELECT id, identity_id, subscription_envelope, root_kek_version FROM push_subscriptions ORDER BY id;

-- name: UpdatePushSubscriptionWrapped :exec
UPDATE push_subscriptions SET subscription_envelope = sqlc.arg(subscription_envelope), root_kek_version = sqlc.arg(root_kek_version)
WHERE id = sqlc.arg(id);
