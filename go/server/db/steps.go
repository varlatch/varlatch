// SPDX-License-Identifier: AGPL-3.0-or-later

package db

// releaseSteps are the schema upgrades of the released schema versions, in
// order: releaseSteps[i] upgrades version i+1 to i+2 (version.go). The
// g6fixture build adds its synthetic step after them.
var releaseSteps = []Step{
	// 2: the certificate issuance count (step 6 decision 16). A new table
	// only, so rollback-safe: schema 1's varlatchd may open the database
	// and never reads the table.
	{To: 2, CompatibleFrom: 1, SQL: `
CREATE TABLE certificate_issuances (
  id INTEGER NOT NULL PRIMARY KEY,
  name TEXT NOT NULL CONSTRAINT certificate_issuances_name_check CHECK (length(name) BETWEEN 1 AND 253 AND name = lower(name)),
  started_at INTEGER NOT NULL,
  outcome TEXT NOT NULL DEFAULT 'started' CONSTRAINT certificate_issuances_outcome_check CHECK (outcome IN ('started', 'issued', 'refused')),
  ended_at INTEGER
) STRICT;
CREATE INDEX certificate_issuances_name_started ON certificate_issuances (name, started_at);
`},
	// 3: three partial indexes for the repair of Capabilities earlier
	// retirements left live (capabilities.RevokeOfRetired): on audit_events,
	// an identity's lifecycle events and a Capability's issuance, each by
	// Organization; on capabilities, the unrevoked ones by Organization and
	// id, the repair's batch cursor. Indexes only, so rollback-safe: schema
	// 1's and 2's varlatchd may open the database, and their writes keep the
	// indexes.
	{To: 3, CompatibleFrom: 1, SQL: `
CREATE INDEX audit_events_identity_lifecycle_idx ON audit_events (organization_id, json_extract(resource, '$.identityId'), event_order)
  WHERE event_type IN ('identity.retired', 'identity.reactivated');
CREATE INDEX audit_events_capability_issued_idx ON audit_events (organization_id, json_extract(resource, '$.capabilityId'), event_order)
  WHERE event_type = 'capability.issued';
CREATE INDEX capabilities_live_idx ON capabilities (organization_id, id) WHERE revoked_at IS NULL;
`},
	// 4: exercise-only credentials and tokens exchanged once (ADR-0060). New
	// tables only, so rollback-safe: an older varlatchd never reads them.
	// What they limit fails closed there: it matches neither an
	// exercise-only credential's token_hash, nor a delegated or single-use
	// Capability's secret_hash, nor a limited binding's claims.
	{To: 4, CompatibleFrom: 1, SQL: `
CREATE TABLE exercise_credentials (
  credential_id TEXT NOT NULL PRIMARY KEY REFERENCES credentials (id),
  oidc_binding_id TEXT NOT NULL REFERENCES oidc_bindings (id),
  run_id TEXT CONSTRAINT exercise_credentials_run_id_check CHECK (length(run_id) BETWEEN 1 AND 200)
) STRICT;
CREATE TABLE oidc_token_uses (
  token_key TEXT NOT NULL PRIMARY KEY CONSTRAINT oidc_token_uses_token_key_check CHECK (length(token_key) = 64 AND token_key NOT GLOB '*[^0-9a-f]*'),
  used_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX oidc_token_uses_expires ON oidc_token_uses (expires_at);
`},
	// 5: one-time codes given (ADR-0061). A new table only, so rollback-safe:
	// an older varlatchd never reads it, and a seed's row in env_values is
	// one it reads as deleted.
	{To: 5, CompatibleFrom: 1, SQL: `
CREATE TABLE one_time_codes_given (
  version_id TEXT NOT NULL PRIMARY KEY REFERENCES value_versions (id),
  step INTEGER NOT NULL
) STRICT;
`},
	// 65: OAuth connections' tokens, and authorizations in progress
	// (ADR-0062). New tables only, so rollback-safe: an older varlatchd never
	// reads them, and a connection's row in env_values is one it reads as
	// deleted.
	{To: 6, CompatibleFrom: 1, SQL: `
CREATE TABLE oauth_connections (
  value_id TEXT NOT NULL PRIMARY KEY REFERENCES env_values (id),
  version_id TEXT NOT NULL REFERENCES value_versions (id),
  status TEXT NOT NULL CONSTRAINT oauth_connections_status_check CHECK (status IN ('not_connected', 'connected', 'failing', 'needs_reconnect', 'revoked')),
  reason TEXT,
  paused_at INTEGER,
  generation INTEGER NOT NULL DEFAULT 0,
  access_token TEXT CHECK (json_valid(access_token)),
  access_expires_at INTEGER,
  access_lifetime INTEGER,
  refresh_token TEXT CHECK (json_valid(refresh_token)),
  refresh_expires_at INTEGER,
  keepalive_at INTEGER,
  granted_scopes TEXT,
  account TEXT NOT NULL DEFAULT '',
  account_label TEXT NOT NULL DEFAULT '',
  connected_by TEXT REFERENCES identities (id),
  connected_at INTEGER,
  refreshed_at INTEGER,
  failures INTEGER NOT NULL DEFAULT 0,
  retry_at INTEGER,
  claim_id TEXT,
  claim_until INTEGER,
  unanswered INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX oauth_connections_keepalive ON oauth_connections (keepalive_at) WHERE keepalive_at IS NOT NULL;
CREATE TABLE oauth_authorizations (
  state_hash TEXT NOT NULL PRIMARY KEY CONSTRAINT oauth_authorizations_state_hash_check CHECK (length(state_hash) = 64 AND state_hash NOT GLOB '*[^0-9a-f]*'),
  organization_id TEXT NOT NULL REFERENCES organizations (id),
  value_id TEXT NOT NULL REFERENCES env_values (id),
  version_id TEXT NOT NULL REFERENCES value_versions (id),
  identity_id TEXT NOT NULL REFERENCES identities (id),
  auth_session_id TEXT NOT NULL,
  nonce_hash TEXT NOT NULL,
  verifier TEXT NOT NULL CHECK (json_valid(verifier)),
  redirect_uri TEXT NOT NULL,
  account_change INTEGER NOT NULL CONSTRAINT oauth_authorizations_account_change_check CHECK (account_change IN (0, 1)),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX oauth_authorizations_expires ON oauth_authorizations (expires_at);
`},
	// 76: entry links (ADR-0063). A new table only, so rollback-safe: an older
	// varlatchd never reads it. A link is no more than its row: there, nobody
	// can enter a value with one.
	{To: 7, CompatibleFrom: 1, SQL: `
CREATE TABLE entry_links (
  id TEXT NOT NULL PRIMARY KEY,
  token_hash TEXT NOT NULL CONSTRAINT entry_links_token_hash_unique UNIQUE CONSTRAINT entry_links_token_hash_check CHECK (length(token_hash) = 64 AND token_hash NOT GLOB '*[^0-9a-f]*'),
  organization_id TEXT NOT NULL REFERENCES organizations (id),
  project_id TEXT NOT NULL REFERENCES projects (id),
  environment_id TEXT NOT NULL REFERENCES environments (id),
  item_name TEXT NOT NULL,
  accepts TEXT NOT NULL CONSTRAINT entry_links_accepts_check CHECK (accepts IN ('value', 'otpauth')),
  replaces INTEGER NOT NULL CONSTRAINT entry_links_replaces_check CHECK (replaces IN (0, 1)),
  bound_version_id TEXT,
  restricted_to TEXT NOT NULL CONSTRAINT entry_links_restricted_to_check CHECK (restricted_to IN ('anyone', 'member', 'identity')),
  identity_id TEXT REFERENCES identities (id),
  description TEXT,
  requested_by TEXT NOT NULL REFERENCES identities (id),
  credential_id TEXT NOT NULL REFERENCES credentials (id),
  status TEXT NOT NULL DEFAULT 'pending' CONSTRAINT entry_links_status_check CHECK (status IN ('pending', 'entered', 'cancelled')),
  reason TEXT,
  refusals INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  ended_at INTEGER,
  CONSTRAINT entry_links_identity_check CHECK ((restricted_to = 'identity') = (identity_id IS NOT NULL)),
  CONSTRAINT entry_links_bound_check CHECK (replaces = 1 OR bound_version_id IS NULL),
  CONSTRAINT entry_links_ended_check CHECK ((status = 'pending') = (ended_at IS NULL))
) STRICT;
CREATE INDEX entry_links_environment ON entry_links (environment_id, created_at);
CREATE INDEX entry_links_requested_by ON entry_links (requested_by, created_at);
CREATE INDEX entry_links_expires ON entry_links (expires_at);
`},
	// 8: an Installation Admin's step-up approval for an upgrade the web
	// app asks the host for (ADR-0065 phase 2): approval_intents' operation
	// CHECK gains installation.upgrade. SQLite cannot change a CHECK in
	// place, so both approval tables are made again with their rows and
	// indexes, the old ones set aside first (renamed, then dropped once
	// copied, the challenges before their intents), so no row is deleted by
	// a cascade and the new tables' text is schema.sql's. Rollback-safe: an
	// older varlatchd reads and writes the same columns, and an intent of the
	// new operation is one it shows, and never consumes (no operation of its
	// own matches it).
	{To: 8, CompatibleFrom: 1, SQL: `
ALTER TABLE approval_intent_challenges RENAME TO approval_intent_challenges_v7;
ALTER TABLE approval_intents RENAME TO approval_intents_v7;
CREATE TABLE approval_intents (
  id TEXT NOT NULL PRIMARY KEY,
  credential_id TEXT NOT NULL REFERENCES credentials (id),
  identity_id TEXT NOT NULL REFERENCES identities (id),
  auth_session_id TEXT CONSTRAINT approval_intents_auth_session_id_check
    CHECK (auth_session_id IS NULL OR length(auth_session_id) BETWEEN 1 AND 200),
  organization_id TEXT REFERENCES organizations (id),
  operation TEXT NOT NULL CONSTRAINT approval_intents_operation_check CHECK (operation IN (
    'security_control.change', 'passkey.remove', 'organization.unfreeze',
    'requirement.update', 'requirement.revoke',
    'identity.create', 'credential.issue', 'identity.reactivate',
    'oidc_binding.create', 'oidc_binding.delete',
    'grant.create', 'grant.replace', 'grant.revoke',
    'role.create', 'role.update', 'role.delete',
    'group.create', 'group.update', 'group.delete', 'group.member_add', 'group.member_remove',
    'team.create', 'team.update', 'team.delete', 'team.member_add', 'team.member_remove',
    'team.project_add', 'team.project_remove',
    'member.invite_admin', 'member.promote', 'member.demote', 'member.remove',
    'webhook.create', 'webhook.update', 'webhook.delete',
    'connection.create', 'connection.replace_credential', 'connection.delete',
    'github_app.register', 'github_app.import', 'github_app.replace_key', 'github_app.remove',
    'project.delete', 'organization.delete', 'secret.export',
    'audit_export.change', 'audit_export.remove', 'installation.upgrade')),
  target TEXT NOT NULL CONSTRAINT approval_intents_target_check CHECK (json_valid(target) AND json_type(target) = 'object'),
  body_hash TEXT NOT NULL,
  query_hash TEXT NOT NULL,
  expected_version INTEGER CONSTRAINT int4_expected_version CHECK (expected_version BETWEEN -2147483648 AND 2147483647),
  summary TEXT NOT NULL CHECK (json_valid(summary)),
  origin TEXT NOT NULL CONSTRAINT approval_intents_origin_check CHECK (origin IN ('dashboard', 'cli')),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  approved_at INTEGER,
  approved_with_passkey_id TEXT,
  approval_user_verified INTEGER CHECK (approval_user_verified IN (0, 1)),
  consumed_at INTEGER,
  closed_at INTEGER,
  close_reason TEXT CONSTRAINT approval_intents_close_reason_check
    CHECK (close_reason IN ('cancelled', 'reset', 'organization-deleted', 'frozen')),
  poll_interval INTEGER NOT NULL CONSTRAINT approval_intents_poll_interval_check CHECK (poll_interval > 0) CONSTRAINT int4_poll_interval CHECK (poll_interval <= 2147483647),
  last_polled_at INTEGER,
  CONSTRAINT approval_intents_check CHECK (expires_at > created_at),
  CONSTRAINT approval_intents_check1 CHECK ((origin = 'dashboard') = (auth_session_id IS NOT NULL)),
  CONSTRAINT approval_intents_check2 CHECK ((approved_at IS NULL) = (approved_with_passkey_id IS NULL)),
  CONSTRAINT approval_intents_check3 CHECK ((approved_at IS NULL) = (approval_user_verified IS NULL)),
  CONSTRAINT approval_intents_check4 CHECK (consumed_at IS NULL OR approved_at IS NOT NULL),
  CONSTRAINT approval_intents_check5 CHECK ((closed_at IS NULL) = (close_reason IS NULL)),
  CONSTRAINT approval_intents_check6 CHECK (consumed_at IS NULL OR closed_at IS NULL),
  CONSTRAINT approval_intents_check7 CHECK (operation <> 'passkey.remove' OR organization_id IS NULL),
  CONSTRAINT approval_intents_check8 CHECK (operation <> 'security_control.change' OR organization_id IS NOT NULL),
  CONSTRAINT approval_intents_unfreeze_organization CHECK (operation <> 'organization.unfreeze' OR organization_id IS NOT NULL),
  CONSTRAINT approval_intents_requirement_organization
    CHECK (operation NOT IN ('requirement.update', 'requirement.revoke') OR organization_id IS NOT NULL),
  CONSTRAINT approval_intents_admin_step_up_organization CHECK (operation NOT IN (
    'identity.create', 'credential.issue', 'identity.reactivate',
    'oidc_binding.create', 'oidc_binding.delete',
    'grant.create', 'grant.replace', 'grant.revoke',
    'role.create', 'role.update', 'role.delete',
    'group.create', 'group.update', 'group.delete', 'group.member_add', 'group.member_remove',
    'team.create', 'team.update', 'team.delete', 'team.member_add', 'team.member_remove',
    'team.project_add', 'team.project_remove',
    'member.invite_admin', 'member.promote', 'member.demote', 'member.remove',
    'webhook.create', 'webhook.update', 'webhook.delete',
    'connection.create', 'connection.replace_credential', 'connection.delete',
    'github_app.register', 'github_app.import', 'github_app.replace_key', 'github_app.remove',
    'project.delete', 'organization.delete', 'secret.export') OR organization_id IS NOT NULL),
  CONSTRAINT approval_intents_audit_export_organization
    CHECK (operation NOT IN ('audit_export.change', 'audit_export.remove') OR organization_id IS NOT NULL)
) STRICT;
CREATE TABLE approval_intent_challenges (
  id TEXT NOT NULL PRIMARY KEY,
  intent_id TEXT NOT NULL REFERENCES approval_intents (id) ON DELETE CASCADE,
  identity_id TEXT NOT NULL REFERENCES identities (id),
  auth_session_id TEXT NOT NULL
    CONSTRAINT approval_intent_challenges_auth_session_id_check CHECK (length(auth_session_id) BETWEEN 1 AND 200),
  challenge TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  CONSTRAINT approval_intent_challenges_check CHECK (expires_at > created_at)
) STRICT;
INSERT INTO approval_intents SELECT * FROM approval_intents_v7;
INSERT INTO approval_intent_challenges SELECT * FROM approval_intent_challenges_v7;
DROP TABLE approval_intent_challenges_v7;
DROP TABLE approval_intents_v7;
CREATE INDEX approval_intents_open_by_credential ON approval_intents (credential_id)
  WHERE consumed_at IS NULL AND closed_at IS NULL;
CREATE INDEX approval_intents_open_by_organization ON approval_intents (organization_id)
  WHERE consumed_at IS NULL AND closed_at IS NULL;
CREATE INDEX approval_intents_identity_created ON approval_intents (identity_id, created_at);
CREATE INDEX approval_intents_expires ON approval_intents (expires_at);
CREATE INDEX approval_intent_challenges_identity ON approval_intent_challenges (identity_id, created_at);
CREATE INDEX approval_intent_challenges_intent ON approval_intent_challenges (intent_id);
`},
	// 9: webhook URLs under the Organization KEK. A new nullable column only,
	// so rollback-safe: an older varlatchd never reads it, and url, which it
	// reads and writes, stays filled. A URL it changes leaves an envelope of
	// the old one: this release reads url then (webhooks.URLOf), and seals
	// it again when it starts (webhooks.SealURLs).
	{To: 9, CompatibleFrom: 1, SQL: `
ALTER TABLE webhooks ADD COLUMN url_envelope TEXT CHECK (json_valid(url_envelope));
`},
	// 10: Root KEK versions (ADR-0066 Decision 1a). One new table and a
	// partial unique index on it, seeded with the installation's active
	// version and canary: purely additive, so rollback-safe. An older
	// varlatchd never reads the table, and a finished rotation's active
	// canary stays in installation.kek_canary.
	{To: 10, CompatibleFrom: 1, SQL: `
CREATE TABLE root_kek_versions (
  version INTEGER NOT NULL PRIMARY KEY
    CONSTRAINT root_kek_versions_version_check CHECK (version > 0)
    CONSTRAINT int4_version CHECK (version <= 2147483647),
  canary TEXT NOT NULL CHECK (json_valid(canary)),
  state TEXT NOT NULL
    CONSTRAINT root_kek_versions_state_check CHECK (state IN ('pending', 'aborting', 'active', 'retired')),
  created_at INTEGER NOT NULL DEFAULT (CAST(round(unixepoch('subsec') * 1000) AS INTEGER) * 1000),
  activated_at INTEGER,
  retired_at INTEGER,
  CONSTRAINT root_kek_versions_activated_check CHECK ((state IN ('active', 'retired')) = (activated_at IS NOT NULL)),
  CONSTRAINT root_kek_versions_retired_check CHECK ((state = 'retired') = (retired_at IS NOT NULL))
) STRICT;
CREATE UNIQUE INDEX root_kek_versions_one_in_flight ON root_kek_versions (1) WHERE state IN ('pending', 'aborting');
INSERT INTO root_kek_versions (version, canary, state, created_at, activated_at)
SELECT root_kek_version, kek_canary, 'active', created_at, created_at FROM installation;
`},
	// 11: the viewer Organization role (ADR-0068). The four role CHECKs
	// (org_memberships, membership_removals, removal_authority and
	// setup_grants' invite_role) accept 'viewer'. SQLite cannot change a
	// CHECK in place, so the tables are made again with their rows and
	// indexes: the old ones are set aside first (renamed, children before
	// their parents, so every foreign key follows its table), the new ones
	// made with schema.sql's text and filled parents first, then the old
	// ones dropped children first, so no foreign key is left dangling and
	// no row is lost. Not rollback-safe (CompatibleFrom 11): an older
	// varlatchd does not know the role, and its role change would treat
	// viewer to member as a demotion during an incident freeze.
	{To: 11, CompatibleFrom: 11, SQL: `
ALTER TABLE removal_conditions RENAME TO removal_conditions_v10;
ALTER TABLE removal_requirements RENAME TO removal_requirements_v10;
ALTER TABLE removal_authority RENAME TO removal_authority_v10;
ALTER TABLE membership_removals RENAME TO membership_removals_v10;
ALTER TABLE org_memberships RENAME TO org_memberships_v10;
ALTER TABLE setup_grants RENAME TO setup_grants_v10;
CREATE TABLE setup_grants (
  id TEXT NOT NULL PRIMARY KEY,
  kind TEXT NOT NULL
    CONSTRAINT setup_grants_kind_check CHECK (kind IN ('bootstrap', 'recover', 'invite', 'reenroll')),
  subject_identity_id TEXT REFERENCES identities (id),
  token_hash TEXT NOT NULL UNIQUE,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  created_at INTEGER NOT NULL DEFAULT (CAST(round(unixepoch('subsec') * 1000) AS INTEGER) * 1000),
  invite_organization_id TEXT REFERENCES organizations (id),
  invite_role TEXT CONSTRAINT setup_grants_invite_role_check CHECK (invite_role IN ('admin', 'member', 'viewer')),
  invite_name TEXT,
  revoked_at INTEGER,
  created_by TEXT REFERENCES identities (id),
  CONSTRAINT invite_fields CHECK (
    (kind = 'invite' AND invite_organization_id IS NOT NULL AND invite_role IS NOT NULL)
    OR (kind <> 'invite' AND invite_organization_id IS NULL AND invite_role IS NULL)),
  CONSTRAINT reenroll_subject CHECK (kind <> 'reenroll' OR subject_identity_id IS NOT NULL),
  CONSTRAINT setup_grants_single_terminal_state CHECK (revoked_at IS NULL OR consumed_at IS NULL)
) STRICT;
CREATE TABLE org_memberships (
  organization_id TEXT NOT NULL REFERENCES organizations (id),
  identity_id TEXT NOT NULL REFERENCES identities (id),
  role TEXT NOT NULL CONSTRAINT org_memberships_role_check CHECK (role IN ('admin', 'member', 'viewer')),
  created_at INTEGER NOT NULL DEFAULT (CAST(round(unixepoch('subsec') * 1000) AS INTEGER) * 1000),
  removed_at INTEGER,
  version INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (organization_id, identity_id)
) STRICT;
CREATE TABLE membership_removals (
  id TEXT NOT NULL PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations (id),
  identity_id TEXT NOT NULL REFERENCES identities (id),
  role TEXT NOT NULL CONSTRAINT membership_removals_role_check CHECK (role IN ('admin', 'member', 'viewer')),
  actor_identity_id TEXT NOT NULL REFERENCES identities (id),
  removed_at INTEGER NOT NULL DEFAULT (CAST(round(unixepoch('subsec') * 1000) AS INTEGER) * 1000),
  UNIQUE (organization_id, identity_id)
) STRICT;
CREATE TABLE removal_authority (
  removal_id TEXT NOT NULL REFERENCES membership_removals (id),
  environment_id TEXT NOT NULL REFERENCES environments (id),
  action TEXT NOT NULL CONSTRAINT removal_authority_action_check
    CHECK (action IN ('config.metadata.read', 'config.value.read', 'secret.reveal', 'secret.use')),
  source TEXT NOT NULL,
  role TEXT CONSTRAINT removal_authority_role_check CHECK (role IN ('admin', 'member', 'viewer')),
  grant_id TEXT,
  via_group_id TEXT,
  role_id TEXT,
  PRIMARY KEY (removal_id, environment_id, action, source)
) STRICT;
CREATE TABLE removal_requirements (
  removal_id TEXT NOT NULL REFERENCES membership_removals (id),
  requirement_id TEXT NOT NULL,
  requirement_version INTEGER CONSTRAINT int4_requirement_version CHECK (requirement_version BETWEEN -2147483648 AND 2147483647),
  target TEXT NOT NULL CHECK (json_valid(target)),
  selector TEXT NOT NULL CHECK (json_valid(selector)),
  PRIMARY KEY (removal_id, requirement_id)
) STRICT;
CREATE TABLE removal_conditions (
  removal_id TEXT NOT NULL REFERENCES membership_removals (id),
  environment_id TEXT NOT NULL REFERENCES environments (id),
  requirement_id TEXT NOT NULL,
  PRIMARY KEY (removal_id, environment_id, requirement_id),
  FOREIGN KEY (removal_id, requirement_id) REFERENCES removal_requirements (removal_id, requirement_id)
) STRICT;
INSERT INTO setup_grants (id, kind, subject_identity_id, token_hash, expires_at, consumed_at, created_at, invite_organization_id, invite_role, invite_name, revoked_at, created_by)
  SELECT id, kind, subject_identity_id, token_hash, expires_at, consumed_at, created_at, invite_organization_id, invite_role, invite_name, revoked_at, created_by FROM setup_grants_v10;
INSERT INTO org_memberships (organization_id, identity_id, role, created_at, removed_at, version)
  SELECT organization_id, identity_id, role, created_at, removed_at, version FROM org_memberships_v10;
INSERT INTO membership_removals (id, organization_id, identity_id, role, actor_identity_id, removed_at)
  SELECT id, organization_id, identity_id, role, actor_identity_id, removed_at FROM membership_removals_v10;
INSERT INTO removal_authority (removal_id, environment_id, action, source, role, grant_id, via_group_id, role_id)
  SELECT removal_id, environment_id, action, source, role, grant_id, via_group_id, role_id FROM removal_authority_v10;
INSERT INTO removal_requirements (removal_id, requirement_id, requirement_version, target, selector)
  SELECT removal_id, requirement_id, requirement_version, target, selector FROM removal_requirements_v10;
INSERT INTO removal_conditions (removal_id, environment_id, requirement_id)
  SELECT removal_id, environment_id, requirement_id FROM removal_conditions_v10;
DROP TABLE removal_conditions_v10;
DROP TABLE removal_requirements_v10;
DROP TABLE removal_authority_v10;
DROP TABLE membership_removals_v10;
DROP TABLE org_memberships_v10;
DROP TABLE setup_grants_v10;
CREATE INDEX setup_grants_invite_org_idx
  ON setup_grants (invite_organization_id, created_at DESC, id DESC) WHERE kind = 'invite';
CREATE INDEX org_memberships_live_identity ON org_memberships (identity_id) WHERE removed_at IS NULL;
`},
	// 12: invitation groups (an invitation names groups and teams the
	// invitee joins on acceptance). One new table: purely additive, so
	// rollback-safe (CompatibleFrom stays 11, schema 11's own). An older
	// varlatchd never reads it and accepts such an invitation without its
	// groups.
	{To: 12, CompatibleFrom: 11, SQL: `
CREATE TABLE invitation_groups (
  invitation_id TEXT NOT NULL REFERENCES setup_grants (id),
  group_id TEXT NOT NULL REFERENCES groups (id),
  outcome TEXT CONSTRAINT invitation_groups_outcome_check CHECK (outcome IN ('joined', 'skipped')),
  skip_reason TEXT CONSTRAINT invitation_groups_skip_reason_check
    CHECK (skip_reason IN ('group-deleted', 'inviter-not-authorized', 'approval-required')),
  CONSTRAINT invitation_groups_skipped_check CHECK ((coalesce(outcome, '') = 'skipped') = (skip_reason IS NOT NULL)),
  PRIMARY KEY (invitation_id, group_id)
) STRICT;
`},
	// 13: a marker, with no change to the schema. From it on, varlatchd
	// honours and keeps a Coolify application Target's runtimeOnly and
	// buildOnly options (in sync_targets.destination, which every schema
	// stores as given), so a later release that relies on them can raise
	// compatible_from to 13 and refuse the binaries that would drop them.
	// Rollback-safe: compatible_from stays 11, as a schema 11 or 12 varlatchd
	// reads the same tables.
	{To: 13, CompatibleFrom: 11, SQL: ""},
	// 14: moving an existing app in (a Coolify application's variables
	// adopted into a new root environment). One new table: purely additive,
	// so rollback-safe, but CompatibleFrom rises to 13, the marker: a moved
	// app's Target relies on the runtimeOnly and buildOnly options, which a
	// varlatchd before schema 13 drops. A schema 13 varlatchd never reads
	// the table, and a staged move is inert: no environment, value or
	// Target exists before its handover.
	{To: 14, CompatibleFrom: 13, SQL: `
CREATE TABLE sync_moves (
  id TEXT NOT NULL PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations (id),
  project_id TEXT NOT NULL REFERENCES projects (id),
  environment_id TEXT REFERENCES environments (id),
  environment_name TEXT NOT NULL CONSTRAINT sync_moves_environment_name_check CHECK (length(environment_name) BETWEEN 1 AND 63),
  environment_tier TEXT NOT NULL
    CONSTRAINT sync_moves_environment_tier_check CHECK (environment_tier IN ('development', 'staging', 'production')),
  connection_id TEXT NOT NULL REFERENCES platform_connections (id),
  connection_version INTEGER NOT NULL CONSTRAINT int4_connection_version CHECK (connection_version BETWEEN -2147483648 AND 2147483647),
  canonical_destination TEXT NOT NULL,
  app_uuid TEXT NOT NULL,
  coolify_version TEXT NOT NULL,
  allowance_id TEXT,
  state TEXT NOT NULL DEFAULT 'staged'
    CONSTRAINT sync_moves_state_check CHECK (state IN ('staged', 'adopted', 'invalidated', 'undone', 'discarded', 'expired')),
  version INTEGER NOT NULL DEFAULT 1 CONSTRAINT int4_version CHECK (version BETWEEN -2147483648 AND 2147483647),
  created_by TEXT NOT NULL REFERENCES identities (id),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  target_id TEXT REFERENCES sync_targets (id),
  invalid_reason TEXT,
  plan TEXT NOT NULL CHECK (json_valid(plan)),
  staged_ciphertext TEXT CHECK (json_valid(staged_ciphertext)),
  safety_ciphertext TEXT CHECK (json_valid(safety_ciphertext)),
  row_fingerprints TEXT CHECK (json_valid(row_fingerprints)),
  binding TEXT NOT NULL CHECK (json_valid(binding)),
  imported_versions TEXT CHECK (json_valid(imported_versions)),
  CONSTRAINT sync_moves_invalid_reason_check CHECK ((state = 'invalidated') = (invalid_reason IS NOT NULL)),
  CONSTRAINT sync_moves_staged_check CHECK (state <> 'staged'
    OR (environment_id IS NULL AND target_id IS NULL AND staged_ciphertext IS NOT NULL AND safety_ciphertext IS NOT NULL AND row_fingerprints IS NOT NULL)),
  CONSTRAINT sync_moves_adopted_check CHECK (state <> 'adopted' OR (environment_id IS NOT NULL AND target_id IS NOT NULL))
) STRICT;
CREATE INDEX sync_moves_project_idx ON sync_moves (project_id, created_at);
CREATE INDEX sync_moves_expires_idx ON sync_moves (expires_at);
`},
	// 15: import allowances (moving an app in, a member's path):
	// sync_import_allowances, and approval_intents' operation CHECK gains
	// sync.import_allowance.create (always Organization-bound: only an
	// Organization's allowance asks for it). SQLite cannot
	// change a CHECK in place, so both approval tables are made again with
	// their rows and indexes, as schema version 8 did (the old ones renamed
	// first, then dropped once copied, the challenges before their intents).
	// Rollback-safe (CompatibleFrom stays 13): a schema 13 or 14 varlatchd
	// never reads the new table, reads and writes the same approval columns,
	// and shows an intent of the new operation without ever consuming it; a
	// Grant of config.sync.import is a string it never decides.
	{To: 15, CompatibleFrom: 13, SQL: `
ALTER TABLE approval_intent_challenges RENAME TO approval_intent_challenges_v14;
ALTER TABLE approval_intents RENAME TO approval_intents_v14;
CREATE TABLE approval_intents (
  id TEXT NOT NULL PRIMARY KEY,
  credential_id TEXT NOT NULL REFERENCES credentials (id),
  identity_id TEXT NOT NULL REFERENCES identities (id),
  auth_session_id TEXT CONSTRAINT approval_intents_auth_session_id_check
    CHECK (auth_session_id IS NULL OR length(auth_session_id) BETWEEN 1 AND 200),
  organization_id TEXT REFERENCES organizations (id),
  operation TEXT NOT NULL CONSTRAINT approval_intents_operation_check CHECK (operation IN (
    'security_control.change', 'passkey.remove', 'organization.unfreeze',
    'requirement.update', 'requirement.revoke',
    'identity.create', 'credential.issue', 'identity.reactivate',
    'oidc_binding.create', 'oidc_binding.delete',
    'grant.create', 'grant.replace', 'grant.revoke',
    'role.create', 'role.update', 'role.delete',
    'group.create', 'group.update', 'group.delete', 'group.member_add', 'group.member_remove',
    'team.create', 'team.update', 'team.delete', 'team.member_add', 'team.member_remove',
    'team.project_add', 'team.project_remove',
    'member.invite_admin', 'member.promote', 'member.demote', 'member.remove',
    'webhook.create', 'webhook.update', 'webhook.delete',
    'connection.create', 'connection.replace_credential', 'connection.delete',
    'github_app.register', 'github_app.import', 'github_app.replace_key', 'github_app.remove',
    'project.delete', 'organization.delete', 'secret.export',
    'audit_export.change', 'audit_export.remove', 'installation.upgrade', 'sync.import_allowance.create')),
  target TEXT NOT NULL CONSTRAINT approval_intents_target_check CHECK (json_valid(target) AND json_type(target) = 'object'),
  body_hash TEXT NOT NULL,
  query_hash TEXT NOT NULL,
  expected_version INTEGER CONSTRAINT int4_expected_version CHECK (expected_version BETWEEN -2147483648 AND 2147483647),
  summary TEXT NOT NULL CHECK (json_valid(summary)),
  origin TEXT NOT NULL CONSTRAINT approval_intents_origin_check CHECK (origin IN ('dashboard', 'cli')),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  approved_at INTEGER,
  approved_with_passkey_id TEXT,
  approval_user_verified INTEGER CHECK (approval_user_verified IN (0, 1)),
  consumed_at INTEGER,
  closed_at INTEGER,
  close_reason TEXT CONSTRAINT approval_intents_close_reason_check
    CHECK (close_reason IN ('cancelled', 'reset', 'organization-deleted', 'frozen')),
  poll_interval INTEGER NOT NULL CONSTRAINT approval_intents_poll_interval_check CHECK (poll_interval > 0) CONSTRAINT int4_poll_interval CHECK (poll_interval <= 2147483647),
  last_polled_at INTEGER,
  CONSTRAINT approval_intents_check CHECK (expires_at > created_at),
  CONSTRAINT approval_intents_check1 CHECK ((origin = 'dashboard') = (auth_session_id IS NOT NULL)),
  CONSTRAINT approval_intents_check2 CHECK ((approved_at IS NULL) = (approved_with_passkey_id IS NULL)),
  CONSTRAINT approval_intents_check3 CHECK ((approved_at IS NULL) = (approval_user_verified IS NULL)),
  CONSTRAINT approval_intents_check4 CHECK (consumed_at IS NULL OR approved_at IS NOT NULL),
  CONSTRAINT approval_intents_check5 CHECK ((closed_at IS NULL) = (close_reason IS NULL)),
  CONSTRAINT approval_intents_check6 CHECK (consumed_at IS NULL OR closed_at IS NULL),
  CONSTRAINT approval_intents_check7 CHECK (operation <> 'passkey.remove' OR organization_id IS NULL),
  CONSTRAINT approval_intents_check8 CHECK (operation <> 'security_control.change' OR organization_id IS NOT NULL),
  CONSTRAINT approval_intents_unfreeze_organization CHECK (operation <> 'organization.unfreeze' OR organization_id IS NOT NULL),
  CONSTRAINT approval_intents_requirement_organization
    CHECK (operation NOT IN ('requirement.update', 'requirement.revoke') OR organization_id IS NOT NULL),
  CONSTRAINT approval_intents_admin_step_up_organization CHECK (operation NOT IN (
    'identity.create', 'credential.issue', 'identity.reactivate',
    'oidc_binding.create', 'oidc_binding.delete',
    'grant.create', 'grant.replace', 'grant.revoke',
    'role.create', 'role.update', 'role.delete',
    'group.create', 'group.update', 'group.delete', 'group.member_add', 'group.member_remove',
    'team.create', 'team.update', 'team.delete', 'team.member_add', 'team.member_remove',
    'team.project_add', 'team.project_remove',
    'member.invite_admin', 'member.promote', 'member.demote', 'member.remove',
    'webhook.create', 'webhook.update', 'webhook.delete',
    'connection.create', 'connection.replace_credential', 'connection.delete',
    'github_app.register', 'github_app.import', 'github_app.replace_key', 'github_app.remove',
    'project.delete', 'organization.delete', 'secret.export') OR organization_id IS NOT NULL),
  CONSTRAINT approval_intents_audit_export_organization
    CHECK (operation NOT IN ('audit_export.change', 'audit_export.remove') OR organization_id IS NOT NULL)
) STRICT;
CREATE TABLE approval_intent_challenges (
  id TEXT NOT NULL PRIMARY KEY,
  intent_id TEXT NOT NULL REFERENCES approval_intents (id) ON DELETE CASCADE,
  identity_id TEXT NOT NULL REFERENCES identities (id),
  auth_session_id TEXT NOT NULL
    CONSTRAINT approval_intent_challenges_auth_session_id_check CHECK (length(auth_session_id) BETWEEN 1 AND 200),
  challenge TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  CONSTRAINT approval_intent_challenges_check CHECK (expires_at > created_at)
) STRICT;
INSERT INTO approval_intents SELECT * FROM approval_intents_v14;
INSERT INTO approval_intent_challenges SELECT * FROM approval_intent_challenges_v14;
DROP TABLE approval_intent_challenges_v14;
DROP TABLE approval_intents_v14;
CREATE INDEX approval_intents_open_by_credential ON approval_intents (credential_id)
  WHERE consumed_at IS NULL AND closed_at IS NULL;
CREATE INDEX approval_intents_open_by_organization ON approval_intents (organization_id)
  WHERE consumed_at IS NULL AND closed_at IS NULL;
CREATE INDEX approval_intents_identity_created ON approval_intents (identity_id, created_at);
CREATE INDEX approval_intents_expires ON approval_intents (expires_at);
CREATE INDEX approval_intent_challenges_identity ON approval_intent_challenges (identity_id, created_at);
CREATE INDEX approval_intent_challenges_intent ON approval_intent_challenges (intent_id);
CREATE TABLE sync_import_allowances (
  id TEXT NOT NULL PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations (id),
  connection_id TEXT NOT NULL REFERENCES platform_connections (id),
  app_uuid TEXT NOT NULL CONSTRAINT sync_import_allowances_app_uuid_check CHECK (length(app_uuid) BETWEEN 1 AND 64),
  canonical_destination TEXT NOT NULL,
  project_id TEXT NOT NULL REFERENCES projects (id),
  environment_name TEXT NOT NULL CONSTRAINT sync_import_allowances_environment_name_check CHECK (length(environment_name) BETWEEN 1 AND 63),
  environment_tier TEXT NOT NULL
    CONSTRAINT sync_import_allowances_environment_tier_check CHECK (environment_tier IN ('development', 'staging', 'production')),
  audience TEXT NOT NULL CHECK (json_valid(audience)),
  audience_digest TEXT NOT NULL,
  approval_id TEXT NOT NULL,
  created_by TEXT NOT NULL REFERENCES identities (id),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_by_move TEXT REFERENCES sync_moves (id),
  consumed_at INTEGER,
  revoked_at INTEGER,
  revoked_by TEXT REFERENCES identities (id),
  CONSTRAINT sync_import_allowances_expires_check CHECK (expires_at > created_at),
  CONSTRAINT sync_import_allowances_consumed_check CHECK ((consumed_by_move IS NULL) = (consumed_at IS NULL)),
  CONSTRAINT sync_import_allowances_revoked_check CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)),
  CONSTRAINT sync_import_allowances_once_check CHECK (consumed_at IS NULL OR revoked_at IS NULL)
) STRICT;
CREATE UNIQUE INDEX sync_import_allowances_consumed_by_move ON sync_import_allowances (consumed_by_move) WHERE consumed_by_move IS NOT NULL;
CREATE INDEX sync_import_allowances_project_idx ON sync_import_allowances (project_id, created_at);
CREATE INDEX sync_import_allowances_connection_idx ON sync_import_allowances (connection_id, created_at);
CREATE INDEX sync_import_allowances_expires_idx ON sync_import_allowances (expires_at);
`},
	// 16: handing a move over (moving an app in): approval_intents'
	// operation CHECK gains sync.move.handover (always Organization-bound and
	// asked from a dashboard session), and its close_reason CHECK gains
	// invalidated (a handover that found the move changed closes the
	// approval it was given). Both approval tables are made again with their
	// rows and indexes, as schema version 15 did. Rollback-safe
	// (CompatibleFrom stays 13): a schema 13 to 15 varlatchd reads and
	// writes the same approval columns, shows an intent of the new operation
	// or closed for the new reason without ever consuming it, and never
	// reads sync_moves' handover columns, which exist since 14.
	{To: 16, CompatibleFrom: 13, SQL: `
ALTER TABLE approval_intent_challenges RENAME TO approval_intent_challenges_v15;
ALTER TABLE approval_intents RENAME TO approval_intents_v15;
CREATE TABLE approval_intents (
  id TEXT NOT NULL PRIMARY KEY,
  credential_id TEXT NOT NULL REFERENCES credentials (id),
  identity_id TEXT NOT NULL REFERENCES identities (id),
  auth_session_id TEXT CONSTRAINT approval_intents_auth_session_id_check
    CHECK (auth_session_id IS NULL OR length(auth_session_id) BETWEEN 1 AND 200),
  organization_id TEXT REFERENCES organizations (id),
  operation TEXT NOT NULL CONSTRAINT approval_intents_operation_check CHECK (operation IN (
    'security_control.change', 'passkey.remove', 'organization.unfreeze',
    'requirement.update', 'requirement.revoke',
    'identity.create', 'credential.issue', 'identity.reactivate',
    'oidc_binding.create', 'oidc_binding.delete',
    'grant.create', 'grant.replace', 'grant.revoke',
    'role.create', 'role.update', 'role.delete',
    'group.create', 'group.update', 'group.delete', 'group.member_add', 'group.member_remove',
    'team.create', 'team.update', 'team.delete', 'team.member_add', 'team.member_remove',
    'team.project_add', 'team.project_remove',
    'member.invite_admin', 'member.promote', 'member.demote', 'member.remove',
    'webhook.create', 'webhook.update', 'webhook.delete',
    'connection.create', 'connection.replace_credential', 'connection.delete',
    'github_app.register', 'github_app.import', 'github_app.replace_key', 'github_app.remove',
    'project.delete', 'organization.delete', 'secret.export',
    'audit_export.change', 'audit_export.remove', 'installation.upgrade', 'sync.import_allowance.create', 'sync.move.handover')),
  target TEXT NOT NULL CONSTRAINT approval_intents_target_check CHECK (json_valid(target) AND json_type(target) = 'object'),
  body_hash TEXT NOT NULL,
  query_hash TEXT NOT NULL,
  expected_version INTEGER CONSTRAINT int4_expected_version CHECK (expected_version BETWEEN -2147483648 AND 2147483647),
  summary TEXT NOT NULL CHECK (json_valid(summary)),
  origin TEXT NOT NULL CONSTRAINT approval_intents_origin_check CHECK (origin IN ('dashboard', 'cli')),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  approved_at INTEGER,
  approved_with_passkey_id TEXT,
  approval_user_verified INTEGER CHECK (approval_user_verified IN (0, 1)),
  consumed_at INTEGER,
  closed_at INTEGER,
  close_reason TEXT CONSTRAINT approval_intents_close_reason_check
    CHECK (close_reason IN ('cancelled', 'reset', 'organization-deleted', 'frozen', 'invalidated')),
  poll_interval INTEGER NOT NULL CONSTRAINT approval_intents_poll_interval_check CHECK (poll_interval > 0) CONSTRAINT int4_poll_interval CHECK (poll_interval <= 2147483647),
  last_polled_at INTEGER,
  CONSTRAINT approval_intents_check CHECK (expires_at > created_at),
  CONSTRAINT approval_intents_check1 CHECK ((origin = 'dashboard') = (auth_session_id IS NOT NULL)),
  CONSTRAINT approval_intents_check2 CHECK ((approved_at IS NULL) = (approved_with_passkey_id IS NULL)),
  CONSTRAINT approval_intents_check3 CHECK ((approved_at IS NULL) = (approval_user_verified IS NULL)),
  CONSTRAINT approval_intents_check4 CHECK (consumed_at IS NULL OR approved_at IS NOT NULL),
  CONSTRAINT approval_intents_check5 CHECK ((closed_at IS NULL) = (close_reason IS NULL)),
  CONSTRAINT approval_intents_check6 CHECK (consumed_at IS NULL OR closed_at IS NULL),
  CONSTRAINT approval_intents_check7 CHECK (operation <> 'passkey.remove' OR organization_id IS NULL),
  CONSTRAINT approval_intents_check8 CHECK (operation <> 'security_control.change' OR organization_id IS NOT NULL),
  CONSTRAINT approval_intents_unfreeze_organization CHECK (operation <> 'organization.unfreeze' OR organization_id IS NOT NULL),
  CONSTRAINT approval_intents_requirement_organization
    CHECK (operation NOT IN ('requirement.update', 'requirement.revoke') OR organization_id IS NOT NULL),
  CONSTRAINT approval_intents_admin_step_up_organization CHECK (operation NOT IN (
    'identity.create', 'credential.issue', 'identity.reactivate',
    'oidc_binding.create', 'oidc_binding.delete',
    'grant.create', 'grant.replace', 'grant.revoke',
    'role.create', 'role.update', 'role.delete',
    'group.create', 'group.update', 'group.delete', 'group.member_add', 'group.member_remove',
    'team.create', 'team.update', 'team.delete', 'team.member_add', 'team.member_remove',
    'team.project_add', 'team.project_remove',
    'member.invite_admin', 'member.promote', 'member.demote', 'member.remove',
    'webhook.create', 'webhook.update', 'webhook.delete',
    'connection.create', 'connection.replace_credential', 'connection.delete',
    'github_app.register', 'github_app.import', 'github_app.replace_key', 'github_app.remove',
    'project.delete', 'organization.delete', 'secret.export') OR organization_id IS NOT NULL),
  CONSTRAINT approval_intents_audit_export_organization
    CHECK (operation NOT IN ('audit_export.change', 'audit_export.remove') OR organization_id IS NOT NULL)
) STRICT;
CREATE TABLE approval_intent_challenges (
  id TEXT NOT NULL PRIMARY KEY,
  intent_id TEXT NOT NULL REFERENCES approval_intents (id) ON DELETE CASCADE,
  identity_id TEXT NOT NULL REFERENCES identities (id),
  auth_session_id TEXT NOT NULL
    CONSTRAINT approval_intent_challenges_auth_session_id_check CHECK (length(auth_session_id) BETWEEN 1 AND 200),
  challenge TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  CONSTRAINT approval_intent_challenges_check CHECK (expires_at > created_at)
) STRICT;
INSERT INTO approval_intents SELECT * FROM approval_intents_v15;
INSERT INTO approval_intent_challenges SELECT * FROM approval_intent_challenges_v15;
DROP TABLE approval_intent_challenges_v15;
DROP TABLE approval_intents_v15;
CREATE INDEX approval_intents_open_by_credential ON approval_intents (credential_id)
  WHERE consumed_at IS NULL AND closed_at IS NULL;
CREATE INDEX approval_intents_open_by_organization ON approval_intents (organization_id)
  WHERE consumed_at IS NULL AND closed_at IS NULL;
CREATE INDEX approval_intents_identity_created ON approval_intents (identity_id, created_at);
CREATE INDEX approval_intents_expires ON approval_intents (expires_at);
CREATE INDEX approval_intent_challenges_identity ON approval_intent_challenges (identity_id, created_at);
CREATE INDEX approval_intent_challenges_intent ON approval_intent_challenges (intent_id);
`},
	// 17: personal notification URLs: two new tables, notification_urls
	// (one sealed URL per person) and the passkey challenges of setting
	// one. Rollback-safe (CompatibleFrom stays 13): a
	// schema 13 to 16 varlatchd never reads or writes either table. Its own
	// Root KEK rotation would not rewrap the URLs, so one that ran while
	// rolled back leaves them sealed under a retired key; this release then
	// treats such a URL as unreadable, delivers nothing to it, and asks the
	// person to set it again.
	{To: 17, CompatibleFrom: 13, SQL: `
CREATE TABLE notification_urls (
  identity_id TEXT NOT NULL PRIMARY KEY REFERENCES identities (id),
  url_envelope TEXT NOT NULL CHECK (json_valid(url_envelope)),
  root_kek_version INTEGER NOT NULL
    CONSTRAINT notification_urls_root_kek_version_check CHECK (root_kek_version > 0)
    CONSTRAINT int4_root_kek_version CHECK (root_kek_version <= 2147483647),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
) STRICT;
CREATE TABLE notification_url_challenges (
  id TEXT NOT NULL PRIMARY KEY,
  identity_id TEXT NOT NULL REFERENCES identities (id),
  auth_session_id TEXT NOT NULL
    CONSTRAINT notification_url_challenges_auth_session_id_check CHECK (length(auth_session_id) BETWEEN 1 AND 200),
  url_hash TEXT NOT NULL,
  challenge TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  CONSTRAINT notification_url_challenges_check CHECK (expires_at > created_at)
) STRICT;
CREATE INDEX notification_url_challenges_identity ON notification_url_challenges (identity_id, created_at);
`},
	// 18: remote renewal (ADR-0074): seven credentials columns (the
	// machine key, the chain, the renewal it came from, activation,
	// supersession and turning it off) with two partial indexes, four
	// installation columns (the switch, the renewal length, a chain's
	// maximum age and the settings version), and three new tables
	// (enrollments, requests and their passkey challenges). Every change
	// only adds, but it is not rollback-safe (CompatibleFrom 18): a
	// varlatchd before it ignores superseded_at, so it would accept again a
	// source credential that a renewal replaced.
	{To: 18, CompatibleFrom: 18, SQL: `
ALTER TABLE credentials ADD COLUMN renewal_key TEXT
  CHECK (renewal_key IS NULL OR (length(renewal_key) = 43 AND renewal_key NOT GLOB '*[^A-Za-z0-9_-]*'));
ALTER TABLE credentials ADD COLUMN chain_id TEXT;
ALTER TABLE credentials ADD COLUMN chain_started_at INTEGER;
ALTER TABLE credentials ADD COLUMN renewed_from TEXT;
ALTER TABLE credentials ADD COLUMN activated_at INTEGER;
ALTER TABLE credentials ADD COLUMN superseded_at INTEGER;
ALTER TABLE credentials ADD COLUMN renewal_disabled_at INTEGER;
CREATE INDEX credentials_chain_idx ON credentials (chain_id) WHERE chain_id IS NOT NULL;
CREATE INDEX credentials_renewed_from_idx ON credentials (renewed_from) WHERE renewed_from IS NOT NULL;
ALTER TABLE installation ADD COLUMN remote_renewal TEXT NOT NULL DEFAULT 'allowed'
  CHECK (remote_renewal IN ('allowed', 'blocked'));
ALTER TABLE installation ADD COLUMN remote_renewal_length INTEGER NOT NULL DEFAULT 7200
  CHECK (remote_renewal_length BETWEEN 1800 AND 86400);
ALTER TABLE installation ADD COLUMN remote_renewal_chain_max_age INTEGER NOT NULL DEFAULT 604800
  CHECK (remote_renewal_chain_max_age BETWEEN 86400 AND 2592000);
ALTER TABLE installation ADD COLUMN remote_renewal_settings_version INTEGER NOT NULL DEFAULT 1
  CHECK (remote_renewal_settings_version > 0);
CREATE TABLE renewal_enrollments (
  id TEXT NOT NULL PRIMARY KEY,
  credential_id TEXT NOT NULL REFERENCES credentials (id),
  identity_id TEXT NOT NULL REFERENCES identities (id),
  operation_id TEXT NOT NULL CONSTRAINT renewal_enrollments_operation_id_check CHECK (length(operation_id) BETWEEN 16 AND 128),
  body_hash TEXT NOT NULL CONSTRAINT renewal_enrollments_body_hash_check CHECK (length(body_hash) = 64 AND body_hash NOT GLOB '*[^0-9a-f]*'),
  public_key TEXT NOT NULL CONSTRAINT renewal_enrollments_public_key_check CHECK (length(public_key) = 43 AND public_key NOT GLOB '*[^A-Za-z0-9_-]*'),
  status TEXT NOT NULL DEFAULT 'pending'
    CONSTRAINT renewal_enrollments_status_check CHECK (status IN ('pending', 'confirmed', 'cancelled', 'expired')),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  decided_at INTEGER,
  chain_id TEXT,
  passkey_id TEXT,
  user_verified INTEGER CHECK (user_verified IN (0, 1)),
  CONSTRAINT renewal_enrollments_expires_check CHECK (expires_at > created_at),
  CONSTRAINT renewal_enrollments_decided_check CHECK ((status = 'pending') = (decided_at IS NULL)),
  CONSTRAINT renewal_enrollments_confirmed_check CHECK ((status = 'confirmed') = (chain_id IS NOT NULL)
    AND (status = 'confirmed') = (passkey_id IS NOT NULL) AND (status = 'confirmed') = (user_verified IS NOT NULL)),
  CONSTRAINT renewal_enrollments_operation_unique UNIQUE (credential_id, operation_id)
) STRICT;
CREATE INDEX renewal_enrollments_identity_idx ON renewal_enrollments (identity_id, created_at);
CREATE TABLE renewal_requests (
  id TEXT NOT NULL PRIMARY KEY,
  source_credential_id TEXT NOT NULL REFERENCES credentials (id),
  identity_id TEXT NOT NULL REFERENCES identities (id),
  chain_id TEXT NOT NULL,
  operation_id TEXT NOT NULL CONSTRAINT renewal_requests_operation_id_check CHECK (length(operation_id) BETWEEN 16 AND 128),
  body_hash TEXT NOT NULL CONSTRAINT renewal_requests_body_hash_check CHECK (length(body_hash) = 64 AND body_hash NOT GLOB '*[^0-9a-f]*'),
  candidate_hash TEXT NOT NULL UNIQUE
    CONSTRAINT renewal_requests_candidate_hash_check CHECK (length(candidate_hash) = 64 AND candidate_hash NOT GLOB '*[^0-9a-f]*'),
  status TEXT NOT NULL DEFAULT 'pending'
    CONSTRAINT renewal_requests_status_check CHECK (status IN ('pending', 'approved', 'denied', 'expired', 'cancelled', 'capped', 'refused', 'chain-ended')),
  close_rule TEXT,
  requester_ip TEXT,
  requester_user_agent TEXT CONSTRAINT renewal_requests_requester_user_agent_check
    CHECK (requester_user_agent IS NULL OR length(requester_user_agent) <= 512),
  estimate_expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  decided_at INTEGER,
  new_credential_id TEXT REFERENCES credentials (id),
  passkey_id TEXT,
  user_verified INTEGER CHECK (user_verified IN (0, 1)),
  lapse_recorded_at INTEGER,
  CONSTRAINT renewal_requests_expires_check CHECK (expires_at > created_at),
  CONSTRAINT renewal_requests_decided_check CHECK ((status = 'pending') = (decided_at IS NULL)),
  CONSTRAINT renewal_requests_approved_check CHECK ((status = 'approved') = (new_credential_id IS NOT NULL)
    AND (status = 'approved') = (passkey_id IS NOT NULL) AND (status = 'approved') = (user_verified IS NOT NULL)),
  CONSTRAINT renewal_requests_operation_unique UNIQUE (source_credential_id, operation_id)
) STRICT;
CREATE UNIQUE INDEX renewal_requests_one_approved ON renewal_requests (source_credential_id) WHERE status = 'approved';
CREATE UNIQUE INDEX renewal_requests_new_credential ON renewal_requests (new_credential_id) WHERE new_credential_id IS NOT NULL;
CREATE INDEX renewal_requests_identity_idx ON renewal_requests (identity_id, created_at);
CREATE INDEX renewal_requests_pending_idx ON renewal_requests (expires_at) WHERE status = 'pending';
CREATE TABLE renewal_challenges (
  id TEXT NOT NULL PRIMARY KEY,
  kind TEXT NOT NULL CONSTRAINT renewal_challenges_kind_check CHECK (kind IN ('enrollment', 'approval')),
  target_id TEXT NOT NULL,
  identity_id TEXT NOT NULL REFERENCES identities (id),
  auth_session_id TEXT NOT NULL CONSTRAINT renewal_challenges_auth_session_id_check CHECK (length(auth_session_id) BETWEEN 1 AND 200),
  challenge TEXT NOT NULL UNIQUE,
  candidate_hash TEXT,
  quoted_expires_at INTEGER,
  settings_version INTEGER,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  CONSTRAINT renewal_challenges_expires_check CHECK (expires_at > created_at),
  CONSTRAINT renewal_challenges_approval_check CHECK ((kind = 'approval') = (candidate_hash IS NOT NULL)
    AND (kind = 'approval') = (quoted_expires_at IS NOT NULL) AND (kind = 'approval') = (settings_version IS NOT NULL))
) STRICT;
CREATE INDEX renewal_challenges_target_idx ON renewal_challenges (target_id, identity_id, auth_session_id);
`},
	// 19: indexes on organizations for Root KEK version and non-idle rotation
	// state checks (snapshot backup check and Root KEK rotation). Pure index
	// additions, rollback-safe from 18.
	{To: 19, CompatibleFrom: 18, SQL: `
CREATE INDEX organizations_root_kek_version_idx ON organizations (root_kek_version);
CREATE INDEX organizations_non_idle_idx ON organizations (key_rotation_state) WHERE key_rotation_state <> 'idle';
`},
	// 20: the ML-DSA-65 key a remote renewal enrollment may also name
	// (ADR-0074). Nullable and never read by schema 19's varlatchd, which
	// checks the Ed25519 signature alone: rollback-safe from 18.
	{To: 20, CompatibleFrom: 18, SQL: `
ALTER TABLE renewal_enrollments ADD COLUMN public_key_mldsa65 TEXT
  CHECK (public_key_mldsa65 IS NULL OR (length(public_key_mldsa65) = 2603 AND public_key_mldsa65 NOT GLOB '*[^A-Za-z0-9_-]*'));
`},
	// 21: admin-step-up asks an approval for creating a Sync Target and for
	// changing where one points: approval_intents' operation CHECK gains
	// sync.target.create and sync.target.repoint. Both are always bound to
	// an Organization by the code that asks (syncs/stepup.go); the CHECK
	// that says so of the older operations stays as it is, since a stricter
	// one is not rollback-safe. Both approval tables are made again with their
	// rows and indexes, as schema version 16 did. Rollback-safe from 18: an
	// older varlatchd reads and writes the same columns, shows an intent of
	// a new operation without ever consuming it, and asks no approval for
	// either, as before.
	{To: 21, CompatibleFrom: 18, SQL: `
ALTER TABLE approval_intent_challenges RENAME TO approval_intent_challenges_v20;
ALTER TABLE approval_intents RENAME TO approval_intents_v20;
CREATE TABLE approval_intents (
  id TEXT NOT NULL PRIMARY KEY,
  credential_id TEXT NOT NULL REFERENCES credentials (id),
  identity_id TEXT NOT NULL REFERENCES identities (id),
  auth_session_id TEXT CONSTRAINT approval_intents_auth_session_id_check
    CHECK (auth_session_id IS NULL OR length(auth_session_id) BETWEEN 1 AND 200),
  organization_id TEXT REFERENCES organizations (id),
  operation TEXT NOT NULL CONSTRAINT approval_intents_operation_check CHECK (operation IN (
    'security_control.change', 'passkey.remove', 'organization.unfreeze',
    'requirement.update', 'requirement.revoke',
    'identity.create', 'credential.issue', 'identity.reactivate',
    'oidc_binding.create', 'oidc_binding.delete',
    'grant.create', 'grant.replace', 'grant.revoke',
    'role.create', 'role.update', 'role.delete',
    'group.create', 'group.update', 'group.delete', 'group.member_add', 'group.member_remove',
    'team.create', 'team.update', 'team.delete', 'team.member_add', 'team.member_remove',
    'team.project_add', 'team.project_remove',
    'member.invite_admin', 'member.promote', 'member.demote', 'member.remove',
    'webhook.create', 'webhook.update', 'webhook.delete',
    'connection.create', 'connection.replace_credential', 'connection.delete',
    'github_app.register', 'github_app.import', 'github_app.replace_key', 'github_app.remove',
    'project.delete', 'organization.delete', 'secret.export',
    'audit_export.change', 'audit_export.remove', 'installation.upgrade', 'sync.import_allowance.create', 'sync.move.handover', 'sync.target.create', 'sync.target.repoint')),
  target TEXT NOT NULL CONSTRAINT approval_intents_target_check CHECK (json_valid(target) AND json_type(target) = 'object'),
  body_hash TEXT NOT NULL,
  query_hash TEXT NOT NULL,
  expected_version INTEGER CONSTRAINT int4_expected_version CHECK (expected_version BETWEEN -2147483648 AND 2147483647),
  summary TEXT NOT NULL CHECK (json_valid(summary)),
  origin TEXT NOT NULL CONSTRAINT approval_intents_origin_check CHECK (origin IN ('dashboard', 'cli')),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  approved_at INTEGER,
  approved_with_passkey_id TEXT,
  approval_user_verified INTEGER CHECK (approval_user_verified IN (0, 1)),
  consumed_at INTEGER,
  closed_at INTEGER,
  close_reason TEXT CONSTRAINT approval_intents_close_reason_check
    CHECK (close_reason IN ('cancelled', 'reset', 'organization-deleted', 'frozen', 'invalidated')),
  poll_interval INTEGER NOT NULL CONSTRAINT approval_intents_poll_interval_check CHECK (poll_interval > 0) CONSTRAINT int4_poll_interval CHECK (poll_interval <= 2147483647),
  last_polled_at INTEGER,
  CONSTRAINT approval_intents_check CHECK (expires_at > created_at),
  CONSTRAINT approval_intents_check1 CHECK ((origin = 'dashboard') = (auth_session_id IS NOT NULL)),
  CONSTRAINT approval_intents_check2 CHECK ((approved_at IS NULL) = (approved_with_passkey_id IS NULL)),
  CONSTRAINT approval_intents_check3 CHECK ((approved_at IS NULL) = (approval_user_verified IS NULL)),
  CONSTRAINT approval_intents_check4 CHECK (consumed_at IS NULL OR approved_at IS NOT NULL),
  CONSTRAINT approval_intents_check5 CHECK ((closed_at IS NULL) = (close_reason IS NULL)),
  CONSTRAINT approval_intents_check6 CHECK (consumed_at IS NULL OR closed_at IS NULL),
  CONSTRAINT approval_intents_check7 CHECK (operation <> 'passkey.remove' OR organization_id IS NULL),
  CONSTRAINT approval_intents_check8 CHECK (operation <> 'security_control.change' OR organization_id IS NOT NULL),
  CONSTRAINT approval_intents_unfreeze_organization CHECK (operation <> 'organization.unfreeze' OR organization_id IS NOT NULL),
  CONSTRAINT approval_intents_requirement_organization
    CHECK (operation NOT IN ('requirement.update', 'requirement.revoke') OR organization_id IS NOT NULL),
  CONSTRAINT approval_intents_admin_step_up_organization CHECK (operation NOT IN (
    'identity.create', 'credential.issue', 'identity.reactivate',
    'oidc_binding.create', 'oidc_binding.delete',
    'grant.create', 'grant.replace', 'grant.revoke',
    'role.create', 'role.update', 'role.delete',
    'group.create', 'group.update', 'group.delete', 'group.member_add', 'group.member_remove',
    'team.create', 'team.update', 'team.delete', 'team.member_add', 'team.member_remove',
    'team.project_add', 'team.project_remove',
    'member.invite_admin', 'member.promote', 'member.demote', 'member.remove',
    'webhook.create', 'webhook.update', 'webhook.delete',
    'connection.create', 'connection.replace_credential', 'connection.delete',
    'github_app.register', 'github_app.import', 'github_app.replace_key', 'github_app.remove',
    'project.delete', 'organization.delete', 'secret.export') OR organization_id IS NOT NULL),
  CONSTRAINT approval_intents_audit_export_organization
    CHECK (operation NOT IN ('audit_export.change', 'audit_export.remove') OR organization_id IS NOT NULL)
) STRICT;
CREATE TABLE approval_intent_challenges (
  id TEXT NOT NULL PRIMARY KEY,
  intent_id TEXT NOT NULL REFERENCES approval_intents (id) ON DELETE CASCADE,
  identity_id TEXT NOT NULL REFERENCES identities (id),
  auth_session_id TEXT NOT NULL
    CONSTRAINT approval_intent_challenges_auth_session_id_check CHECK (length(auth_session_id) BETWEEN 1 AND 200),
  challenge TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  CONSTRAINT approval_intent_challenges_check CHECK (expires_at > created_at)
) STRICT;
INSERT INTO approval_intents SELECT * FROM approval_intents_v20;
INSERT INTO approval_intent_challenges SELECT * FROM approval_intent_challenges_v20;
DROP TABLE approval_intent_challenges_v20;
DROP TABLE approval_intents_v20;
CREATE INDEX approval_intents_open_by_credential ON approval_intents (credential_id)
  WHERE consumed_at IS NULL AND closed_at IS NULL;
CREATE INDEX approval_intents_open_by_organization ON approval_intents (organization_id)
  WHERE consumed_at IS NULL AND closed_at IS NULL;
CREATE INDEX approval_intents_identity_created ON approval_intents (identity_id, created_at);
CREATE INDEX approval_intents_expires ON approval_intents (expires_at);
CREATE INDEX approval_intent_challenges_identity ON approval_intent_challenges (identity_id, created_at);
CREATE INDEX approval_intent_challenges_intent ON approval_intent_challenges (intent_id);
`},
	// 22: a machine's name on its enrollment (ADR-0082 Decision 1). Nullable
	// and never read by schema 21's varlatchd, which goes on showing the
	// credential's name: rollback-safe from 18.
	{To: 22, CompatibleFrom: 18, SQL: `
ALTER TABLE renewal_enrollments ADD COLUMN machine_name TEXT
  CHECK (machine_name IS NULL OR length(machine_name) BETWEEN 1 AND 64);
CREATE INDEX renewal_enrollments_chain_idx ON renewal_enrollments (chain_id) WHERE chain_id IS NOT NULL;
`},
	// 23: what a platform calls a destination. A new table only, never read
	// by schema 22's varlatchd: rollback-safe from 18.
	{To: 23, CompatibleFrom: 18, SQL: `
CREATE TABLE sync_destination_names (
  organization_id TEXT NOT NULL REFERENCES organizations (id),
  canonical_destination TEXT NOT NULL,
  name TEXT NOT NULL CONSTRAINT sync_destination_names_name_check CHECK (length(name) BETWEEN 1 AND 200),
  seen_at INTEGER NOT NULL,
  PRIMARY KEY (organization_id, canonical_destination)
) STRICT, WITHOUT ROWID;
`},
	// 24: links with the right of whoever enters the value, and which
	// connected app may make them. Neither is read by schema 23's varlatchd,
	// which refuses to replace with such a link, as its maker may not:
	// rollback-safe from 18.
	{To: 24, CompatibleFrom: 18, SQL: `
ALTER TABLE entry_links ADD COLUMN as_enterer INTEGER NOT NULL DEFAULT 0
  CHECK (as_enterer = 0 OR as_enterer = 1 AND restricted_to <> 'anyone');
ALTER TABLE identities ADD COLUMN connected_app TEXT CHECK (connected_app <> '');
`},
	// 25: remembered machines (ADR-0082 Decisions 2 and 3): blocked until an
	// admin allows them. Neither is read by schema 24's varlatchd, which goes
	// on holding every chain to ADR-0074's shorter limits: rollback-safe from 18.
	{To: 25, CompatibleFrom: 18, SQL: `
ALTER TABLE renewal_enrollments ADD COLUMN remembered_at INTEGER
  CHECK (remembered_at IS NULL OR chain_id IS NOT NULL AND public_key_mldsa65 IS NOT NULL);
ALTER TABLE installation ADD COLUMN remembered_machines TEXT NOT NULL DEFAULT 'blocked'
  CHECK (remembered_machines IN ('allowed', 'blocked'));
ALTER TABLE installation ADD COLUMN remembered_period INTEGER NOT NULL DEFAULT 7776000
  CHECK (remembered_period BETWEEN 604800 AND 31536000);
ALTER TABLE installation ADD COLUMN remembered_session_length INTEGER NOT NULL DEFAULT 43200
  CHECK (remembered_session_length BETWEEN 1800 AND 86400);
`},
	// 26: phone notifications (ADR-0082 Decision 5): two new tables,
	// never read by schema 25's varlatchd: rollback-safe from 18. Its own Root KEK rotation would not
	// rewrap them; what it leaves behind is unreadable, and made anew.
	{To: 26, CompatibleFrom: 18, SQL: `
CREATE TABLE push_keys (
  id INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
  public_key TEXT NOT NULL CHECK (length(public_key) = 87),
  private_envelope TEXT NOT NULL CHECK (json_valid(private_envelope)),
  root_kek_version INTEGER NOT NULL
    CONSTRAINT push_keys_root_kek_version_check CHECK (root_kek_version > 0)
    CONSTRAINT int4_root_kek_version CHECK (root_kek_version <= 2147483647),
  created_at INTEGER NOT NULL
) STRICT;
CREATE TABLE push_subscriptions (
  id TEXT NOT NULL PRIMARY KEY,
  identity_id TEXT NOT NULL REFERENCES identities (id),
  auth_session_id TEXT NOT NULL
    CONSTRAINT push_subscriptions_auth_session_id_check CHECK (length(auth_session_id) BETWEEN 1 AND 200),
  endpoint_hash TEXT NOT NULL UNIQUE,
  subscription_envelope TEXT NOT NULL CHECK (json_valid(subscription_envelope)),
  root_kek_version INTEGER NOT NULL
    CONSTRAINT push_subscriptions_root_kek_version_check CHECK (root_kek_version > 0)
    CONSTRAINT int4_root_kek_version CHECK (root_kek_version <= 2147483647),
  name TEXT CHECK (name IS NULL OR length(name) BETWEEN 1 AND 64),
  created_at INTEGER NOT NULL,
  last_sent_at INTEGER,
  last_result TEXT CHECK (last_result IN ('delivered', 'failed')),
  CONSTRAINT push_subscriptions_last_check CHECK ((last_sent_at IS NULL) = (last_result IS NULL))
) STRICT;
CREATE INDEX push_subscriptions_identity ON push_subscriptions (identity_id, created_at);
CREATE INDEX push_subscriptions_session ON push_subscriptions (auth_session_id);
`},
}
