// SPDX-License-Identifier: AGPL-3.0-or-later

package audit

// GoOnlyEventTypes are the audit event types only the Go varlatchd records
// (go/README.md lists each among the accepted differences): the TypeScript
// server's list is frozen. Record accepts them beside EventTypes; the
// vectors check none is in AUDIT_EVENT_TYPES.
var GoOnlyEventTypes = []string{
	// Remote renewal (ADR-0074 Decision 10): a machine asked to enroll its
	// CLI session and its person confirmed it with a passkey; a renewal
	// requested, approved (with the passkey evidence), denied, expired,
	// cancelled (by the machine, a chain end or turning it off), refused by
	// admission or at approval (with the rule), capped by the chain's
	// maximum age, or lapsed (approved, never used, expired);
	// and a machine its person renamed, remembered (with the passkey
	// evidence) or stopped remembering (ADR-0082 Decisions 1 and 2).
	"authentication.renewal_approved",
	"authentication.renewal_cancelled",
	"authentication.renewal_capped",
	"authentication.renewal_denied",
	"authentication.renewal_enrollment_confirmed",
	"authentication.renewal_enrollment_requested",
	"authentication.renewal_expired",
	"authentication.renewal_lapsed",
	"authentication.renewal_machine_forgotten",
	"authentication.renewal_machine_remembered",
	"authentication.renewal_machine_renamed",
	"authentication.renewal_refused",
	"authentication.renewal_requested",
	// A renewed credential's first use, the source it superseded, and a
	// source whose expiry approval lowered to its renewal's.
	"credential.activated",
	"credential.expiry_capped",
	"credential.superseded",
	// A person's notification URL, where their machines' remote renewal
	// requests are announced: set where there was none or changed (with a
	// trusted passkey), or cleared. Each names the host only, never the URL.
	"identity.notification_url_changed",
	"identity.notification_url_cleared",
	"identity.notification_url_set",
	// A browser that gets a person's phone notifications: chosen (with a
	// trusted passkey), renamed, and no longer. None holds its address.
	"identity.push_renamed",
	"identity.push_subscribed",
	"identity.push_unsubscribed",
	// Root KEK rotation events (ADR-0066 Decisions 1e and 1f): retiring an
	// old Root KEK at finish, switching the active Root KEK, aborting a
	// rotation before the switch, starting a rewrap, and relabelling an
	// Organization KEK whose version label differed from the key that opened it.
	"installation.kek_retired",
	"installation.kek_rotated",
	"installation.kek_rotation_aborted",
	"installation.kek_rotation_started",
	"installation.kek_version_relabelled",
	// An installation migrated from the TypeScript server (or back): after
	// the source's events and the revocations of the sessions it ended
	// (`varlatchd admin migrate import`, `export --reverse`; step 7.3a).
	// The last TypeScript release (0.23.1) knows it too.
	"installation.migrated",
	// An installation admin changed the remote renewal settings (ADR-0074
	// Decisions 4 and 7).
	"installation.remote_renewal_changed",
	// The host operator ended a restore's hold (`varlatchd admin restore
	// resume`).
	"installation.restore_resumed",
	// Container launcher L5 (ADR-0076 Decisions 8, 9, 10): security floor
	// raised at commit, offline TUF trust root update accepted or refused, and
	// offline release upload staged via `--from-dir`.
	"installation.security_floor_raised",
	"installation.trust_update_refused",
	"installation.trust_updated",
	// An upgrade asked for in the web app (ADR-0065 Decision 7): a cancel
	// that found it taken by the host; cancelled by an admin or expired;
	// refused by the host helper (from its status record); filed by an
	// Installation Admin with a step-up approval; undone after a failed
	// health check (from root's journal, by the release that serves again).
	// The pre-upgrade archive's hosted copy checked with a read credential
	// pasted for the upgrade (hosted-only, ADR-0040).
	"installation.upgrade_backup_verified",
	"installation.upgrade_cancel_too_late",
	"installation.upgrade_cancelled",
	"installation.upgrade_confirmed",
	// Several upgrades that one approval covers (ADR-0080): approved, and how
	// the plan ended.
	"installation.upgrade_plan_approved",
	"installation.upgrade_plan_ended",
	"installation.upgrade_refused",
	"installation.upgrade_requested",
	"installation.upgrade_undone",
	"installation.upgrade_uploaded",
	// An upgrade the host made (`varlatch upgrade`), recorded once per
	// journal id by the release it upgraded to, from root's upgrade journal
	// (ADR-0065 Decision 7).
	"installation.upgraded",
	// The offline watcher (ADR-0072 Decision 7): one event per transition,
	// written by the running varlatchd (go/server/watcher).
	"installation.watcher_pair_again",
	"installation.watcher_paired",
	"installation.watcher_suspended",
	"installation.watcher_unpaired",
	"installation.watcher_unwatched",
	"installation.watcher_watched",
	// A group or team an invitation named, which its acceptance skipped:
	// deleted since, an inviter who may no longer add members to it, or
	// admin-step-up at enforce (schema version 12).
	"invitation.group_skipped",
	// Import allowances: an admin allowed a member to move one app in
	// (approved with a passkey), a move used it, an admin revoked it, or
	// its 30 days ended unused.
	"sync.import_allowance_consumed",
	"sync.import_allowance_created",
	"sync.import_allowance_expired",
	"sync.import_allowance_revoked",
	// Moving an existing app in: a plan staged (its adopted names and
	// options), a move handed over (its environment, values and Target
	// created) or invalidated by its handover, undone (its Target revoked,
	// the values it wrote removed), discarded before its handover, or
	// expired after 30 days, and an app's values read from a platform with
	// a Connection's credential, before anything uses them.
	"sync.move_discarded",
	"sync.move_expired",
	"sync.move_handover",
	"sync.move_invalidated",
	"sync.move_planned",
	"sync.move_undone",
	"sync.platform_values_read",
	// The host re-pinned the tailnet, reopened tailnet access on its pin,
	// or adopted the tailnet an enrolled node without a pin is on
	// (`varlatchd admin tailnet repin --yes`, step 6.2b).
	"tailnet.repinned",
}

// EventTypes is every audit event type varlatchd records, as
// audit/events.ts AUDIT_EVENT_TYPES lists them (the vectors check the two
// lists are the same). Record refuses any other, but GoOnlyEventTypes.
var EventTypes = []string{
	"audit_export.abandoned",
	"audit_export.changed",
	"audit_export.completed",
	"audit_export.created",
	"audit_export.credential_replaced",
	"audit_export.failing",
	"audit_export.recovered",
	"audit_export.removed",
	"audit_export.stream_started",
	"audit_tombstone.reader_removed",
	"authentication.device_approved",
	"authentication.device_code_locked",
	"authentication.device_code_rejected",
	"authentication.device_collected",
	"authentication.device_denied",
	"authentication.device_requested",
	"authentication.failed",
	"authentication.passkey_confirmed",
	"authentication.passkey_enrollment_started",
	"authorization.denied",
	"bootstrap.completed",
	"bootstrap.grant_issued",
	"capability.denied",
	"capability.exercised",
	"capability.issued",
	"capability.revoked",
	"contract.activated",
	"contract.revision_pushed",
	"credential.issued",
	"credential.revoked",
	"environment.created",
	"environment.deleted",
	"exposure.revocation_confirmed",
	"grant.created",
	"grant.revoked",
	"group.created",
	"group.deleted",
	"group.member_added",
	"group.member_removed",
	"group.updated",
	"identity.created",
	"identity.profile_updated",
	"identity.reactivated",
	"identity.renamed",
	"identity.retired",
	"installation.custody_attested",
	"installation.initialized",
	"installation.public_url_changed",
	"installation.restored",
	"invitation.accepted",
	"invitation.issued",
	"invitation.revoked",
	"membership.removed",
	"membership.role_changed",
	"oidc_binding.created",
	"oidc_binding.revoked",
	"organization.created",
	"organization.deleted",
	"organization.deletion_approved",
	"organization.deletion_cancelled",
	"organization.deletion_scheduled",
	"organization.frozen",
	"organization.renamed",
	"organization.unfrozen",
	"outbound.refused",
	"project.created",
	"project.deleted",
	"project.renamed",
	"recovery.completed",
	"recovery.grant_issued",
	"recovery.identity_reenabled",
	"reenrollment.completed",
	"reenrollment.grant_issued",
	"requirement.created",
	"requirement.revoked",
	"requirement.updated",
	"role.created",
	"role.deleted",
	"role.updated",
	"secret.disclosed",
	"secret.validated",
	"security_control.changed",
	"security_control.reset",
	"security_control.would_block",
	"setup.grant_rejected",
	"sync.connection_checked",
	"sync.connection_created",
	"sync.connection_credential_replaced",
	"sync.connection_revoked",
	"sync.destinations_listed",
	"sync.drift_detected",
	"sync.github_app_installations_listed",
	"sync.github_app_key_rotated",
	"sync.github_app_registered",
	"sync.github_app_registration_abandoned",
	"sync.github_app_registration_refused",
	"sync.github_app_removed",
	"sync.push_attempted",
	"sync.push_result",
	"sync.target_created",
	"sync.target_disabled",
	"sync.target_paused",
	"sync.target_resumed",
	"sync.target_revoked",
	"sync.target_updated",
	"sync.values_decrypted",
	"team.created",
	"team.deleted",
	"team.member_added",
	"team.member_removed",
	"team.project_added",
	"team.project_removed",
	"team.updated",
	"value.deleted",
	"value.disclosed",
	"value.rotation_completed",
	"value.rotation_started",
	"value.validated",
	"value.written",
	"webhook.created",
	"webhook.revoked",
	"webhook.updated",
}
