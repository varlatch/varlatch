// SPDX-License-Identifier: Apache-2.0
export * from "./errors.js";
export type { paths, components, operations } from "./generated/api.js";

import type { components, operations } from "./generated/api.js";

/** Convenience aliases over the generated OpenAPI component schemas. */
export type Organization = components["schemas"]["Organization"];
export type Project = components["schemas"]["Project"];
export type Environment = components["schemas"]["Environment"];
export type Tier = components["schemas"]["Tier"];
export type EnvironmentKind = components["schemas"]["EnvironmentKind"];
export type ContractAuthority = components["schemas"]["ContractAuthority"];
export type ValueVersion = components["schemas"]["ValueVersion"];
export type ValueRotation = components["schemas"]["ValueRotation"];
export type EffectiveConfiguration = components["schemas"]["EffectiveConfiguration"];
export type EffectiveConfigurationItem =
  components["schemas"]["EffectiveConfigurationItem"];
export type ValidationReport = components["schemas"]["ValidationReport"];
export type StateManifest = components["schemas"]["StateManifest"];
export type CallerView = components["schemas"]["CallerView"];
export type StrictRetrieval = components["schemas"]["StrictRetrieval"];
export type DisclosurePurpose = components["schemas"]["DisclosurePurpose"];
export type ContractRevision = components["schemas"]["ContractRevision"];
export type Identity = components["schemas"]["Identity"];
export type Profile = components["schemas"]["Profile"];
/** The caller as its request authenticated it: GET /v1/me (capability identity.whoami). */
export type WhoAmI = components["schemas"]["WhoAmI"];
/** A tailnet listener request's device, or why there is none. */
export type TailnetDevice = components["schemas"]["TailnetDevice"];
export type CreatedIdentity = components["schemas"]["CreatedIdentity"];
export type Invitation = components["schemas"]["Invitation"];
/** A group or team an invitation names, and what acceptance did with it (capability invitations.groups). */
export type InvitationGroup = components["schemas"]["InvitationGroup"];
/** A built-in Organization role: admin, member or viewer. */
export type OrgRole = components["schemas"]["Invitation"]["orgRole"];
export type MemberReview = components["schemas"]["MemberReview"];
export type MemberRemoval = components["schemas"]["MemberRemoval"];
export type OrganizationDeletion = components["schemas"]["OrganizationDeletion"];
/** An incident freeze of an Organization (capability organizations.incident-freeze, ADR-0055). */
export type IncidentFreeze = components["schemas"]["IncidentFreeze"];
/** A Sync Target that resumes pushing when the freeze is lifted. */
export type ResumingTarget = components["schemas"]["ResumingTarget"];
/** GET /v1/organizations/{org}/incident-freeze. */
export type IncidentFreezeState = operations["getIncidentFreeze"]["responses"]["200"]["content"]["application/json"];
/** POST /v1/organizations/{org}/incident-freeze/{freeze}/lift. */
export type IncidentFreezeLift = operations["liftIncidentFreeze"]["responses"]["200"]["content"]["application/json"];
export type ExposureReport = components["schemas"]["ExposureReport"];
export type MachineReach = components["schemas"]["MachineReach"];
export type ReachAction = components["schemas"]["ReachAction"];
export type ExposureConfirmation = components["schemas"]["ExposureConfirmation"];
export type InvitationStatus = components["schemas"]["InvitationStatus"];
export type Action = components["schemas"]["Action"];
export type GrantScope = components["schemas"]["GrantScope"];
export type Grant = components["schemas"]["Grant"];
export type GrantReplacement = components["schemas"]["GrantReplacement"];
export type Role = components["schemas"]["Role"];
export type Group = components["schemas"]["Group"];
export type Requirement = components["schemas"]["Requirement"];
export type RequirementTarget = components["schemas"]["RequirementTarget"];
export type TailnetSelector = components["schemas"]["TailnetSelector"];
export type ConfigItemSearchResult = components["schemas"]["ConfigItemSearchResult"];
export type AuditEvent = components["schemas"]["AuditEvent"];
/** One entry of the audit listing's credentials sidecar (capability audit.attribution). */
export type AuditCredential = components["schemas"]["AuditCredential"];
/** Server-side audit filters (capability audit.filters): the listing's and export's optional query parameters. */
export type AuditEventFilters = Omit<
  NonNullable<operations["listAuditEvents"]["parameters"]["query"]>,
  "limit" | "cursor"
>;
export type Meta = components["schemas"]["Meta"];
export type TailnetEndpoint = components["schemas"]["TailnetEndpoint"];
export type CapabilitySummary = components["schemas"]["Capability"];
export type IssuedCapability = components["schemas"]["IssuedCapability"];
export type IssuedAgentCredential = components["schemas"]["IssuedAgentCredential"];
export type IssuedMachineCredential = components["schemas"]["IssuedMachineCredential"];
export type CapabilityExercise = components["schemas"]["CapabilityExercise"];
export type OneTimeCode = components["schemas"]["OneTimeCode"];
export type EntryLink = components["schemas"]["EntryLink"];
export type EntryLinkInput = components["schemas"]["EntryLinkInput"];
export type EntryLinkStatus = components["schemas"]["EntryLinkStatus"];
export type EntryLinkView = components["schemas"]["EntryLinkView"];
export type ConnectAppInput = components["schemas"]["ConnectAppInput"];
export type ConnectedApp = components["schemas"]["ConnectedApp"];
export type ConnectAppWithTokensInput = components["schemas"]["ConnectAppWithTokensInput"];
export type ConnectedAppWithTokens = components["schemas"]["ConnectedAppWithTokens"];
export type CreatedEntryLink = components["schemas"]["CreatedEntryLink"];
export type OAuthItem = components["schemas"]["OAuthItem"];
export type OAuthGrant = components["schemas"]["OAuthGrant"];
export type OAuthStatus = components["schemas"]["OAuthStatus"];
export type OAuthProviderInput = components["schemas"]["OAuthProviderInput"];
export type OAuthConnection = components["schemas"]["OAuthConnection"];
export type OAuthConnectionInput = components["schemas"]["OAuthConnectionInput"];
export type OAuthConnectionChange = components["schemas"]["OAuthConnectionChange"];
export type OAuthDiscovery = components["schemas"]["OAuthDiscovery"];
export type OAuthAuthorization = components["schemas"]["OAuthAuthorization"];
export type OAuthAuthorizationAnswer = components["schemas"]["OAuthAuthorizationAnswer"];
export type OAuthAuthorizationOutcome = components["schemas"]["OAuthAuthorizationOutcome"];
export type OAuthRefresh = components["schemas"]["OAuthRefresh"];
export type OAuthDisconnection = components["schemas"]["OAuthDisconnection"];
export type Webhook = components["schemas"]["Webhook"];
export type OwnCredential = components["schemas"]["OwnCredential"];
/** A person's passkey with its provenance (capability account.passkeys). */
export type OwnPasskey = components["schemas"]["OwnPasskey"];
export type PasskeyConfirmationOptions = components["schemas"]["PasskeyConfirmationOptions"];
/** Remote renewal (ADR-0074): what the dashboard reads and shows. */
export type MyMachine = components["schemas"]["MyMachine"];
export type MyMachineRemembering = components["schemas"]["MyMachineRemembering"];
export type MyMachineSession = components["schemas"]["MyMachineSession"];
export type PendingRenewal = components["schemas"]["PendingRenewal"];
export type RenewalState = components["schemas"]["RenewalState"];
export type RenewalPage = components["schemas"]["RenewalPage"];
export type ChosenRenewal = components["schemas"]["ChosenRenewal"];
export type RenewalResult = components["schemas"]["RenewalResult"];
export type RenewalEnrollment = components["schemas"]["RenewalEnrollment"];
export type RenewalEnrollmentPage = components["schemas"]["RenewalEnrollmentPage"];
export type RemoteRenewalSettings = components["schemas"]["RemoteRenewalSettings"];
/** The caller's notification URL, host only (capability account.notification-url). */
export type NotificationUrlState = components["schemas"]["NotificationUrlState"];
/** The caller's phone notifications (capability account.push). */
export type PushState = components["schemas"]["PushState"];
export type PushBrowser = components["schemas"]["PushBrowser"];
/** Security Controls (capability security.controls, ADR-0054 Decisions 1 and 2). */
export type SecurityControlName = components["schemas"]["SecurityControlName"];
export type SecurityControlMode = components["schemas"]["SecurityControlMode"];
export type CredentialLifetimeConfig = components["schemas"]["CredentialLifetimeConfig"];
export type SecurityControl = components["schemas"]["SecurityControl"];
export type SecurityControlList = components["schemas"]["SecurityControlList"];
export type SecurityControlChangeInput = components["schemas"]["SecurityControlChangeInput"];
export type SecurityControlChange = components["schemas"]["SecurityControlChange"];
/** What the Security Controls in report mode counted (capability security.report, ADR-0054 Decision 9). */
export type SecurityControlReport = components["schemas"]["SecurityControlReport"];
export type SecurityControlCounts = components["schemas"]["SecurityControlCounts"];
export type SecurityReportEntry = components["schemas"]["SecurityReportEntry"];
export type SecurityReportReason = components["schemas"]["SecurityReportReason"];
/** A step-up approval (Approval Intent, ADR-0054 Decision 3). */
export type Approval = components["schemas"]["Approval"];
export type ApprovalChange = components["schemas"]["ApprovalChange"];
export type ApprovalOptions = components["schemas"]["ApprovalOptions"];
/** The request header that carries an approved step-up approval's id. */
export const APPROVAL_HEADER = "Varlatch-Approval";
/** The Security Controls, in the order they are shown. */
export const SECURITY_CONTROLS = ["requirement-protection", "admin-step-up", "passkey-verification", "credential-lifetime"] as const;
export type IssuedCliCredential = components["schemas"]["IssuedCliCredential"];
export type OidcBinding = components["schemas"]["OidcBinding"];
export type IssuedOidcCredential = components["schemas"]["IssuedOidcCredential"];
export type DeviceSignInStarted = components["schemas"]["DeviceSignInStarted"];
export type DeviceSignInLookup = components["schemas"]["DeviceSignInLookup"];
export type CreatedWebhook = components["schemas"]["CreatedWebhook"];
export type SyncPlatform = components["schemas"]["SyncPlatform"];
export type PlatformConnection = components["schemas"]["PlatformConnection"];
export type GitHubAccount = components["schemas"]["GitHubAccount"];
export type GitHubApp = components["schemas"]["GitHubApp"];
export type GitHubAppRegistrationStart = components["schemas"]["GitHubAppRegistrationStart"];
export type GitHubAppRegistrationRegistered = components["schemas"]["GitHubAppRegistrationRegistered"];
export type GitHubAppRegistrationRefused = components["schemas"]["GitHubAppRegistrationRefused"];
export type GitHubAppRegistrationFailed = components["schemas"]["GitHubAppRegistrationFailed"];
export type GitHubAppImportFailed = components["schemas"]["GitHubAppImportFailed"];
export type GitHubAppInstallation = components["schemas"]["GitHubAppInstallation"];
export type GitHubAppInstallationListing = components["schemas"]["GitHubAppInstallationListing"];
export type AccessCheck = components["schemas"]["AccessCheck"];
export type DestinationOption = components["schemas"]["DestinationOption"];
export type DestinationListing = components["schemas"]["DestinationListing"];
export type SyncTarget = components["schemas"]["SyncTarget"];
export type SyncTargetNote = components["schemas"]["SyncTargetNote"];
export type SyncMapping = components["schemas"]["SyncMapping"];
export type SyncMappingInput = components["schemas"]["SyncMappingInput"];
export type SyncLedgerName = components["schemas"]["SyncLedgerName"];
/** A planned move of an existing Coolify application into a new root environment: names, counts, states and reasons, never a value. */
export type SyncMove = components["schemas"]["SyncMove"];
export type SyncMoveRow = SyncMove["rows"][number];
/** An Undo's answer: the undone move, and per item what Undo did and what Varlatch recorded since the handover. */
export type SyncMoveUndo = components["schemas"]["SyncMoveUndo"];
export type SyncMoveUndoItem = SyncMoveUndo["items"][number];
/** An admin's allowance for a member to move one application in, once. */
export type ImportAllowance = components["schemas"]["ImportAllowance"];

export type InstallationBackups = components["schemas"]["InstallationBackups"];
export type InstallationRelease = components["schemas"]["InstallationRelease"];
export type ReleaseCheckFailure = components["schemas"]["ReleaseCheckFailure"];
/** What the host's check verified of the newer release (ADR-0065 Decision 3). */
export type ReleaseTarget = components["schemas"]["ReleaseTarget"];
export type ReleasePathStep = components["schemas"]["ReleasePathStep"];
/** Several upgrades that one approval covers, in a launcher-managed container. */
export type UpgradePlan = components["schemas"]["UpgradePlan"];
export type ReleaseTargetFailure = components["schemas"]["ReleaseTargetFailure"];
/** One line of the upgrade's pre-flight checklist (ADR-0065 Decision 8). */
export type UpgradePreflightLine = components["schemas"]["UpgradePreflightLine"];
/** An upgrade request from the web app and how far the host got (ADR-0065 phase 2, capability installation.upgrade). */
export type UpgradeRequestState = components["schemas"]["UpgradeRequestState"];
export type InstallationListeners = components["schemas"]["InstallationListeners"];
export type TailnetListenerReport = components["schemas"]["TailnetListenerReport"];
export type ObservedCheck = components["schemas"]["ObservedCheck"];
export type ObservedNode = components["schemas"]["ObservedNode"];
/** Machine credentials never used, idle, or without expiry (capability security.credential-review). */
export type CredentialReview = components["schemas"]["CredentialReview"];
export type ReviewedCredential = components["schemas"]["ReviewedCredential"];
/** Service credentials expiring within 7 days or expired (part of the credential review). */
export type CredentialExpiryReview = components["schemas"]["CredentialExpiryReview"];
export type ExpiringCredential = components["schemas"]["ExpiringCredential"];
/** The approval keys of an Organization's admins (capability security.approval-keys, ADR-0054 Decision 4). */
export type ApprovalKeys = components["schemas"]["ApprovalKeys"];
export type AdminApprovalKeys = components["schemas"]["AdminApprovalKeys"];
export type ApprovalKey = components["schemas"]["ApprovalKey"];
/** The caller's own organization-level permissions (capability organizations.permissions). */
export type OrganizationPermissions = components["schemas"]["OrganizationPermissions"];
/** The caller's own permissions on a Project and each of its live Environments (capability projects.permissions). */
export type ProjectPermissions = components["schemas"]["ProjectPermissions"];
export type EnvironmentPermissions = components["schemas"]["EnvironmentPermissions"];
/** An Organization's audit export to object storage (capability audit.storage-export, ADR-0056). */
export type AuditExport = components["schemas"]["AuditExport"];
export type AuditExportStatus = components["schemas"]["AuditExportStatus"];
export type AuditExportDestination = components["schemas"]["AuditExportDestination"];
export type AuditExportDestinationInput = components["schemas"]["AuditExportDestinationInput"];
export type AuditExportCredentialInput = components["schemas"]["AuditExportCredentialInput"];
export type AuditExportRetention = components["schemas"]["AuditExportRetention"];
export type AuditExportCreateInput = components["schemas"]["AuditExportCreateInput"];
export type AuditExportChangeInput = components["schemas"]["AuditExportChangeInput"];
export type AuditExportCredentialChange = components["schemas"]["AuditExportCredentialChange"];
export type AuditExportCheckInput = components["schemas"]["AuditExportCheckInput"];
export type AuditExportCheck = components["schemas"]["AuditExportCheck"];
export type AuditExportChange = components["schemas"]["AuditExportChange"];
/** An Organization's destinations the outbound policy refuses (capability security.refused-destinations, ADR-0057 Decision 8). */
export type RefusedDestinations = components["schemas"]["RefusedDestinations"];
export type RefusedDestination = components["schemas"]["RefusedDestination"];
export type OutboundDestinationKind = components["schemas"]["OutboundDestinationKind"];
/** The host's outbound allow list and every refused destination (capability installation.outbound). */
export type InstallationOutbound = components["schemas"]["InstallationOutbound"];
export type InstallationRefusedDestination = components["schemas"]["InstallationRefusedDestination"];
/** Client-side replica health (capability installation.replication, ADR-0075). */
export type InstallationReplication = components["schemas"]["InstallationReplication"];
/** The offline watcher's state, read-only (capability installation.watcher, ADR-0072 Decision 7). */
export type InstallationWatcher = components["schemas"]["InstallationWatcher"];
export {
  OUTBOUND_HOST_NOTE,
  OUTBOUND_POLICY_DOCS,
  OUTBOUND_REFUSAL_LABELS,
  OUTBOUND_REFUSAL_MESSAGES,
  OUTBOUND_REFUSAL_REASONS,
  OUTBOUND_REFUSED_GENERIC,
  isOutboundRefusalReason,
  outboundRefusalMessage,
  outboundRefusalText,
  outboundRefusalOfStatus,
  type OutboundRefusalReason,
} from "./outbound.js";
export {
  MAX_TARGETS_PER_ITEM,
  TRANSPORT_OWNED_HEADERS,
  TargetError,
  canonicalTargets,
  describeTargets,
  formatTarget,
  isTransportOwnedHeader,
  jsonPointerTokens,
  parseTarget,
  type Target,
  type TargetKind,
} from "./targets.js";
