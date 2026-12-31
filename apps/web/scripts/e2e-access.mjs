#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
import "../../../scripts/redact-tokens.mjs"; // public CI logs: mask Varlatch tokens in output
import { reporter } from "../../../scripts/conformance/suite-kit.mjs";
/**
 * P3 access E2E: machine identity with one-time credential, default-deny
 * before any Grant, preset Grants compiling to real access, revocation
 * taking effect, invite links, tailnet requirements, My Credentials.
 * Usage: e2e-access.mjs <enroll-url>
 */
import { chromium } from "playwright";
import { watchCsp } from "./e2e-csp.mjs";

const [enrollUrl] = process.argv.slice(2);
if (!enrollUrl?.includes("#")) {
  console.error("Usage: e2e-access.mjs <enroll-url>");
  process.exit(1);
}
const base = new URL(enrollUrl).origin;

const browser = await chromium.launch();
const context = await browser.newContext();
const cspViolations = watchCsp(context);
const page = await context.newPage();
const cdp = await context.newCDPSession(page);
await cdp.send("WebAuthn.enable");
await cdp.send("WebAuthn.addVirtualAuthenticator", {
  options: {
    protocol: "ctap2",
    transport: "internal",
    hasResidentKey: true,
    hasUserVerification: true,
    isUserVerified: true,
    automaticPresenceSimulation: true,
  },
});
const kit = reporter();
const { check, finish } = kit;
page.on("console", (m) => {
  if (m.type() === "error") console.log(`  [browser] ${m.text().slice(0, 140)}`);
});
// The browser's console names a failed request's status, not the request:
// every API answer of 400 or more is logged with its method and path (no
// query), so a failure names the call that caused it.
page.on("response", (r) => {
  if (r.status() < 400) return;
  const url = new URL(r.url());
  if (url.pathname.startsWith("/v1/")) console.log(`  [api] ${r.request().method()} ${url.pathname} ${r.status()}`);
});

const asMachine = (token, path) =>
  fetch(`${base}/v1${path}`, { headers: { Authorization: `Bearer ${token}` } });
// Destructive actions go through an in-app confirmation dialog.
const confirmDialog = async () => {
  await page.waitForSelector('[data-testid="confirm-ok"]', { timeout: 10000 });
  await page.click('[data-testid="confirm-ok"]');
};
// Whether a wait was met in time: a check reports false instead of the
// suite crashing, so the checks after it still report.
const settled = (wait) =>
  wait.then(
    () => true,
    (err) => {
      if (err?.name !== "TimeoutError") throw err;
      return false;
    },
  );
// Saves a requirement's editor: clicks its save and waits for the PATCH's
// answer. The open editor already shows a new tag as a chip, so the row's
// text cannot say the save happened; the answer, then the editor closing,
// can (savedInPlace).
const saveRequirement = async (id) => {
  const [answer] = await Promise.all([
    page.waitForResponse((r) => r.request().method() === "PATCH" && new URL(r.url()).pathname.endsWith(`/requirements/${id}`), {
      timeout: 10000,
    }),
    page.click(`[data-testid="save-requirement-${id}"]`),
  ]);
  return answer;
};
// After an OK save: the review and the editor are gone, and the requirement's
// row (rowSelector) shows text.
const savedInPlace = (id, rowSelector, text) =>
  settled(
    page.waitForFunction(
      ({ id, rowSelector, text }) =>
        !document.querySelector('[data-testid="requirement-review"]') &&
        !document.querySelector(`[data-testid="requirement-editor-${id}"]`) &&
        document.querySelector(rowSelector)?.textContent.includes(text),
      { id, rowSelector, text },
      { timeout: 10000 },
    ),
  );
// Advanced holds three pages of its own: who may do what, roles, network rules.
const openAdvanced = async (part) => {
  await page.click('[data-testid="access-tab-advanced"]');
  await page.click(`[data-testid="access-tab-${part}"]`);
};
const createMachine = async (name, kind, extra = async () => {}) => {
  await page.click('[data-testid="new-machine"]');
  await page.waitForSelector('[data-testid="machine-name"]', { timeout: 10000 });
  await page.fill('[data-testid="machine-name"]', name);
  if (kind) {
    if ((await page.locator(`[data-machine-kind="${kind}"]`).count()) === 0) await page.click('[data-machine-kind="other"]');
    await page.click(`[data-machine-kind="${kind}"]`);
  }
  // What it may read is given in the groups below, not here.
  if (await page.locator('[data-testid="machine-project"]').count()) await page.selectOption('[data-testid="machine-project"]', "none");
  await extra();
  await page.click('[data-testid="create-machine"]');
};

await page.goto(enrollUrl);
await page.click("#enroll");
await page.waitForFunction(
  () => /API credential|failed/.test(document.getElementById("status").textContent),
  null,
  { timeout: 20000 },
);
await page.goto(`${base}/o/acme/access`);
// The Access page is tabbed (?tab=…); Members is the default tab.
await page.waitForSelector('[data-testid="access-tab-machines"]', { timeout: 20000 });
await page.click('[data-testid="access-tab-machines"]');
await page.waitForSelector('[data-testid="machines-section"]', { timeout: 20000 });

// Each group after the first uses its machine, ci-deployer, and its token.
let machineToken;
if (kit.group("machines")) {
  // 1. Machine identity: credential shown exactly once.
  await createMachine("ci-deployer");
  await page.waitForSelector('[data-testid="one-time-credential"]', { timeout: 10000 });
  machineToken = (await page.textContent('[data-testid="one-time-credential-token"]')).trim();
  check("access.one-time-machine-credential-displayed", "one-time machine credential displayed", /^vlt_svc_/.test(machineToken));
  await page.click('[data-testid="dismiss-credential"]');
  check("access.credential-dismissed-not-re-shown", "credential dismissed, not re-shown", (await page.locator('[data-testid="one-time-credential"]').count()) === 0);
  await page.waitForSelector('[data-identity="ci-deployer"]');

  // 1b. Credential TTL + use budget flow through creation and are echoed once.
  await createMachine("budget-runner", null, async () => {
    await page.selectOption('[data-testid="machine-ttl"]', "other");
    await page.fill('[data-testid="machine-ttl-days"]', "1");
    await page.click("text=Limit how often its token can be used");
    await page.fill('[data-testid="machine-max-uses"]', "5");
  });
  await page.waitForSelector('[data-testid="one-time-credential-limits"]', { timeout: 10000 });
  const limitsText = await page.textContent('[data-testid="one-time-credential-limits"]');
  check(
    "access.credential-expiry-use-budget-echoed-creation", "credential expiry and use budget echoed at creation",
    /Works until \d/.test(limitsText) && /5 requests/.test(limitsText),
    limitsText.trim().slice(0, 80),
  );
  await page.click('[data-testid="dismiss-credential"]');
  await page.waitForSelector('[data-identity="budget-runner"]');

  // 1c. Another credential for an existing machine (identity.credentials.issue):
  // named, shown once, listed, authenticating as the machine, revocable alone.
  const deployerId = await page.getAttribute('[data-identity="ci-deployer"]', "data-identity-id");
  await page.click(`[data-testid="machine-credentials-${deployerId}"]`);
  await page.waitForSelector(`[data-testid="issue-credential-${deployerId}"]`, { timeout: 10000 });
  await page.click(`[data-testid="issue-credential-${deployerId}"]`);
  await page.waitForSelector('[data-testid="issue-credential-name"]', { timeout: 10000 });
  await page.fill('[data-testid="issue-credential-name"]', "nightly backup");
  await page.selectOption('[data-testid="issue-credential-ttl"]', "30");
  await page.click('[data-testid="issue-credential-submit"]');
  await page.waitForSelector('[data-testid="issued-credential"]', { timeout: 10000 });
  const issuedToken = (await page.textContent('[data-testid="issued-credential-token"]')).trim();
  check("access.issued-credential-shown-once-new-service", "issued credential shown once, a new service token", /^vlt_svc_/.test(issuedToken) && issuedToken !== machineToken);
  check("access.issued-credential-expiry-echoed", "issued credential's expiry echoed", /Works until \d/.test(await page.textContent('[data-testid="issued-credential-limits"]')));
  await page.click('[data-testid="dismiss-issued-credential"]');
  check("access.issued-credential-dismissed-not-re-shown", "issued credential dismissed, not re-shown", (await page.locator('[data-testid="issued-credential"]').count()) === 0);
  const issuedRow = page.locator(`[data-testid="credentials-panel-${deployerId}"] [data-credential]`, { hasText: "nightly backup" });
  await issuedRow.waitFor({ timeout: 10000 });
  check("access.issued-credential-listed-under-name", "issued credential listed under its name", true);
  const asIssued = await asMachine(issuedToken, "/organizations/acme/projects");
  check("access.issued-credential-authenticates-machine-denied-not", "issued credential authenticates as the machine (denied, not unauthenticated)", asIssued.status === 403, `status ${asIssued.status}`);
  await issuedRow.locator('[data-testid^="revoke-credential-"]').click();
  await confirmDialog();
  await issuedRow.locator("text=revoked").waitFor({ timeout: 10000 });
  const afterIssuedRevoke = await asMachine(issuedToken, "/organizations/acme/projects");
  const firstStillWorks = await asMachine(machineToken, "/organizations/acme/projects");
  check(
    "access.revoking-issued-credential-leaves-first-one", "revoking the issued credential leaves the first one working",
    afterIssuedRevoke.status === 401 && firstStillWorks.status === 403,
    `issued ${afterIssuedRevoke.status}, first ${firstStillWorks.status}`,
  );
  await page.click(`[data-testid="machine-credentials-${deployerId}"]`);

  // 2. Default-deny: zero grants means the machine sees nothing.
  const before = await asMachine(machineToken, "/organizations/acme/projects");
  check("access.machine-denied-before-any-grant", "machine denied before any grant", !before.ok, `status ${before.status}`);
}

if (kit.group("grants")) {
  // 3. Preset grant compiles to real access.
  await openAdvanced("grants");
  await page.waitForSelector('[data-testid="grants-section"]', { timeout: 10000 });
  await page.selectOption('[data-testid="grant-subject"]', { label: "ci-deployer" });
  await page.selectOption('[data-testid="grant-permission"]', "preset:read-config");
  await page.selectOption('[data-testid="grant-scope"]', "org");
  await page.click('[data-testid="create-grant"]');
  await page.waitForSelector('[data-grant-subject="ci-deployer"]', { timeout: 10000 });
  const grantRow = await page.textContent('[data-grant-subject="ci-deployer"]');
  check("access.grant-row-reads-sentence-keeps-actions", "grant row reads as a sentence and keeps its actions", grantRow.includes("See settings, not secrets") && grantRow.includes("project.read"));
  const after = await asMachine(machineToken, "/organizations/acme/projects");
  check("access.machine-can-read-configuration-after-grant", "machine can read configuration after grant", after.ok, `status ${after.status}`);
  const secrets = await fetch(
    `${base}/v1/organizations/acme/projects/api/environments/development/disclosures`,
    { method: "POST", headers: { Authorization: `Bearer ${machineToken}`, "Content-Type": "application/json" }, body: JSON.stringify({ scope: "all-authorized-secrets" }) },
  );
  check("access.read-config-grant-does-not-allow-secret", "read-config grant does NOT allow secret disclosure", !secrets.ok, `status ${secrets.status}`);

  // 4. Revocation takes effect immediately.
  const revokeBtn = page.locator('[data-grant-subject="ci-deployer"] [data-testid^="revoke-grant-"]');
  await revokeBtn.click();
  await confirmDialog();
  await page.waitForFunction(
    () => !document.querySelector('[data-grant-subject="ci-deployer"]'),
    null,
    { timeout: 10000 },
  );
  const revoked = await asMachine(machineToken, "/organizations/acme/projects");
  check("access.machine-denied-after-grant-revocation", "machine denied after grant revocation", !revoked.ok, `status ${revoked.status}`);

  // 4b. Environment-scoped grant: access stops at the environment boundary.
  await page.selectOption('[data-testid="grant-subject"]', { label: "ci-deployer" });
  await page.selectOption('[data-testid="grant-scope"]', { label: "api" });
  await page.selectOption('[data-testid="grant-env-scope"]', "pick");
  await page.waitForSelector('[data-testid="grant-environments"] [data-env="development"]', {
    timeout: 10000,
  });
  await page.click('[data-testid="grant-environments"] [data-env="development"]');
  await page.click('[data-testid="create-grant"]');
  await page.waitForSelector('[data-grant-subject="ci-deployer"]', { timeout: 10000 });
  check(
    "access.environment-scoped-grant-row-lists-selector", "environment-scoped grant row lists its selector",
    (await page.textContent('[data-grant-subject="ci-deployer"]')).includes("development"),
  );
  const devCfg = await asMachine(
    machineToken,
    "/organizations/acme/projects/api/environments/development/effective-configuration",
  );
  check("access.granted-environment-readable", "granted environment readable", devCfg.ok, `status ${devCfg.status}`);
  const prodCfg = await asMachine(
    machineToken,
    "/organizations/acme/projects/api/environments/production/effective-configuration",
  );
  check("access.sibling-environment-denied", "sibling environment still denied", !prodCfg.ok, `status ${prodCfg.status}`);
  await page.locator('[data-grant-subject="ci-deployer"] [data-testid^="revoke-grant-"]').click();
  await confirmDialog();
  await page.waitForFunction(
    () => !document.querySelector('[data-grant-subject="ci-deployer"]'),
    null,
    { timeout: 10000 },
  );
}

if (kit.group("invites")) {
  // 5. Invite link (Members tab).
  await page.click('[data-testid="access-tab-members"]');
  await page.waitForSelector('[data-testid="people-section"]', { timeout: 10000 });
  await page.click('[data-testid="open-invite"]');
  await page.fill('[data-testid="invite-name"]', "Sam");
  await page.click('[data-testid="create-invite"]');
  await page.waitForSelector('[data-testid="invite-url"]', { timeout: 10000 });
  const inviteText = await page.textContent('[data-testid="invite-url"]');
  check("access.invite-link-minted-dashboard-origin", "invite link minted on dashboard origin", inviteText.includes(`${base}/enroll#`));
  // The link enrolls a new person into the Organization: opened in a
  // browser of its own (its own passkey), the enrollment consumes the
  // invitation, and the new person is a member of acme.
  const inviteUrl = ((await page.textContent('[data-testid="invite-url"] p.font-mono')) ?? "").trim();
  const invitee = await browser.newContext();
  const page2 = await invitee.newPage();
  const cdp2 = await invitee.newCDPSession(page2);
  await cdp2.send("WebAuthn.enable");
  await cdp2.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  await page2.goto(inviteUrl);
  if (await page2.isVisible("#name")) await page2.fill("#name", "Sam");
  await page2.click("#enroll");
  await page2.waitForFunction(() => /API credential|failed/.test(document.getElementById("status").textContent), null, { timeout: 20000 });
  const joined = await page2.evaluate(async () => {
    // varlatchd's own browser session checks a CSRF token on every POST
    // under /auth, as the dashboard sends it: read from /auth/session when
    // the server offers one.
    const session = await fetch("/auth/session", { credentials: "include", headers: { Accept: "application/json" } })
      .then((r) => (r.ok ? r.json() : null))
      .catch(() => null);
    const csrf = session && typeof session.csrfToken === "string" ? { "Varlatch-CSRF": session.csrfToken } : {};
    const minted = await fetch("/auth/varlatch-token", { method: "POST", credentials: "include", headers: csrf });
    if (!minted.ok) return `token ${minted.status}`;
    const { token } = await minted.json();
    const res = await fetch("/v1/organizations", { headers: { Authorization: `Bearer ${token}` } });
    return res.ok ? (await res.json()).items.map((o) => o.slug).join(",") : `organizations ${res.status}`;
  });
  const enrolledText = (await page2.textContent("#status")) ?? "";
  const isMember = joined.split(",").includes("acme");
  check("access.invite-link-enrolls-new-member", "invite link enrolls a new member", isMember, isMember ? joined : `${joined}; ${enrolledText.slice(0, 120)}`);
  await invitee.close();
}

if (kit.group("oidc")) {
  // 5b. OIDC federation: bind, list, revoke (Machines tab).
  await page.click('[data-testid="access-tab-machines"]');
  await page.waitForSelector('[data-identity="ci-deployer"]', { timeout: 10000 });
  await page.click('[data-identity="ci-deployer"] [data-testid^="machine-credentials-"]'); // its details: OIDC bindings and tokens
  await page.waitForSelector('[data-testid="oidc-section"]', { timeout: 10000 });
  await page.click('[data-testid="add-oidc-binding"]');
  await page.fill('[data-testid="oidc-issuer"]', "https://token.actions.githubusercontent.com");
  await page.fill('[data-testid="oidc-audience"]', "varlatch");
  await page.fill('[data-testid="oidc-subject"]', "repo:acme/api:*");
  await page.click('[data-testid="create-oidc-binding"]');
  await page.waitForSelector('[data-oidc-binding="repo:acme/api:*"]', { timeout: 10000 });
  check(
    "access.oidc-binding-listed-issuer", "oidc binding listed with issuer",
    (await page.textContent('[data-oidc-binding="repo:acme/api:*"]')).includes(
      "token.actions.githubusercontent.com",
    ),
  );
  await page.locator('[data-oidc-binding="repo:acme/api:*"] [data-testid^="revoke-oidc-"]').click();
  await confirmDialog();
  await page.waitForFunction(
    () => document.querySelectorAll('[data-oidc-binding="repo:acme/api:*"]').length === 0,
    null,
    { timeout: 10000 },
  );
  check("access.oidc-binding-revoked-dashboard", "oidc binding revoked from dashboard", true);
}

if (kit.group("roles-groups-teams")) {
  // 5c. Roles, Groups, Teams (ADR-0028): reuse compiles to real access.
  // ci-deployer is back to default-deny here (prior grants were revoked).
  const denyBefore = await asMachine(machineToken, "/organizations/acme/projects");
  check("access.machine-denied-before-role-group-grant", "machine denied before role/group grant", !denyBefore.ok);

  await openAdvanced("roles");
  await page.waitForSelector('[data-testid="roles-section"]', { timeout: 10000 });
  await page.click('[data-testid="new-role"]');
  await page.fill('[data-testid="role-name"]', "reader-role");
  await page.click('[data-testid="role-actions"] summary');
  await page.click('[data-role-action="organization.read"]');
  await page.click('[data-role-action="project.read"]');
  await page.click('[data-testid="create-role"]');
  await page.waitForSelector('[data-role="reader-role"]', { timeout: 10000 });
  check("access.custom-role-created", "custom role created", true);

  await page.click('[data-testid="new-group"]');
  await page.fill('[data-testid="group-name"]', "readers");
  await page.click('[data-testid="create-group"]');
  await page.waitForSelector('[data-group="readers"]', { timeout: 10000 });
  await page.click('[data-group="readers"] [data-testid^="expand-group-"]'); // membership editor
  await page.locator('[data-group="readers"] select[data-testid^="member-select-"]').selectOption({ label: "ci-deployer" });
  await page.locator('[data-group="readers"] [data-testid^="add-member-"]').click();
  await page.waitForSelector('[data-group="readers"] [data-member="ci-deployer"]', { timeout: 10000 });
  check("access.identity-added-group", "identity added to group", true);

  // Grant the group the custom role, org-wide (Grants tab). Reset the scope
  // explicitly — the form may retain state from the earlier grant.
  await openAdvanced("grants");
  await page.waitForSelector('[data-testid="grants-section"]', { timeout: 10000 });
  await page.selectOption('[data-testid="grant-scope"]', "org");
  await page.selectOption('[data-testid="grant-subject"]', { label: "readers" });
  await page.selectOption('[data-testid="grant-permission"]', { label: "reader-role" });
  await page.click('[data-testid="create-grant"]');
  await page.waitForSelector('[data-grant-subject="readers"]', { timeout: 10000 });
  const groupGrantRow = await page.textContent('[data-grant-subject="readers"]');
  check("access.group-role-grant-lists-role", "group+role grant lists the role", groupGrantRow.includes("reader-role"));

  const allowAfter = await asMachine(machineToken, "/organizations/acme/projects");
  check("access.group-member-inherits-role-granted-access", "group member inherits role-granted access", allowAfter.ok, `status ${allowAfter.status}`);

  // 5c-bis. Role edit (ADR-0029): editing the role re-points the untouched
  // grant on the next authorization decision — no revoke window, no churn.
  await openAdvanced("roles");
  await page.waitForSelector('[data-role="reader-role"]', { timeout: 10000 });
  await page.locator('[data-role="reader-role"] [data-testid^="open-role-"]').click();
  if ((await page.locator('[data-testid="role-actions"][open]').count()) === 0) await page.click('[data-testid="role-actions"] summary');
  await page.locator('[data-testid="role-drawer"] [data-edit-action="project.read"]').click(); // toggle off
  await page.locator('[data-testid="role-drawer"] [data-testid^="save-role-"]').click();
  await page.waitForFunction(
    () => {
      const row = document.querySelector('[data-role="reader-role"]');
      // The editor closes on save; the row then lists only the current actions.
      return row && !row.querySelector('[data-edit-action]') && !row.textContent.includes("project.read");
    },
    null,
    { timeout: 10000 },
  );
  const narrowed = await asMachine(machineToken, "/organizations/acme/projects");
  check("access.removing-action-role-narrows-member-immediately", "removing an action from the role narrows the member immediately", !narrowed.ok, `status ${narrowed.status}`);
  await page.locator('[data-role="reader-role"] [data-testid^="open-role-"]').click();
  if ((await page.locator('[data-testid="role-actions"][open]').count()) === 0) await page.click('[data-testid="role-actions"] summary');
  await page.locator('[data-testid="role-drawer"] [data-edit-action="project.read"]').click(); // toggle back on
  await page.locator('[data-testid="role-drawer"] [data-testid^="save-role-"]').click();
  await page.waitForFunction(
    () => {
      const row = document.querySelector('[data-role="reader-role"]');
      return row && !row.querySelector('[data-edit-action]') && row.textContent.includes("project.read");
    },
    null,
    { timeout: 10000 },
  );
  const widened = await asMachine(machineToken, "/organizations/acme/projects");
  check("access.adding-action-back-widens-without-touching", "adding the action back widens without touching the grant", widened.ok, `status ${widened.status}`);

  // Team CRUD: create, own a project.
  await page.click('[data-testid="new-team"]');
  await page.fill('[data-testid="team-name"]', "backend");
  await page.click('[data-testid="create-team"]');
  await page.waitForSelector('[data-team="backend"]', { timeout: 10000 });
  await page.click('[data-team="backend"] [data-testid^="expand-team-"]'); // members and projects
  await page.locator('[data-team="backend"] select[data-testid^="project-select-"]').selectOption({ label: "api" });
  await page.locator('[data-team="backend"] [data-testid^="add-project-"]').click();
  await page.waitForSelector('[data-team="backend"] [data-owned-project="api"]', { timeout: 10000 });
  check("access.team-owns-project", "team owns a project", true);

  // Restore default-deny for the sections that follow (Grants tab).
  await openAdvanced("grants");
  await page.waitForSelector('[data-grant-subject="readers"]', { timeout: 10000 });
  await page.locator('[data-grant-subject="readers"] [data-testid^="revoke-grant-"]').click();
  await confirmDialog();
  await page.waitForFunction(
    () => !document.querySelector('[data-grant-subject="readers"]'),
    null,
    { timeout: 10000 },
  );
  const denyAfterRevoke = await asMachine(machineToken, "/organizations/acme/projects");
  check("access.revoking-group-grant-denies-member-again", "revoking the group grant denies the member again", !denyAfterRevoke.ok);

  // 5d. Grant replace (ADR-0029): "editing" a grant keeps subject and scope
  // and atomically swaps the permission — one operation, linked audit events.
  await page.selectOption('[data-testid="grant-subject"]', { label: "ci-deployer" });
  await page.selectOption('[data-testid="grant-permission"]', "preset:read-config");
  await page.selectOption('[data-testid="grant-scope"]', "org");
  await page.click('[data-testid="create-grant"]');
  await page.waitForSelector('[data-grant-subject="ci-deployer"]', { timeout: 10000 });
  const editGrant = page.locator('[data-grant-subject="ci-deployer"] [data-testid^="edit-grant-"]');
  const replacedId = (await editGrant.getAttribute("data-testid")).slice("edit-grant-".length);
  await editGrant.click();
  await page.waitForSelector('[data-testid^="grant-editor-"]', { timeout: 10000 });
  await page
    .locator('select[data-testid^="edit-grant-role-"]')
    .selectOption({ label: "reader-role" });
  // The open editor's role picker holds "reader-role" as text, so the row's
  // text alone cannot say the grant was replaced: wait for the replace's
  // answer, then for the old grant's row to give way to its successor's.
  // (Waiting on the text once let the next step revoke the old, already
  // replaced grant: 404, and the row never went.)
  const [replaced] = await Promise.all([
    page.waitForResponse(
      (r) => r.request().method() === "POST" && new URL(r.url()).pathname.endsWith(`/grants/${replacedId}/replace`),
      { timeout: 10000 },
    ),
    page.locator('[data-testid^="save-grant-"]').click(),
  ]);
  // A refused replace leaves the old row: reported, not waited for.
  const successorShown =
    replaced.status() === 201 &&
    (await settled(
      page.waitForFunction(
        (old) => {
          const subject = document.querySelector('[data-grant-subject="ci-deployer"]');
          const rows = subject ? [...subject.querySelectorAll('[data-testid^="revoke-grant-"]')] : [];
          return (
            subject &&
            !subject.querySelector('[data-testid^="grant-editor-"]') &&
            rows.length === 1 &&
            rows[0].getAttribute("data-testid") !== `revoke-grant-${old}` &&
            subject.textContent.includes("reader-role")
          );
        },
        replacedId,
        { timeout: 10000 },
      ),
    ));
  check(
    "access.replaced-grant-row-now-cites-role", "replaced grant row now cites the role",
    successorShown,
    `replace ${replaced.status()}${replaced.status() === 201 && !successorShown ? ", the successor's row did not show in 10 s" : ""}`,
  );
  const replacedAccess = await asMachine(machineToken, "/organizations/acme/projects");
  check("access.successor-grant-authorizes-via-role", "successor grant authorizes via the role", replacedAccess.ok, `status ${replacedAccess.status}`);
  await page.locator('[data-grant-subject="ci-deployer"] [data-testid^="revoke-grant-"]').click();
  await confirmDialog();
  await page.waitForFunction(
    () => !document.querySelector('[data-grant-subject="ci-deployer"]'),
    null,
    { timeout: 10000 },
  );

  // 5e. Group and team renames happen in place (ADR-0029) — same id, members
  // and owned projects intact. (Roles & teams tab; expansion state was reset
  // by tab switches, so the team is re-expanded before asserting ownership.)
  await openAdvanced("roles");
  await page.waitForSelector('[data-group="readers"]', { timeout: 10000 });
  await page.locator('[data-group="readers"] button[aria-label="Actions for readers"]').click();
  await page.locator('[data-testid^="rename-group-"]').click();
  await page.fill('[data-testid="prompt-input"]', "viewers");
  await page.click('[data-testid="prompt-ok"]');
  await page.waitForSelector('[data-group="viewers"]', { timeout: 10000 });
  check("access.group-renamed-place", "group renamed in place", true);
  await page.locator('[data-team="backend"] button[aria-label="Actions for backend"]').click();
  await page.locator('[data-testid^="rename-team-"]').click();
  await page.fill('[data-testid="prompt-input"]', "platform");
  await page.click('[data-testid="prompt-ok"]');
  await page.waitForSelector('[data-team="platform"]', { timeout: 10000 });
  if ((await page.locator('[data-team="platform"] [data-owned-project]').count()) === 0) {
    await page.click('[data-team="platform"] [data-testid^="expand-team-"]'); // list owned projects
  }
  await page.waitForSelector('[data-team="platform"] [data-owned-project="api"]', { timeout: 10000 });
  check(
    "access.team-renamed-place-owning-project", "team renamed in place, still owning its project",
    (await page.locator('[data-team="platform"] [data-owned-project="api"]').count()) === 1,
  );
}

if (kit.group("requirements")) {
  // 6. Tailnet requirement (Advanced, Network rules), created with the full editor.
  await openAdvanced("rules");
  await page.waitForSelector('[data-testid="requirements-section"]', { timeout: 10000 });
  await page.click('[data-testid="add-requirement"]');
  await page.fill('[data-testid="req-tailnet"]', "example.ts.net");
  await page.fill('[data-testid="req-tags-input"]', "tag:prod");
  await page.press('[data-testid="req-tags-input"]', "Enter");
  await page.click('[data-testid="create-requirement"]');
  await page.waitForSelector('[data-requirement]', { timeout: 10000 });
  check("access.tailnet-requirement-listed", "tailnet requirement listed", (await page.textContent('[data-requirement]')).includes("example.ts.net"));

  // 6b. Requirement edit (ADR-0029): an added tag loosens, so it is saved only
  // after a review that names the scope and the change, and an explicit
  // confirmation. Loosening is exactly as audited as tightening.
  const firstReq = await page.getAttribute("[data-requirement]", "data-requirement");
  await page.click(`[data-testid="edit-requirement-${firstReq}"]`);
  await page.fill('[data-testid="req-tags-input"]', "tag:ci");
  await page.press('[data-testid="req-tags-input"]', "Enter");
  await page.click(`[data-testid="review-requirement-${firstReq}"]`);
  await page.waitForSelector('[data-testid="requirement-review"]', { timeout: 10000 });
  const reviewText = await page.textContent('[data-testid="requirement-review"]');
  check(
    "access.loosening-edit-reviewed-scope-before-after", "a loosening edit is reviewed with its scope, before and after",
    reviewText.includes("the production tier") && reviewText.includes("Devices tagged tag:ci") && reviewText.includes("Loosen and save"),
    reviewText.slice(0, 300),
  );
  const savedRequirement = await saveRequirement(firstReq);
  check(
    "access.requirement-selector-edited-place-after-confirmation", "requirement selector edited in place after confirmation",
    savedRequirement.ok() && (await savedInPlace(firstReq, `[data-requirement="${firstReq}"]`, "tag:ci")),
    `PATCH ${savedRequirement.status()}`,
  );

  // 6c. A requirement scoped to one Environment with devices pinned by node ID
  // (as the API allows) is shown in full and now edited in the dashboard:
  // every field it does not change survives the save.
  const asHuman = (method, path, body) =>
    page.evaluate(
      async ({ method, path, body }) => {
        // varlatchd's own browser session checks a CSRF token on every POST
        // under /auth, as the dashboard sends it (lib/varlatchdSession.ts):
        // read from /auth/session when the server offers one.
        const session = await fetch("/auth/session", { credentials: "include", headers: { Accept: "application/json" } })
          .then((r) => (r.ok ? r.json() : null))
          .catch(() => null);
        const csrf = session && typeof session.csrfToken === "string" ? { "Varlatch-CSRF": session.csrfToken } : {};
        const { token } = await (await fetch("/auth/varlatch-token", { method: "POST", credentials: "include", headers: csrf })).json();
        const res = await fetch(`/v1${path}`, {
          method,
          headers: { Authorization: `Bearer ${token}`, ...(body ? { "Content-Type": "application/json" } : {}) },
          ...(body ? { body: JSON.stringify(body) } : {}),
        });
        return { status: res.status, json: res.status === 204 ? null : await res.json() };
      },
      { method, path, body },
    );
  const requirementNow = async (id) => (await asHuman("GET", "/organizations/acme/requirements")).json.items.find((r) => r.id === id);
  // The server stores target and selector as jsonb, which reorders keys: compare values, not key order.
  const canonical = (v) =>
    JSON.stringify(v, (_k, x) => (x && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => a.localeCompare(b))) : x));
  const prodEnv = await asHuman("GET", "/organizations/acme/projects/api/environments/production");
  const pinned = await asHuman("POST", "/organizations/acme/requirements", {
    kind: "tailnet",
    target: { kind: "environments", environmentIds: [prodEnv.json.id] },
    selector: { tailnet: "example.ts.net", nodes: ["nE2eDevice1CNTRL"] },
  });
  check("access.device-pinned-requirement-created-through-api", "device-pinned requirement created through the API", pinned.status === 201, `status ${pinned.status}`);
  await page.reload();
  await page.waitForSelector('[data-testid="access-tab-advanced"]', { timeout: 20000 });
  await openAdvanced("rules");
  const pinnedRow = `[data-requirement="${pinned.json.id}"]`;
  await page.waitForSelector(`${pinnedRow} [data-target-environment]`, { timeout: 10000 });
  const pinnedText = await page.textContent(pinnedRow);
  check(
    "access.device-pinned-requirement-names-environment-device", "device-pinned requirement names its environment and device",
    pinnedText.includes("api / production") && pinnedText.includes("nE2eDevice1CNTRL"),
    pinnedText,
  );
  await page.click(`[data-testid="edit-requirement-${pinned.json.id}"]`);
  await page.fill('[data-testid="req-tags-input"]', "tag:e2e");
  await page.press('[data-testid="req-tags-input"]', "Enter");
  await page.click(`[data-testid="review-requirement-${pinned.json.id}"]`);
  await page.waitForSelector('[data-testid="requirement-review"]', { timeout: 10000 });
  check(
    "access.review-names-environment-change-applies", "the review names the environment the change applies to",
    (await page.textContent('[data-testid="requirement-review"]')).includes("api / production (and environments derived from it)"),
  );
  // The editor opens inside the row, where the new tag is already a chip:
  // read the server only after the save's answer and the editor closing.
  const savedPinned = await saveRequirement(pinned.json.id);
  const pinnedSaved = savedPinned.ok() && (await savedInPlace(pinned.json.id, pinnedRow, "tag:e2e"));
  if (!pinnedSaved) console.log(`  the pinned requirement's save: PATCH ${savedPinned.status()}, editor closed ${pinnedSaved}`);
  const afterEdit = await requirementNow(pinned.json.id);
  check(
    "access.editing-keeps-environment-target-pinned-device", "editing keeps the environment target and the pinned device",
    canonical(afterEdit.target) === canonical({ kind: "environments", environmentIds: [prodEnv.json.id] }) &&
      canonical(afterEdit.selector) === canonical({ tailnet: "example.ts.net", nodes: ["nE2eDevice1CNTRL"], tags: ["tag:e2e"] }),
    JSON.stringify(afterEdit),
  );

  // 6d. A concurrent change invalidates an edit in progress: nothing from the
  // stale edit is saved, and the editor starts over from the current version.
  await page.click(`[data-testid="edit-requirement-${pinned.json.id}"]`);
  await page.fill('[data-testid="req-users-input"]', "late@example.com");
  await page.press('[data-testid="req-users-input"]', "Enter");
  const concurrent = await asHuman("PATCH", `/organizations/acme/requirements/${pinned.json.id}`, {
    expectedVersion: afterEdit.version,
    selector: { tailnet: "example.ts.net", nodes: ["nE2eDevice1CNTRL"], tags: ["tag:e2e", "tag:other"] },
  });
  check("access.concurrent-change-through-api", "concurrent change through the API", concurrent.status === 200, `status ${concurrent.status}`);
  // Either the live update arrives first (the form shows the conflict), or
  // the save is refused with VERSION_CONFLICT. The live update can also land
  // between these steps: it closes the review, and the button being clicked
  // goes away with it. A click that fails only because the conflict took its
  // place is that outcome, not a failure.
  const reviewButton = `[data-testid="review-requirement-${pinned.json.id}"]`;
  const conflictShown = async () => (await page.locator('[data-testid="requirement-conflict"]').count()) > 0;
  const clickUnlessConflict = (selector) =>
    page.click(selector, { timeout: 5000 }).catch(async (err) => {
      if (!(await conflictShown())) throw err;
    });
  await page.waitForTimeout(1500);
  if (!(await conflictShown()) && !(await page.isDisabled(reviewButton))) {
    await clickUnlessConflict(reviewButton);
    if (!(await conflictShown()) && (await page.locator('[data-testid="requirement-review"]').count())) {
      await clickUnlessConflict(`[data-testid="save-requirement-${pinned.json.id}"]`);
    }
  }
  await page.waitForSelector('[data-testid="requirement-conflict"]', { timeout: 10000 });
  check("access.review-confirmation-gone", "the review and its confirmation are gone", (await page.locator('[data-testid="requirement-review"]').count()) === 0);
  const afterConflict = await requirementNow(pinned.json.id);
  check(
    "access.nothing-stale-edit-was-saved", "nothing from the stale edit was saved",
    !JSON.stringify(afterConflict.selector).includes("late@example.com") && afterConflict.selector.tags.includes("tag:other"),
    JSON.stringify(afterConflict.selector),
  );
  await page.waitForSelector('[data-testid="requirement-start-over"]:not([disabled])', { timeout: 10000 });
  await page.click('[data-testid="requirement-start-over"]');
  await page.waitForSelector('[data-testid="req-tags"] [data-entry="tag:other"]', { timeout: 10000 });
  check(
    "access.starting-over-loads-current-version", "starting over loads the current version",
    (await page.locator('[data-testid="requirement-conflict"]').count()) === 0 &&
      (await page.locator('[data-testid="req-users"] [data-entry="late@example.com"]').count()) === 0,
  );
  await page.click(`[data-requirement="${pinned.json.id}"] button:has-text("Cancel")`);
  const removed = await asHuman("DELETE", `/organizations/acme/requirements/${pinned.json.id}`);
  check("access.device-pinned-requirement-removed", "device-pinned requirement removed", removed.status === 204, `status ${removed.status}`);
}

if (kit.group("capabilities")) {
  // 7. Broker capabilities (ADR-0022): oversight list + revoke-from-dashboard.
  // Broker/agent identities are created on the Machines tab first.
  await page.click('[data-testid="access-tab-machines"]');
  await page.waitForSelector('[data-testid="machines-section"]', { timeout: 10000 });
  await createMachine("ui-broker", "broker");
  await page.waitForSelector('[data-testid="one-time-credential"]', { timeout: 10000 });
  const brokerToken = (await page.textContent('[data-testid="one-time-credential-token"]')).trim();
  await page.click('[data-testid="dismiss-credential"]');
  await createMachine("ui-agent", "agent");
  await page.waitForSelector('[data-identity="ui-agent"]', { timeout: 10000 });
  const agentId = await page.getAttribute('[data-identity="ui-agent"]', "data-identity-id");

  const capRes = await fetch(
    `${base}/v1/organizations/acme/projects/api/environments/development/capabilities`,
    {
      method: "POST",
      headers: { Authorization: `Bearer ${brokerToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        agentIdentityId: agentId,
        items: ["DATABASE_URL"],
        destinations: ["api.example.com"],
        targets: { DATABASE_URL: ["header:authorization"] },
        ttlSeconds: 600,
        runId: "run_ui_e2e",
      }),
    },
  );
  const cap = await capRes.json();
  check("access.broker-issued-capability-ui-test", "broker issued a capability for the UI test", capRes.status === 201, `status ${capRes.status}`);

  await page.reload();
  await page.waitForSelector('[data-testid="access-tab-advanced"]', { timeout: 20000 });
  await openAdvanced("rules");
  await page.waitForSelector('[data-testid="capabilities-section"]', { timeout: 20000 });
  await page.selectOption('[data-testid="capability-project"]', "api");
  await page.selectOption('[data-testid="capability-environment"]', "development");
  await page.waitForSelector(`[data-capability="${cap.id}"]`, { timeout: 10000 });
  const capRow = await page.textContent(`[data-capability="${cap.id}"]`);
  check(
    "access.capability-row-shows-agent-broker-items", "capability row shows agent, broker, items, destination, run",
    capRow.includes("ui-agent") &&
      capRow.includes("ui-broker") &&
      capRow.includes("DATABASE_URL") &&
      capRow.includes("api.example.com:443") &&
      capRow.includes("run_ui_e2e"),
  );
  await page.click(`[data-testid="revoke-capability-${cap.id}"]`);
  await confirmDialog();
  await page.waitForFunction(
    (id) => document.querySelector(`[data-capability="${id}"]`)?.textContent.includes("revoked"),
    cap.id,
    { timeout: 10000 },
  );
  check("access.capability-revoked-dashboard", "capability revoked from the dashboard", true);
  const postRevoke = await fetch(
    `${base}/v1/organizations/acme/projects/api/environments/development/capabilities/${cap.id}/exercises`,
    {
      method: "POST",
      headers: { Authorization: `Bearer ${brokerToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        capabilitySecret: cap.secret,
        destination: { host: "api.example.com", port: 443 },
        placements: [{ item: "DATABASE_URL", target: "header:authorization" }],
      }),
    },
  );
  check("access.dashboard-revocation-denies-next-exercise", "dashboard revocation denies the next exercise", postRevoke.status === 403, `status ${postRevoke.status}`);
}

// 8. My credentials: current session visible and marked.
await page.goto(`${base}/credentials`);
await page.waitForSelector('[data-testid="credentials-list"]', { timeout: 20000 });
// The list renders before its rows load; wait for the marker, not the box.
const marked = await page
  .waitForFunction(() => document.querySelector('[data-testid="credentials-list"]')?.textContent?.includes("you are here"), null, { timeout: 20000 })
  .then(() => true, () => false);
check("access.own-credential-listed-session-marker", "own credential listed with session marker", marked);

check("access.no-content-security-policy-violations", "no Content-Security-Policy violations", cspViolations.length === 0, cspViolations.slice(0, 3).join(" | "));
await browser.close();
finish();
