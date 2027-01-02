#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
import "../../../scripts/redact-tokens.mjs"; // public CI logs: mask Varlatch tokens in output
import { pageRequestPacer, reporter } from "../../../scripts/conformance/suite-kit.mjs";
/**
 * Values E2E (design R2 critical cases) on the project values grid and the
 * environment page: cell states, non-secret values shown and Secrets masked,
 * audited reveals with requested sets (per column, per item, reveal-all and
 * the ?reveal=1 deep link) without over-disclosure, inline edits and the
 * add row -> review -> atomic save, production checkbox, blind overwrite,
 * change-set conflict rejection with drafts kept, references, dual-phase
 * rotation, non-secret .env export, and deleting an environment.
 * Usage: e2e-values.mjs <enroll-url> <api-bearer-for-conflict-writes>
 */
import { readFileSync } from "node:fs";
import { watchCsp } from "./e2e-csp.mjs";
import { chromium } from "playwright";

const [enrollUrl, apiToken] = process.argv.slice(2);
if (!enrollUrl?.includes("#") || !apiToken) {
  console.error("Usage: e2e-values.mjs <enroll-url> <api-token>");
  process.exit(1);
}
const base = new URL(enrollUrl).origin;

const browser = await chromium.launch();
const context = await browser.newContext();
const cspViolations = watchCsp(context);
// Every page load fans out into many API requests: the suite paces itself
// so that no window of the server's holds more than its share.
const pacer = pageRequestPacer(context, base);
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

// Watch disclosure responses to prove no over-disclosure. The push must be
// synchronous with the response event: fetching the body first (res.json())
// costs an extra CDP round-trip, so the page can render the revealed value
// while the counter still lags — a race that flakes on slow CI runners.
const disclosures = [];
const disclosureRequests = [];
page.on("response", (res) => {
  if (res.url().includes("/disclosures") && res.status() === 200) {
    disclosures.push(res.json().catch(() => null));
  }
});
page.on("request", (req) => {
  if (req.url().includes("/disclosures") && req.method() === "POST") {
    disclosureRequests.push(JSON.parse(req.postData() ?? "{}"));
  }
});
// Bounded wait for an expected count; event delivery is still asynchronous.
const untilDisclosures = async (n, ms = 5000) => {
  const t0 = Date.now();
  while (disclosures.length < n && Date.now() - t0 < ms) {
    await new Promise((r) => setTimeout(r, 50));
  }
};


const apiJson = (path, method, body) => {
  pacer.note();
  return fetch(`${base}${path}`, {
    method,
    headers: { Authorization: `Bearer ${apiToken}`, "Content-Type": "application/json" },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
};
const API = "/v1/organizations/acme/projects/api";
const cellSel = (name, env, state) => `[data-cell="${name}:${env}:${state}"]`;
const cellText = async (name, env, state = "set") => (await page.textContent(cellSel(name, env, state))) ?? "";
const rowText = async (name) => (await page.textContent(`[data-row="${name}"]`)) ?? "";
const waitText = (selector, text, timeout = 10000) =>
  page.waitForFunction(
    ([s, t]) => document.querySelector(s)?.textContent.includes(t),
    [selector, text],
    { timeout },
  );

// Enroll + land in the shell.
await pacer.goto(page, enrollUrl);
await page.click("#enroll");
await page.waitForFunction(
  () => /API credential|failed/.test(document.getElementById("status").textContent),
  null,
  { timeout: 20000 },
);
await pacer.goto(page, `${base}/o/acme/p/api`);

// 1. Grid states from contract + presence metadata; non-secret values shown, Secrets masked.
await page.waitForSelector('[data-testid="matrix"]', { timeout: 20000 });
await page.waitForSelector(cellSel("DATABASE_URL", "development", "set"), { timeout: 20000 });
const cell = (sel) => page.locator(`[data-cell="${sel}"]`).count();
check("values.grid-set-cell", "grid: set cell", (await cell("DATABASE_URL:development:set")) === 1);
check("values.grid-missing-required-production", "grid: missing-required in production", (await cell("DATABASE_URL:production:missing_required")) === 1);
check("values.grid-covered-by-default", "grid: covered-by-default", (await cell("PORT:production:covered_by_default")) === 1);
check("values.grid-unset-optional", "grid: unset-optional", (await cell("API_KEY:development:unset_optional")) === 1);
check("values.grid-shows-non-secret-value", "grid shows the non-secret value", (await cellText("PORT", "development")).includes("3000"));
const maskedCell = await cellText("DATABASE_URL", "development");
check("values.grid-masks-secret", "grid masks the secret", maskedCell.includes("••••") && !maskedCell.includes("postgres://"), maskedCell);
check(
  "values.column-status-counts-what-missing", "column status counts what is missing",
  ((await page.textContent('[data-testid="column-status-production"]')) ?? "").includes("missing"),
);

// 2. Per-column reveal is audited and requests exactly that column's set Secrets.
await page.click('[data-testid="reveal-column-development"]');
await waitText(cellSel("DATABASE_URL", "development", "set"), "postgres://");
await untilDisclosures(1);
const columnDisclosure = await disclosures[0];
check(
  "values.column-reveal-requests-discloses-only-column", "column reveal requests and discloses only that column's secrets",
  disclosures.length === 1 &&
    JSON.stringify(disclosureRequests[0]?.items) === JSON.stringify(["DATABASE_URL"]) &&
    columnDisclosure.items.map((i) => i.name).join(",") === "DATABASE_URL",
  JSON.stringify({ request: disclosureRequests[0], items: columnDisclosure?.items.map((i) => i.name) }),
);
check("values.disclosure-notice-shown", "disclosure notice shown", (await page.locator('[data-testid="disclosure-notice"]').count()) === 1);
await page.click('[data-testid="mask-all"]');
check("values.mask-all-hides-plaintext-again", "mask all hides the plaintext again", (await cellText("DATABASE_URL", "development")).includes("••••"));

// 3. Inline cell edit + add row -> review -> atomic save (dev: no confirmation).
await page.click(cellSel("PORT", "development", "set"));
await page.fill('[data-testid="cell-editor"]', "4000");
await page.keyboard.press("Enter");
await page.fill('[data-testid="add-name"]', "NEW_FLAG");
await page.selectOption('[data-testid="add-env"]', "development");
// At least 8 bytes: later suites `varlatch run` this environment, and in an
// assisted (coding agent) session the CLI refuses Secrets too short to mask.
await page.fill('[data-testid="add-value"]', "flag-enabled");
await page.click('[data-testid="add-item"]');
check("values.save-bar-counts-drafts", "save bar counts drafts", ((await page.textContent('[data-testid="dirty-count"]')) ?? "").includes("2 unsaved changes"));
check("values.edited-cell-marked", "edited cell is marked", (await cellText("PORT", "development")).includes("edited"));
await page.click('[data-testid="review-save"]');
await page.waitForSelector('[data-testid="review-dialog"]');
const reviewPort = (await page.textContent('[data-review-item="PORT"]')) ?? "";
const reviewFlag = (await page.textContent('[data-review-item="NEW_FLAG"]')) ?? "";
check("values.review-shows-old-new-non-secret", "review shows old -> new for a non-secret", reviewPort.includes("3000") && reviewPort.includes("4000"), reviewPort);
check("values.review-hides-new-secret-value", "review hides a new secret's value", reviewFlag.includes("hidden") && !reviewFlag.includes("flag-enabled"), reviewFlag);
await page.click('[data-testid="commit-changes"]');
await waitText(cellSel("PORT", "development", "set"), "4000");
await page.waitForSelector('[data-testid="dirty-count"]', { state: "detached", timeout: 10000 });
check("values.change-set-committed-grid", "change set committed from the grid", !(await cellText("PORT", "development")).includes("edited"));

// 4. Environment page: non-sensitive visible, Secret masked.
await pacer.goto(page, `${base}/o/acme/p/api/e/development`);
await page.waitForSelector('[data-testid="values-table"]', { timeout: 20000 });
await page.waitForSelector('[data-row="PORT"]');
check("values.non-sensitive-value-visible", "non-sensitive value visible", (await rowText("PORT")).includes("4000"));
check("values.secret-masked-default", "secret masked by default", (await rowText("DATABASE_URL")).includes("••••"));
// The filtered audit log's own checks (listAuditEvents).
if (kit.runs("values.row-says-value-last-changed-filtered")) {
  const changedShown = await page
    .waitForFunction(() => document.querySelector('[data-row="PORT"]')?.textContent.includes("changed"), null, { timeout: 10000 })
    .then(() => true, () => false);
  check("values.row-says-value-last-changed-filtered", "row says when the value last changed (filtered audit log)", changedShown, await rowText("PORT"));
}

// 5. Per-item reveal is audited and does not over-disclose.
await page.click('[data-testid="eye-DATABASE_URL"]');
await waitText('[data-row="DATABASE_URL"]', "postgres://");
await untilDisclosures(2);
const itemDisclosure = await disclosures[1];
check(
  "values.reveal-one-secret-discloses-only-secret", "reveal of one Secret discloses only that Secret",
  disclosures.length === 2 && itemDisclosure.items.length === 1 && itemDisclosure.items[0].name === "DATABASE_URL",
  JSON.stringify(itemDisclosure?.items.map((i) => i.name)),
);

// 6. Conflict: a change made after review is rejected atomically, even once
// the dashboard's live update has refreshed the data behind the dialog.
await page.click('[data-testid="edit-PORT"]');
await page.fill('[data-row="PORT"] [data-testid="cell-editor"]', "5000");
await page.keyboard.press("Enter");
await page.click('[data-testid="review-save"]');
const refreshed = page
  .waitForResponse((r) => r.url().includes("/effective-configuration"), { timeout: 30000 })
  .catch(() => null);
// Concurrent writer bumps PORT via the API while the review is open.
const bump = await apiJson(`${API}/environments/development/values/PORT`, "PUT", { value: "9999" });
check("values.concurrent-writer-succeeded", "concurrent writer succeeded", bump.ok);
check("values.live-update-reached-open-review", "the live update reached the open review", (await refreshed) !== null);
await page.click('[data-testid="commit-changes"]');
await page.waitForSelector('[data-testid="editor-error"]', { timeout: 10000 });
const conflictText = (await page.textContent('[data-testid="editor-error"]')) ?? "";
check("values.stale-change-set-rejected-nothing-written", "stale change set rejected, nothing written", /Changed since review.*PORT.*Nothing was written/.test(conflictText), conflictText.slice(0, 120));
await page.waitForFunction(() => document.querySelector('[data-row="PORT"]')?.textContent.includes("edited"), null, {
  timeout: 5000,
});
check("values.draft-preserved-after-conflict", "draft preserved after conflict", (await rowText("PORT")).includes("5000"));
await page.click('[data-testid="discard-drafts"]');
await page.waitForSelector('[data-testid="dirty-count"]', { state: "detached", timeout: 5000 });

// 6b. ${NAME} references: expanded on the environment page with a ref chip,
// stored text in the grid, literal text in the editor. PUBLIC_URL is
// contract-marked non-sensitive; uncontracted items default to sensitive.
const refPut = await apiJson(`${API}/environments/development/values/PUBLIC_URL`, "PUT", {
  value: "http://localhost:${PORT}",
});
check("values.reference-value-written", "reference value written", refPut.ok, `status ${refPut.status}`);
await pacer.reload(page);
await page.waitForSelector('[data-row="PUBLIC_URL"]', { timeout: 20000 });
check(
  "values.reference-displays-expanded-ref-chip", "reference displays expanded with ref chip",
  (await rowText("PUBLIC_URL")).includes("http://localhost:9999") &&
    (await page.locator('[data-testid="ref-PUBLIC_URL"]').count()) === 1,
);
await page.click('[data-testid="edit-PUBLIC_URL"]');
check(
  "values.editing-shows-literal-stored-not-expansion", "editing shows the literal stored ${NAME}, not the expansion",
  (await page.inputValue('[data-row="PUBLIC_URL"] [data-testid="cell-editor"]')) === "http://localhost:${PORT}",
);
await page.keyboard.press("Escape");
check("values.esc-leaves-no-draft", "Esc leaves no draft", (await page.locator('[data-testid="dirty-count"]').count()) === 0);

// Operation group rotation: beginRotation and completeRotation.
if (kit.group("rotation")) {
  // 6c. Dual-phase rotation from the item panel: overlap the old value with the new one.
  await apiJson(`${API}/environments/development/values/API_KEY`, "PUT", { value: "key-v1" });
  await pacer.reload(page);
  await page.waitForSelector('[data-row="API_KEY"]', { timeout: 20000 });
  await page.click('[data-row="API_KEY"]');
  await page.waitForSelector('[data-testid="item-panel"]');
  await page.click('[data-testid="rotate-API_KEY"]');
  await page.fill('[data-testid="rotate-value"]', "key-v2");
  await page.click('[data-testid="confirm-rotate"]');
  await page.waitForSelector('[data-testid="rotating-API_KEY"]', { timeout: 10000 });
  check("values.rotating-badge-shown-after-begin", "rotating badge shown after begin", true);
  const rotDisc = await (
    await apiJson(`${API}/environments/development/disclosures`, "POST", { items: ["API_KEY"] })
  ).json();
  check(
    "values.disclosure-returns-new-primary-retiring-value", "disclosure returns the new primary and the retiring value",
    rotDisc.items[0].value === "key-v2" && rotDisc.items[0].retiring?.value === "key-v1",
    JSON.stringify(rotDisc.items[0]),
  );
  await page.click('[data-testid="complete-rotation-API_KEY"]');
  await page.waitForFunction(() => !document.querySelector('[data-testid="rotating-API_KEY"]'), null, { timeout: 10000 });
  const afterComplete = await (
    await apiJson(`${API}/environments/development/disclosures`, "POST", { items: ["API_KEY"] })
  ).json();
  check("values.retiring-value-dropped-after-finishing-rotation", "retiring value dropped after finishing rotation", afterComplete.items[0].retiring === undefined);
  await apiJson(`${API}/environments/development/values/API_KEY`, "DELETE"); // cleanup
}

// 6d. The grid shows a reference as its stored text with a ref hint.
await pacer.goto(page, `${base}/o/acme/p/api`);
await page.waitForSelector(cellSel("PUBLIC_URL", "development", "set"), { timeout: 20000 });
check(
  "values.grid-shows-stored-reference-text-ref", "grid shows the stored reference text with a ref hint",
  (await cellText("PUBLIC_URL", "development")).includes("${PORT}") &&
    (await page.locator('[data-testid="ref-development-PUBLIC_URL"]').count()) === 1,
);

// 7. Blind overwrite of a Secret from the grid's "+ Set" (no reveal) + production confirmation.
await page.click('[data-testid="set-production-DATABASE_URL"]');
await page.fill('[data-testid="cell-editor"]', "postgres://prod-rotated");
await page.keyboard.press("Enter");
check("values.drafted-secret-stays-masked-grid", "drafted secret stays masked in the grid", !(await cellText("DATABASE_URL", "production", "missing_required")).includes("prod-rotated"));
await page.click('[data-testid="review-save"]');
const commitButton = page.locator('[data-testid="commit-changes"]');
check("values.production-commit-gated-checkbox", "production commit gated on checkbox", await commitButton.isDisabled());
await page.check('[data-testid="production-confirm"]');
await commitButton.click();
await page.waitForSelector('[data-testid="dirty-count"]', { state: "detached", timeout: 10000 });
await page.waitForSelector(cellSel("DATABASE_URL", "production", "set"), { timeout: 10000 });
check("values.production-save-explicit-confirmation", "production save with explicit confirmation", true);
check("values.blind-overwrite-required-no-disclosure", "blind overwrite required no disclosure", disclosures.length === 2, `${disclosures.length} disclosures total`);

// 8. Reveal all (production) is a deliberate scope; so is the palette's ?reveal=1.
await pacer.goto(page, `${base}/o/acme/p/api/e/production`);
await page.waitForSelector('[data-row="DATABASE_URL"]', { timeout: 20000 });
await page.click('[data-testid="reveal-all"]');
await waitText('[data-row="DATABASE_URL"]', "prod-rotated");
await untilDisclosures(3);
check(
  "values.reveal-all-requests-all-authorized-scope", "reveal-all requests the all-authorized scope",
  disclosures.length === 3 && disclosureRequests[2]?.scope === "all-authorized-secrets",
  `${disclosures.length} disclosure responses`,
);
await pacer.goto(page, `${base}/o/acme/p/api/e/production?reveal=1`);
await waitText('[data-row="DATABASE_URL"]', "prod-rotated", 20000);
await untilDisclosures(4);
check("values.reveal-1-reveals-once-audited", "?reveal=1 reveals once, audited", disclosures.length === 4 && disclosureRequests[3]?.scope === "all-authorized-secrets");
check("values.reveal-1-leaves-url", "?reveal=1 leaves the URL", !page.url().includes("reveal=1"), page.url());

// 9. ?item= deep link (palette) selects the item; its panel shows the item history.
await pacer.goto(page, `${base}/o/acme/p/api/e/production?item=DATABASE_URL`);
await page.waitForSelector('[data-testid="item-panel"]', { timeout: 20000 });
check("values.item-opens-item-panel", "?item= opens the item panel", ((await page.textContent('[data-testid="item-panel"]')) ?? "").includes("DATABASE_URL"));
if (kit.runs("values.item-history-lists-item-changes-filtered")) {
  const history = await page
    .waitForSelector('[data-testid="panel-history"]', { timeout: 10000 })
    .then((el) => el.textContent(), () => "");
  check("values.item-history-lists-item-changes-filtered", "item history lists this item's changes (filtered audit log)", (history ?? "").includes("set the value"), history?.slice(0, 120));
}

// 10. Export .env: non-secret values only unless secrets are explicitly included.
await pacer.goto(page, `${base}/o/acme/p/api`);
await page.waitForSelector(cellSel("PORT", "development", "set"), { timeout: 20000 });
await page.click('[data-testid="export-menu"]');
await page.click('[data-testid="export-development"]');
await page.waitForSelector('[data-testid="export-download"]:not([disabled])', { timeout: 10000 });
const [download] = await Promise.all([page.waitForEvent("download"), page.click('[data-testid="export-download"]')]);
const exported = readFileSync(await download.path(), "utf8");
check(
  "values.export-holds-non-secret-values-leaves-secrets", "export holds non-secret values and leaves secrets out",
  exported.includes("PORT=9999") && !exported.includes("postgres://") && exported.includes("# DATABASE_URL: secret"),
  exported.split("\n").slice(0, 6).join(" | "),
);
check("values.export-made-no-disclosure", "export made no disclosure", disclosures.length === 4);

// Operation group tailnet: Requirements.
if (kit.group("tailnet")) {
  // 10b. Tailnet-only values: a Tailnet Requirement on production keeps every
  // value out of the dashboard, which never has Tailnet Context. Plaintext
  // revealed before the requirement appeared leaves the open page, the
  // environment says so, every Reveal path gives way to the explanation
  // (?reveal=1 included), and the page asks for no values and no disclosure.
  await pacer.goto(page, `${base}/o/acme/p/api/e/production`);
  await page.waitForSelector('[data-row="DATABASE_URL"]', { timeout: 20000 });
  await page.click('[data-testid="reveal-all"]');
  await waitText('[data-row="DATABASE_URL"]', "prod-rotated");
  // A second tab holds production's export dialog open, values loaded.
  const exportPage = await context.newPage();
  await pacer.goto(exportPage, `${base}/o/acme/p/api`);
  await exportPage.waitForSelector(cellSel("DATABASE_URL", "production", "set"), { timeout: 20000 });
  await exportPage.click('[data-testid="export-menu"]');
  await exportPage.click('[data-testid="export-production"]');
  await exportPage.waitForSelector('[data-testid="export-download"]:not([disabled])', { timeout: 10000 });
  const tailnetReq = await apiJson("/v1/organizations/acme/requirements", "POST", {
    kind: "tailnet",
    target: { kind: "tier", tier: "production" },
    selector: { tailnet: "example.ts.net", tags: ["tag:prod"] },
  });
  check("values.tailnet-requirement-production-created", "tailnet requirement on production created", tailnetReq.status === 201, `status ${tailnetReq.status}`);
  const tailnetReqId = (await tailnetReq.json()).id;
  // No reload: the requirement reaches the open page as a live update.
  await page.waitForSelector('[data-testid="tailnet-only-notice"]', { timeout: 30000 });
  // This installation serves no tailnet browser endpoint: nothing to connect to.
  check("values.without-tailnet-endpoint-notice-offers-no", "without a tailnet endpoint the notice offers no Connect", (await page.locator('[data-testid="tailnet-connect"]').count()) === 0);
  check(
    "values.plaintext-revealed-before-requirement-leaves-open", "plaintext revealed before the requirement leaves the open page",
    !(await rowText("DATABASE_URL")).includes("prod-rotated"),
    await rowText("DATABASE_URL"),
  );
  // The dialog that was already open follows: explanation, no Download.
  await exportPage.waitForSelector('[data-testid="export-tailnet-only"]', { timeout: 30000 });
  check("values.export-dialog-already-open-stops-offering", "an export dialog already open stops offering Download", await exportPage.locator('[data-testid="export-download"]').isDisabled());
  await exportPage.close();
  const valueReads = [];
  page.on("request", (req) => {
    if (req.url().includes("/environments/production/effective-configuration?include=values")) valueReads.push(req.url());
  });
  const disclosuresBefore = disclosureRequests.length;
  const flagged = (await (await apiJson(`${API}/environments`, "GET")).json()).items;
  check(
    "values.environments-say-which-values-need-tailnet", "environments say which values need the tailnet",
    flagged.find((e) => e.name === "production")?.tailnetRequired === true &&
      flagged.find((e) => e.name === "development")?.tailnetRequired === false,
  );

  await pacer.goto(page, `${base}/o/acme/p/api`);
  await page.waitForSelector('[data-testid="tailnet-only-production"]', { timeout: 20000 });
  await page.waitForSelector(cellSel("DATABASE_URL", "production", "set"), { timeout: 20000 });
  check("values.grid-column-has-no-reveal", "grid column has no Reveal", (await page.locator('[data-testid="reveal-column-production"]').count()) === 0);
  // The Reveal menu appears once an environment with secrets that need no
  // tailnet (development) has loaded, which can be after production's cell:
  // wait for it, so that the check always reports.
  const revealMenu = await page.waitForSelector('[data-testid="reveal-menu"]', { timeout: 20000 }).then(() => true, () => false);
  if (!revealMenu) {
    check("values.bulk-reveal-leaves-production-out", "bulk Reveal leaves production out", false, "the Reveal menu did not appear");
  } else {
    await page.click('[data-testid="reveal-menu"]');
    check("values.bulk-reveal-leaves-production-out", "bulk Reveal leaves production out", (await page.locator('[data-testid="reveal-in-production"]').count()) === 0);
    await page.keyboard.press("Escape");
  }
  await page.hover(cellSel("DATABASE_URL", "production", "set"));
  await page.click('[aria-label="More for DATABASE_URL in production"]');
  const cellMenu = (await page.textContent('[role="menu"]')) ?? "";
  check("values.cell-menu-has-no-reveal", "cell menu has no Reveal", !cellMenu.includes("Reveal"), cellMenu);
  await page.keyboard.press("Escape");
  await page.click('[data-testid="export-menu"]');
  await page.click('[data-testid="export-production"]');
  await page.waitForSelector('[data-testid="export-tailnet-only"]', { timeout: 10000 });
  check("values.export-explains-instead-exporting", "export explains instead of exporting", await page.locator('[data-testid="export-download"]').isDisabled());
  await page.keyboard.press("Escape");

  await pacer.goto(page, `${base}/o/acme/p/api/e/production?reveal=1`);
  await page.waitForSelector('[data-testid="tailnet-only-notice"]', { timeout: 20000 });
  await page.waitForSelector('[data-row="DATABASE_URL"]', { timeout: 20000 });
  await page.waitForFunction(() => !location.search.includes("reveal=1"), null, { timeout: 10000 });
  check("values.environment-header-says-tailnet-only", "environment header says tailnet only", (await page.locator('[data-testid="tailnet-only-production"]').count()) > 0);
  check(
    "values.editor-has-no-reveal-all-no", "editor has no Reveal all and no row Reveal",
    (await page.locator('[data-testid="reveal-all"]').count()) === 0 &&
      (await page.locator('[data-testid="eye-DATABASE_URL"]').count()) === 0,
  );
  await pacer.goto(page, `${base}/o/acme/p/api/e/production?item=DATABASE_URL`);
  await page.waitForSelector('[data-testid="item-panel"]', { timeout: 20000 });
  check("values.item-panel-has-no-reveal", "item panel has no Reveal", (await page.locator('[data-testid="panel-reveal"]').count()) === 0);
  check(
    "values.tailnet-only-environment-gets-no-disclosure-no", "a tailnet-only environment gets no disclosure and no values request",
    disclosureRequests.length === disclosuresBefore && valueReads.length === 0,
    `${disclosureRequests.length - disclosuresBefore} disclosures, ${valueReads.length} value reads`,
  );
  const tailnetRemoved = await apiJson(`/v1/organizations/acme/requirements/${tailnetReqId}`, "DELETE");
  check("values.tailnet-requirement-removed", "tailnet requirement removed", tailnetRemoved.status === 204, `status ${tailnetRemoved.status}`);
}

// 11. Deleting an environment: plain confirm for development tier, typed name for production.
const scratch = await apiJson(`${API}/environments`, "POST", { name: "scratch", tier: "development" });
check("values.scratch-environment-created", "scratch environment created", scratch.ok, `status ${scratch.status}`);
await pacer.goto(page, `${base}/o/acme/p/api/e/scratch`);
await page.waitForSelector('[data-testid="environment-menu"]', { timeout: 20000 });
await page.click('[data-testid="environment-menu"]');
await page.click('[data-testid="menu-delete-environment"]');
await page.waitForSelector('[data-testid="confirm-dialog"]');
check("values.non-production-delete-needs-no-typed-name", "non-production delete needs no typed name", (await page.locator('[data-testid="confirm-type"]').count()) === 0);
await page.click('[data-testid="confirm-ok"]');
await page.waitForURL("**/o/acme/p/api", { timeout: 10000 });
const remaining = await (await apiJson(`${API}/environments`, "GET")).json();
check("values.environment-deleted", "environment deleted", !remaining.items.some((e) => e.name === "scratch"));
await pacer.goto(page, `${base}/o/acme/p/api/e/production`);
await page.waitForSelector('[data-testid="environment-menu"]', { timeout: 20000 });
await page.click('[data-testid="environment-menu"]');
await page.click('[data-testid="menu-delete-environment"]');
await page.waitForSelector('[data-testid="confirm-type"]');
check("values.production-delete-waits-typed-name", "production delete waits for the typed name", await page.locator('[data-testid="confirm-ok"]').isDisabled());
await page.click('[data-testid="confirm-cancel"]');

check("values.no-content-security-policy-violations", "no Content-Security-Policy violations", cspViolations.length === 0, cspViolations.slice(0, 3).join(" | "));
pacer.report();
await browser.close();
finish();
