# Changelog

Notable changes to Varlatch, newest first. Varlatch is before 1.0: a minor
release may change the `/v1` API, the CLI, configuration, or the database
schema, and its entry says what to do. Only the latest release receives
fixes.

## Unreleased

### Added

- **Errors that a coding agent or a script can read.** A command with `--json` that fails now prints
  a JSON document with a `code` and, when there is a way on, `next`: who acts, what to do, the link
  to open and the command to run. Sign-ins, renewals and approvals all use it. See
  [Scripting the CLI](docs/reference/scripting.md#when-a-command-fails). **If a script takes any
  output as success, have it check the exit status.**
- **`--timeout <s>`** for `varlatch session renew --remote --wait` and
  `varlatch session remote-renewal enable`.
- **The documentation has an [`llms.txt`](https://docs.varlatch.com/llms.txt):** a list of every page
  with its Markdown address, for coding agents.

### Changed

- **The skill for coding agents is half as long.** It costs an agent 7 KB to read, not 14 KB: what only
  some tasks need is in its reference files. Run `varlatch agents install` to update yours.
  [Agents did the same six tasks](docs/reference/coding-agents.md#evaluated-coding-agents) with both.
- **Coding agents no longer wait ten minutes for your phone.** When your session runs out, they get
  one clear instruction: ask for a renewal, give you the link, and stop. Before, they were told to
  sign in and not to sign in at once, and the command that asks showed its link only after the wait.
- **Setup only asks about backups you can use:** on this server, or in your own bucket. It no
  longer lists Varlatch Cloud, which isn't offered. To keep encrypted backups off your server,
  [send them to your own bucket](docs/operations/backup-b2.md).
- **Every command refuses an option it doesn't know.** `varlatch validate --enviroment production`
  used to check the default environment and say it was valid. So did `--env production`, which
  now works as `--environment`. About twenty commands read options this loosely, some of
  which make changes, such as `env-create`, `tailnet require` and `sync push`. They now exit 64
  before they contact the server, and name the option you probably meant. **If a script
  passes an option twice, or one that was ignored, take it out.**
- **A command never takes an option for the name you left out.** `varlatch invite --role admin`
  made an invitation for somebody called "--role". Now it says what is missing, and sends nothing.
  `varlatch audit list --deleted-org <id>` showed the current organization's log; it is refused, as
  only `audit export` reads a deleted organization's.
- **`varlatch validate` no longer says "valid" when there is no Contract to check against.** It
  exits 2 and says so; with `--json`, `result` is `no-contract`. The MCP tool says the same. **If a
  pipeline runs `validate` on a project without a Contract, activate one or drop the step.**
- **`varlatch --help` fits on a screen.** It lists every command in a line or less. The whole text is
  in `varlatch help --all`. A mistyped command gets a suggestion, not 41 KB of help.
- **An environment that doesn't exist gets you the names of the ones that do.**
- **The browser tab icon is larger.** The Varlatch mark filled two thirds of it and looked smaller
  than other sites' icons.

### Fixed

- **`varlatch org list`, `org create` and `project create` pick up a renewal you approved.** They
  kept saying you weren't signed in until you ran another command.
- **The result of an upgrade fits a phone's screen.** The snapshot's SHA-256 ran out of its
  box and made the whole page scroll sideways. The same went for other long names, addresses,
  IDs and buttons across the dashboard, which now take more lines.

## 0.76.4 (2027-01-01)

The devices that get a message have clear names. Only the server needs the update. No
database change: going back to 0.76.3, 0.76.2, 0.76.1 or 0.76.0 stays possible.

### Changed

- **Your phone is listed as "Pixel 9a", not "Chrome on Android".** Under **Messages go
  to**, an Android phone or tablet has the name of its model, when its browser tells it. One you
  turned on earlier gets it the next time you open Varlatch there.
- **You can rename each device** in its **⋮** menu, where **Turn off** is now too.

## 0.76.3 (2027-01-01)

**My computers** says which devices get a message when a computer asks. Only the server
needs the update. No database change: going back to 0.76.2, 0.76.1 or 0.76.0 stays possible.

### Changed

- **You can find out which device "Chrome on Linux" is.** The devices that get a message are
  listed under **Messages go to**, apart from the computers that ask, and each now has
  **Send a test**: the message shows up on
  that device, and one where notifications were turned off leaves the list.

### Fixed

- **A far date shows its year.** On January 1, a computer that could ask until the end of
  the year said "Dec 31", which read as yesterday.

## 0.76.2 (2027-01-01)

**My computers** is one list, and signing in again no longer makes a computer forget that
it may ask you for more time. Update the server and the CLI on your computers. No database
change: going back to 0.76.1, 0.76.0 or 0.75.0 stays possible.

### Changed

- **`varlatch login` keeps a computer's permission to ask.** Signing in again used to turn
  it off without a word, and the name you gave the computer was lost. Now `varlatch login`
  asks whether to keep it on: press Enter, and confirm with your passkey. Without the
  passkey nothing is allowed, and you are signed in either way.

- **My computers is one list.** A computer that can't ask you for more time yet is in
  it like any other, where it was apart under "Can't ask yet". Choose **Let it ask for
  more time** to see what to run there.

## 0.76.1 (2027-01-01)

**My computers** says which computer it means, and no longer offers to turn on
notifications that are already on. No database change: going back to 0.76.0 or 0.75.0
stays possible.

### Changed

- **You can see which computer "Can't ask yet" is about.** `varlatch login` now tells
  your server the computer's name (its host name, without the domain), so **Account →
  My computers**, **Account → Sessions** and the page where you approve a sign-in code
  show it. Update the CLI on a computer and sign in there again to see its name.
- **A new computer no longer seems to need notifications turned on again.** One phone
  is told about all your computers, also ones you add later. In a new computer's
  browser, **My computers** now says so, where it showed a large **Allow
  notifications** button.

### Fixed

- **Allow notifications no longer comes back after `varlatch login`.** Signing in a
  computer signs its browser in again, and a dashboard page that was open then
  showed this browser's notifications as off. They were still on.

## 0.76.0 (2027-01-01)

Your phone shows a message when a computer asks for more time, without another app.
Going back to 0.75.0 stays possible.

### Upgrading

- **Database schema version 26, rollback-safe** (compatible from 18). It adds two
  tables. After going back, nobody gets phone notifications; ntfy goes on working. A
  browser you sign out while on 0.75.0 is told again after the next upgrade: turn it
  off in the list.
- The server sends them over outgoing HTTPS to the browser makers' push services. See
  [what is sent, and through whom](docs/reference/phone-notifications.md#what-is-sent-and-through-whom).

### Added

- **Phone notifications.** Open **Account → My computers** on your phone, tap **Allow
  notifications** and confirm with your passkey. From then on, a message appears when
  a computer asks, also while the phone is locked; tap it to answer. ntfy keeps
  working beside it. Tried on Android; on an iPhone, Varlatch has to be on the Home
  Screen first, and we have not tried a real one yet. See
  [Get notified on your phone](docs/renew-from-your-phone.md#get-notified-on-your-phone).

### Fixed

- **Ask on phone goes away as soon as a computer can no longer ask.** The desktop
  apps kept showing it until their next check, although asking again could only be
  refused. Updating the CLI is enough.

## 0.75.0 (2026-12-31)

A computer you remember can ask your phone for a new session after a weekend or a
holiday, so you no longer have to sign in there again, and you approve several
waiting computers with one passkey check. Going back to 0.74.0 stays possible.

### Upgrading

- **Database schema version 25, rollback-safe** (compatible from 18). It adds a
  column to remote renewal's enrollments and three to its settings. After going
  back, remembered computers have the ordinary limits.
- **For API clients:** `chainEndsAt` in `GET /v1/me/credentials` and in a renewal
  request is `null` for a remembered machine, which has no maximum age. Read the new
  `openUntil` to know until when a machine can ask.

### Added

- **Remember a computer.** It can ask for more time for up to 90 days after it was
  last signed in, instead of 24 hours, and one approval gives it 12 hours. You still
  approve every time with your passkey. Tick **Remember this computer** when you turn
  remote renewal on, or choose **Remember it** under **Account → My computers**.
  **Blocked until an Installation Admin allows it** under **Server → Phone
  approvals**. See
  [Remember a computer](docs/renew-from-your-phone.md#remember-a-computer).
- **The CLI says what to do when your session has ended.** On a machine with remote
  renewal, the error is followed by the one command that helps: ask your phone, or
  sign in again. `varlatch status --json` has the answer as `canAsk`.
- **Approve several computers at once.** When more than one waits for you under
  **Account → My computers**, tick the ones you expect and approve them with one
  passkey check, up to 20. Nothing is ticked for you, and one that changed in the
  meantime never stops the others. In the API it is
  `POST /v1/me/renewal-approvals`, for the dashboard's session only.
- **A request says when it comes from another internet address** than the last one
  you approved for that computer. It is a note: laptops move.

### Fixed

- **Search (Ctrl K) finds every page.** It knew only the pages in the menu. Typing
  now also finds what is inside them: My computers, Sessions and the rest of your
  account, the tabs of Access, the Server pages for whoever administers the server,
  and the Contract, Integrations and Activity of the project or environment that is
  open. From your account and the Server pages it finds the organization's pages and
  projects too.

## 0.74.0 (2026-12-31)

People can change a value from the app that uses it, in a small window of
Varlatch, and connected apps also read values that aren't secret. Going back to
0.73.0 stays possible.

### Upgrading

- **Database schema version 24, rollback-safe** (compatible from 18). It adds a
  column to entry links and one to identities.

### Added

- **Change a value from the app that uses it.** An app you connect may ask to send
  people of your organization to a small window of Varlatch, where they fill in or
  change a value and then are back in the app. What they type goes to Varlatch only,
  they need the right to change values there themselves, and the app can still change
  nothing. The page where you approve an app says when it asks for this. For apps:
  `asEnterer` on [entry links](docs/reference/entry-links.md#with-the-right-of-whoever-enters-it),
  `entry_links` when [connecting](docs/reference/connect-an-app.md), and capability
  `values.entry-links-for-apps`. Connect an app again to let it do this.

### Changed

- **The block in `AGENTS.md` is a third of its size**, about 1,800 bytes instead of
  5,900. Coding agents load it in every session. It keeps the rules that protect
  your secrets and points to the skill for the steps. Run `varlatch agents install`
  in a repository to get it; `--check` fails there until you do.
- **An app you connect also reads values that aren't secret**, as the page where
  you approve it already said. Until now it got only names and secrets, so a
  secret with a reference to such a value, like `${DB_HOST}`, reached the app
  with the reference still in it, and the audit log said "wasn't allowed to read
  values" at each read. Apps you connected before keep the access they have:
  connect them again to change that, then retire the earlier identity under
  **Access**, **Machines**.

## 0.73.0 (2026-12-31)

Every page of the dashboard is easier to read: each says in plain words what it
is for, starts with what needs you, and works on a phone. Going back to 0.72.0
stays possible.

### Upgrading

- **Database schema version 23, rollback-safe** (compatible from 18). It adds a
  table for the names of Coolify applications and services.
- Nothing you have changes: roles, grants, integrations and links to pages stay.
  Some things have another name or place; they are under **Changed**.
- **New machine tokens end after 90 days** unless you choose otherwise when you
  make one in the dashboard. Tokens you already have keep their end.
- An administrator made before 0.73.0 may still be called "Installation Admin".
  They can change their name under **Account**, **Profile**.

### Added

- **Change what an integration sends.** **Edit** on an integration's card picks
  other values without making it anew.
- **Add integration on the project's Integrations tab**, for any of its
  environments. Integrations that need someone are listed first there.
- **Names of Coolify applications, in the API and in approvals.** Varlatch keeps what Coolify calls an
  application or service when it reads it through one of your connections, and
  gives the name beside the UUID: `destinationName` on an integration,
  `applicationName` on a move and an import allowance. No extra request is made
  for it, and an integration that has not been read since the upgrade has no name
  yet.
- **What is still missing after connecting an app.** When the environment misses
  values, `/connect` names them and offers to add them first. A button there takes
  you back to the app.
- **Links that ask for values by name**, for apps: `#add=NAME,NAME` after an
  environment's address opens it with an empty field for each. A link never
  carries a value, and nothing is saved until you do (capability `values.add-link`,
  [Connect an app](docs/reference/connect-an-app.md#ask-for-a-value-by-name)).
- **The audit log's `eventType` filter takes several**, separated by commas, up to
  50 event types and prefixes (capability `audit.filters.types`).

### Changed

- **The audit log shows what you ask for**: everything, secrets shown, changes, or
  what was refused. The same thing again and again is one line that says how
  often. Finding a word, a person or a time is under **More filters**.
- **Installation settings is now called Server.** Its Backups tab starts with
  whether you have a backup and the one command that makes one, then keeping your
  two keys elsewhere and testing a backup. Release is called **Updates**,
  Outbound **Network** and Remote renewal **Phone approvals**. Links to the old
  tabs still work.
- **Account: My computers** is what was Your machines. Signing a computer or
  another browser out now asks first, and says what stops.
- **Settings** no longer repeats Security, Backups and Appearance. Deleting an
  organization says what happens in three sentences, with what isn't erased under
  **What this doesn't erase**.
- **Webhooks moved to Settings**, for people who may manage the organization. You
  tick what to be told about instead of typing the names of events.
- **The Security page is four protections in plain words**, off, on or only
  counting, each saying what it changes before you save it. Below them is a line
  for each thing worth a look: admins who can't approve, machine tokens that never
  end, blocked addresses, a copy of the audit log. How long machine tokens last is
  in days. The CLI and the API keep their names and seconds.
- **Freezing an organization** is one button, with what it stops in four
  sentences before you confirm. Every other page of a frozen organization says so.
- **Access says in a sentence what each person and machine can do**, what they
  got through a group included. Roles, groups, exact grants and network rules are
  together under **Advanced**. Links to the old tabs still work.
- **A new machine is made in one go**: what it is, what it may read, and when its
  token stops working, in days. That is after 90 days unless you choose otherwise;
  it used to be never. An organization's own default and maximum still win.
- **End access**, on a machine's row, is what used to be "Retire" in its menu.
- **Giving access asks where.** It used to start at the whole organization.
- The menu leaves out Access, Audit and Connections for people who could only read
  there that they have no access.
- **`varlatch setup` ends in a few lines**: that it is done, where to sign in, and
  what is worth a look. `varlatch doctor`'s whole report shows only when
  something Varlatch needs is wrong.
- **The page where you make your first passkey** says what to do next: open
  Varlatch, or go back to your terminal when `varlatch setup` gave you the link. It greets you by
  name, and the command line's steps are under **Set up the command line**. An
  invitation, which names its person, no longer asks for a name.
- `varlatchd admin bootstrap-status` also says each administrator's `name`, and
  `POST /auth/passkey/registration/options` takes a `personName`.
- **Connecting an app** suggests the new project the app asked for, when it isn't
  there yet. What you approve is in plainer words, and what the app says about
  itself is on a line of its own.
- A **network requirement** is now called a **network rule** in the dashboard.
- `GET /v1/organizations/{organization}/me/permissions` also says whether you may
  manage integrations (`manageIntegrations`).
- **The contract editor** shows each setting as a sentence, such as "Secret URL,
  always required", and asks four questions about the one you open. Defaults and
  how to replace a value are under "More". It works on a phone, and leaving with
  changes you have not published asks first; they used to be dropped.
- **Show, not Reveal.** The dashboard's buttons, menus and activity log now say
  "show" and "viewed" where they said "reveal". The permission is still
  `secret.reveal`, and each time is still recorded.
- A confirmation that deletes or revokes something starts on **Cancel**, so
  pressing Enter by accident no longer confirms it.
- A default from the contract also shows for optional items, which it already
  applied to.
- **Projects** says in a sentence what each project is missing, with a button that
  takes you there, and puts those projects first. From 13 projects on the list is
  alphabetical and has a filter instead.
- **A project's Values** says how many values are missing and where, with a button
  that opens the first one. Environment names show in full, with their state below
  them, and an empty cell says "Not needed", "Not set" or the default that applies
  instead of a dash. On a phone it shows one environment at a time.
- **An environment's page** starts with fields for its missing values, says which
  secrets you are waiting for from someone else, and has a switch to the project's
  other shared environments. Show, Change and Add are visible buttons; they used to appear
  only under the pointer.
- **A new integration starts with nothing picked.** You choose the values it
  sends, or **Everything, now and later**. Before, everything was the default.
- Integrations speak plainer: **Stop sending** instead of Revoke, **Some values
  not sent** instead of Values held, **Try again** when a push failed. A Coolify
  application is picked by name; its UUID and the build options fold away.
- **Coolify applications and services go by their name** on integrations, moves and
  allowances, once Varlatch has read it. The UUID stays beside an integration's name.
- **Moving a Coolify app in reads as one sentence**: how many settings move in
  and how many stay, then what happens after. The button is **Move it in**, and
  a plan you do not want is thrown away.
- **An approval shows only what matters.** Empty lists are left out, something
  new shows its value alone, and a triangle marks what gives more access.
- **Add connection** asks how to reach GitHub: with a GitHub App (suggested) or
  with an access token. The page shows an App only when there is one.
- A connection whose integration fails links to what is wrong. OAuth connections
  fold their technical details away once connected.
- **Approving a move into Varlatch, or an integration's new destination,** shows the
  application's name before its UUID. The approval of a move also says that an integration keeps sending the values until someone stops it.

### Fixed

- The dashboard no longer says that you lack access when the server only asked
  you to wait (too many requests).
- **The first administrator has the name they typed.** They were called
  "Installation Admin" whatever they typed on the passkey page, and `varlatch
  setup` showed an ID.
- An environment without a contract no longer says "valid".
- Viewers no longer see a loading bar that never ends on the Projects page.
- An item's history describes OAuth connections and entry links in words.
- On a phone: the GitHub App card, terminal sessions and "Move an app in" are
  readable, and each person's menu under Access is in reach.
- **Discarded changes stay discarded.** Going straight from one environment to
  another, or from one project to another, with unsaved values asked whether to
  discard them, and then kept them as unsaved changes of the page you went to.
  Saving there would have written them to the wrong environment.

## 0.72.0 (2026-12-30)

A new page, Your machines, shows which of your machines can ask you for more time,
by name, and lets you answer them there. Going back to 0.71.0 stays possible.

### Upgrading

- **Database schema version 22, rollback-safe** (compatible from 18). It adds a
  machine's name to its remote renewal enrollment.
- Machines that already have remote renewal on keep it. Give them a name under
  Account, Your machines. The host name is proposed only when you turn remote
  renewal on with a 0.72.0 CLI.

### Added

- **Your machines.** A new page under Account lists the machines that can ask you
  for more time: their names, whether each is signed in, waits for you, can ask or
  needs a sign-in, and until when. Approve or deny a waiting machine right there,
  rename it, turn it off or revoke it. CLI sessions that cannot ask yet are listed
  with the command that turns remote renewal on. The page and Access, Machines link
  to each other. In the API it is `GET /v1/me/machines` and
  `PATCH /v1/me/machines/{machine}`, for the dashboard's session only.
- **Machines have names.** The CLI proposes its host name when you turn remote
  renewal on, and you can change it on the confirmation page and later. Renewal
  requests and notifications use the name. Capability
  `auth.remote-renewal.machine-name`.
- **A menu on phones.** On a narrow screen the dashboard's sidebar is now behind a
  menu button, so pages use the full width.

### Changed

- **Remote renewal limits fit several machines.** One waiting request and 10
  requests in 24 hours per machine; 20 waiting and 100 in 24 hours for all your
  machines. Before, it was 3 waiting and 10 in 24 hours for all of them. A machine
  still waits an hour after a denial.
- Renewal requests moved from Account, Sessions to Account, Your machines.

## 0.71.0 (2026-12-30)

An installation that is several releases behind can go to the newest one with one
approval, and the Release tab always names the release to go to next. The database
schema does not change, and going back to 0.70.0 stays possible.

### Upgrading

- Upgrade to this release as before. Going through several releases with one
  approval works from this release on, so you first use it for a later upgrade.
- For a managed container, also redeploy the container image of this release. The
  longer limit for the backup before the stop and the faster upgrades in a row
  come with that image.
- A script that runs `varlatch upgrade --remote` without a version now goes to the
  next release, one per run. Add `--all` to go to the newest.

### Added

- **Go through several releases with one approval.** An installation that is
  several releases behind can go to the newest one with one passkey approval that
  names each release: **All together** in the Release tab, or
  `varlatch upgrade --remote --all` for a managed container. On a systemd host it
  needs the host helper (`sudo varlatch upgrade --enable-web`), and it is not
  offered when each upgrade needs a pasted read credential. Varlatch goes through them one after the
  other and serves in between. Each step is still verified, backed up and undone
  if it fails; then no step follows. It ends before a release that you could not
  go back from without restoring a backup, and you can cancel it on the way.
  **One by one** asks for an approval per release instead, and so does `--all` on
  a server older than this release. In the API it is
  `POST /v1/installation/upgrade-plan`.

### Changed

- **`varlatch upgrade --remote` without a version goes to the next release.** It asked
  for the newest one, which is refused when that skips releases. A script that
  runs it on a server that is several releases behind now gets one release per run.
- **An upgrade that skips releases names the next one.** Both `varlatch upgrade --remote`
  and `sudo varlatch upgrade` now say which release to go to first, instead of
  only that the newest is refused or not safe to go back from.
- **The Release tab names the next release.** When the newest release skips some, the
  tab says how far behind the installation is and shows the commands for the
  next release, with that release's own image digest. It no longer suggests
  accepting an irreversible upgrade with `VARLATCH_RELEASES_ACCEPT` to an
  installation that is only behind. The release check now also verifies the
  releases in between, and `GET /v1/installation/release` lists them in `path`.
- **The Upgrade button works when the installation is several releases behind.** It
  goes to the next release, and offers the one after it when that is done. The tab lists
  the releases on the way and whether going back from each needs a restore. The host
  helper (`varlatch upgrade --enable-web`) now accepts the next release on the way to
  the newest, which it works out itself from the signed releases. Before, it
  refused any release but the newest, so the button never worked on such a host.
- **Several upgrades of a managed container in a row go faster.** The backup that is
  made while Varlatch still serves is not repeated when the previous upgrade's own
  backup was uploaded to the same destination and read back less than 30 minutes
  ago. The backup during the stop is always made and checked, and an irreversible
  step always makes both. This needs the container image of this release.

### Fixed

- **A managed container with a large database can be upgraded.** The backup before
  the stop had 10 minutes, which a database of about 1 GB or more could exceed;
  the upgrade then ended with nothing changed. It now has 30 minutes, with the
  container image of this release: redeploy that image first if you are stuck on
  this. During that first upgrade the Release tab may say after 15 minutes that
  the launcher did not answer. Let it finish; don't restart the container.
- **After an undone upgrade, the Release tab says how to try again.** On a managed
  container several releases behind, it suggested skipping the undone release with
  `VARLATCH_RELEASES_ACCEPT`, which can't be gone back from without a restore. It
  now stays on that release and names `launcher clear-undone` first. Once cleared,
  the tab offers the upgrade again; before, its button stayed away.
- **A container upgrade no longer waits for a second, hosted backup destination.** The
  backup made before the stop waited for that delivery too, for up to 10 minutes, so
  a hosted service that was slow or away could end the upgrade. As with the backup
  during the stop, only your `backup_destination` counts now; the hosted copy is
  delivered in the background. This also goes for `varlatchd admin backup run --json
  --verify-remote` in a managed container.

## 0.70.0 (2026-12-29)

An app that signs in with its own tokens can be connected with one approval, and
somebody can enter a whole login on one page. The database schema does not
change, and going back to 0.69.0 stays possible.

### Upgrading

- No configuration changes. An app that is in `connect_apps` already may now also
  ask to be connected with its own tokens. Nothing happens until somebody
  approves it.

### Added

- **Connect an app that signs in with its own tokens.** An app with machines of
  its own can now ask, on the same page and with one passkey approval, to have
  the secrets of a project used. Varlatch makes the identities, grants and OIDC
  bindings for it, makes no credential, and suggests a new, empty project, so
  that the app can use only what is added there. Only an app in `connect_apps`
  can ask. See
  [Connect an app](docs/reference/connect-an-app.md#an-app-that-signs-in-with-its-own-tokens).
- **Several entry links on one page.** An application that needs a whole login can
  put up to ten [entry links](docs/reference/entry-links.md#several-values-on-one-page)
  in one address. Somebody then enters the username, the password and the one-time
  code's seed on one page instead of opening a link for each. `/v1/meta` lists
  `values.entry-links-several`.
- **See what you type on the entry page.** Values are still hidden at first; "Show
  what I type" shows one field.
- **The dashboard can limit an OIDC binding.** Under **Access**, **Machines**, the form
  for a binding now takes the claims that a token must carry, "Only use
  capabilities" with the claim that names the run, and "Exchange each token once".
  Before, only the API could set these. The list shows a binding's claims too.

## 0.69.0 (2026-12-28)

Connecting an app now also works for somebody new: the page where you approve it
can make the organization, project and environment that aren't there yet. The
database schema does not change, and going back to 0.68.0 stays possible.

### Upgrading

- No configuration changes. On Windows, update the CLI too: it has a fix that can
  keep you signed in.

### Added

- **Connecting an app can make its project.** When an app suggests a project or
  environment that doesn't exist yet, the page where you approve it now offers
  to make it, empty. It's never chosen for you, and it takes the same rights as
  making one yourself. See
  [Connect an app](docs/reference/connect-an-app.md#something-new).

### Fixed

- **Connecting an app works when you have no organization yet.** The page showed an
  empty list with no way on. It now says so and lets you create one there.
- **On Windows, a busy sign-in file no longer looks like an empty one.** While
  another program held `credentials.json`, such as a second `varlatch` command or
  a virus scanner, the CLI could say you were signed out, and signing in at that
  moment could remove your sign-ins to other servers. The CLI now waits up to two
  seconds, then stops with an error and changes nothing. The same goes for its
  settings and for sign-ins you have started but not finished.

## 0.68.0 (2026-12-26)

An app, such as a deployment platform, can be let into one environment with a
single approval, without anybody copying a token. The database schema does not
change, and going back to 0.67.0 stays possible.

### Upgrading

- No configuration changes. Connecting apps stays off until you name one in
  `connect_apps`.
- If you set `connect_apps` and go back to 0.67.0, remove the setting first: an
  older `varlatchd` refuses to start with it.

### Added

- **An app can be let into one environment with one approval.** The app sends
  you to Varlatch, you choose the environment and approve with your passkey,
  and it gets a machine identity that reads that environment, and any
  environment derived from it, and changes nothing. Nobody copies a token: the
  server seals it to the app's key, with post-quantum encryption. No app can
  ask until the server's operator names it in the new `connect_apps` setting,
  and the approval is always asked for. See
  [Connect an app](docs/reference/connect-an-app.md).

## 0.67.0 (2026-12-24)

Short Secrets, such as a PIN or a door code, can be stored with padding, so
output masking covers them and coding agents can work with them. The database
schema does not change, and going back to 0.66.0 stays possible.

### Upgrading

- No configuration changes. Padding is a CLI feature: it also works with a server
  that is still on 0.66.0.
- After you update the CLI, run `varlatch agents install` again in projects that
  use the Varlatch skill. It now covers padding and redirected output, and until then
  `varlatch agents install --check` reports that the skill differs.

### Added

- **Secrets that are too short to mask can be stored with padding.**
  `varlatch values set <ITEM> --pad` puts random letters in front of a value
  shorter than 8 bytes, such as a PIN or a door code, so output masking covers
  it and assisted runs no longer stop on it. Your code takes everything after
  the first `:`. The short value is still not masked if your code prints it
  alone, and the run says so. See
  [Short Secrets](docs/reference/assisted-mode.md#short-secrets).

### Changed

- **Coding agents are told not to write a run's output to a file from inside
  the run.** With `varlatch --assisted run -- sh -c 'app > out.txt'` the file can hold
  real values, because only what the command prints through `run` is masked.
  `varlatch --assisted run -- app > out.txt` is masked.

## 0.66.0 (2026-12-24)

Setting up is easier: the installer signs you in, and `varlatch setup` can
create your backup bucket's files. Integrations can be managed from the
terminal, `npm` and `pnpm` work with `varlatch run` on Windows, and a server
with a TPM can keep its two keys encrypted. The database schema goes from 20
to 21, and going back to 0.65.0 stays possible.

### Upgrading

- No configuration changes. An installation in managed mode can upgrade from
  the Release tab or with `varlatch upgrade --remote`.
- After you update the CLI, run `varlatch agents install` again in projects that
  use the Varlatch skill. It now covers integrations, and until then
  `varlatch agents install --check` reports that the skill differs.
- If an organization enforces `admin-step-up`, automation that creates
  integrations in it, or moves one to another destination, stops. See Changed
  below.
- Encrypting the server's keys with a TPM is new, off unless you choose it, and
  so far tested with a software TPM only. If you turn it on, go back to plain
  key files before you roll back to 0.65.0.

### Added

- **`varlatch doctor` reports how each server key is stored.** It shows the
  path, owner, permissions and protection configured for each key. The check
  leaves the keys unopened.
- **`varlatch setup` offers to encrypt the server's keys with its TPM.** On a
  terminal, on a systemd server with a TPM 2.0 chip that works, it asks; the
  default answer is no. This is new and so far tested with a software TPM only:
  restart the server once after you turn it on. With yes, setup keeps the Root
  KEK and the backup key as encrypted files only, also after `setup --restore`
  on a replacement server. Scripts keep root-only files unless you add
  `--key-protection tpm2`. Copies you have setup write (`--root-kek-out`) or
  give it for a restore are plain files of your own: keep them in memory, under
  `/run`.
- **`varlatchd admin kek protect --tpm` encrypts the server's keys.** On a
  systemd server with a TPM 2.0 chip, it turns the Root KEK and the backup key
  into credentials that only that machine can open, and removes the plain
  files. A disk stolen later then opens no stored value. It does not protect
  against root on the running server. Off-host copies of both keys must be recorded
  first. A release from before this feature cannot open the encrypted keys, so
  `varlatch upgrade --rollback` to one refuses until you go back to plain files.
  See [Encrypting the keys with the TPM](docs/self-hosting/operate.md#encrypting-the-keys-with-the-tpm).
- **Root KEK rotation works when the server keys are encrypted systemd
  credentials.** The new key is encrypted in memory with the installation's own
  protection and never reaches the server's disk as plain text, except in an
  escrow file you ask for with `--out`.
- **`varlatch setup` can set up an off-server backup bucket on a terminal.**
  Enter the S3 endpoint, region, bucket and write-only key. Setup hides the
  key, tests an upload and writes both files for the service. You can still
  supply an existing destinations file, as scripts do.
- **A first install of the CLI goes on to sign you in.** On a terminal,
  `install.sh` and `install.ps1` ask for your server's address after they
  install `varlatch`, then start the browser sign-in. Press Enter to skip.
  A copy that your own installation serves offers to sign in there. The
  install succeeds whatever happens to the sign-in. An update, a script, a CI
  job and a coding agent are asked nothing, and `--no-login` (`-NoLogin` on
  Windows) leaves the question out.
- **`varlatch login` asks for the server's address** the first time, when you
  run it on a terminal without `--server`. A bare domain is enough. Without a
  terminal, in assisted mode and with any option but `--ttl`, it stops with
  exit 64 as before.
- **`varlatch setup` warns when backups stay on the server only.** Losing the
  server then loses its backups too. It says so right after that choice and
  again when setup is done, with a link to the guide for sending them to a
  bucket. The default and the exit codes stay the same.
- **Shorter install commands in the documentation.** One line from
  `varlatch.com` installs the latest release of the server or the CLI, and
  `--version` picks another one.
- **Manage integrations from the terminal.** `varlatch integrations list`
  shows what pushes a project's values to GitHub Actions, Coolify, and
  Convex: destination, status, last push, the names it pushes, and names it
  left on the platform. `integrations revoke` stops one. `integrations
  exclude` makes an "All items" integration leave out an item while its value
  stays in Varlatch, and `include` takes that back. In assisted mode each
  change needs `--confirm`. Creating an integration, or changing where one
  points, stays in the dashboard. It works with servers already running. See
  [integrations](docs/reference/integrations.md#from-the-terminal-varlatch-integrations).

### Changed

- **Admin step-up now covers where integrations point.** In an organization
  that enforces [`admin-step-up`](docs/reference/security-controls.md#admin-step-up),
  creating an integration, or moving one to another repository, application or
  connection, needs the approval of the person asking, with a trusted passkey.
  A machine credential is refused, so automation that creates integrations in
  such an organization stops. In report mode both are counted. Editing
  exclusions and options, pausing, revoking, and pushes never ask. With the
  control off (the default) nothing changes. Needs the new server; the
  database upgrade can still be rolled back.
- **`varlatch sync check` no longer reports an item the integration excludes
  as drift.** Its status is `excluded`. This needs `config.sync.manage`;
  without it, pass `--exclude` as before.

### Fixed

- **On Windows, `varlatch run -- npm run dev` works.** `npm`, `npx`, `pnpm`,
  and `yarn` are `.cmd` files there, and `varlatch run` stopped with
  `spawn npm ENOENT`. It now starts `.cmd` and `.bat` files that are on the
  `PATH` or given by path. An argument for one that has a double quote, a `%`,
  a `!`, or a line break is refused, since Windows may not pass it on as it is
  ([#637](https://github.com/varlatch/varlatch/issues/637)).
- **`varlatch setup` takes a bare domain.** `vault.example.com` is read as
  `https://vault.example.com`. An address or email address that cannot work is
  asked again right away; before, setup quit after its last question and the
  answers were lost.
- **An agent-safe run checks the destinations the server recorded.** `varlatch
  run --agent-safe` already refused to start when the server answered with other
  substitution targets than you asked for. It now does the same when the
  destinations are not the ones you gave with `--allow-host`, and revokes what
  was issued.

## 0.65.0 (2026-12-18)

The macOS CLI is now signed and notarized by Apple, a Mac can protect the
CLI's stored sign-ins, and servers are ready to connect to Varlatch Cloud
with one code once it opens. The database schema stays at 20, and going back
to 0.64.1 stays possible.

### Upgrading

- No configuration changes. An installation in managed mode can upgrade from
  the Release tab or with `varlatch upgrade --remote`.
- If you turn on `varlatch session protection` on a Mac, turn it off before
  you go back to an older CLI.

### Varlatch Cloud is coming soon

Varlatch Cloud, our hosted off-site backup, is coming soon. It is not open
yet. [Hear when it opens](https://varlatch.com/cloud).

- **Connect with one code, once Cloud opens.** `sudo varlatch admin cloud
  connect` takes the code you will get from Varlatch Cloud and turns on hosted
  backup, replication and the offline watcher, without a restart.
  `sudo varlatch setup --backups hosted` takes it too. Until Cloud opens, the
  setup wizard marks the hosted choices as coming soon, and `connect` says so
  when it cannot reach the service. See
  [Connect with one code](docs/operations/hosted-backup.md#connect-with-one-code).
- **The archive store is built in.** For the default service, pairing and the
  bare-machine `varlatch admin backup list` and `download` no longer need
  `--archive-store` to use an Archive Read Key.

### Added

- On a Mac with a Secure Enclave, `varlatch session protection enable`
  seals the sign-ins the CLI stores with a key that cannot leave that Mac,
  so a copy of the files, such as one in a backup, is of no use elsewhere.
  It is off until you turn it on, and there is no prompt. Turn it off with
  `varlatch session protection disable` before you go back to an older
  CLI. See
  [Protecting the stored sign-in on a Mac](docs/reference/passkeys-and-sessions.md#protecting-the-stored-sign-in-on-a-mac).

### Changed

- **The macOS CLI is signed with Apple Developer ID and notarized by Apple.**
  A `varlatch` downloaded with a web browser now runs without the macOS
  warning, and there is no quarantine flag to clear by hand. The first run of
  such a download needs an internet connection. `install.sh`, `self-update`
  and Homebrew work as before, and the Sigstore signature stays. See
  [Verifying a release](docs/operations/verify-release.md#apple-signature-on-the-macos-cli-after-0641).

### Installing

- `install.sh --server --no-setup` installs a server without starting the
  guided setup.

### Fixed

- The CLI removes temporary copies of its sign-in files that a crashed or
  killed command left in the configuration directory. Such a copy held the
  sign-in in plain text, and nothing removed it. The next sign-in, or
  sign-out of a stored sign-in, cleans up copies older than ten minutes.

## 0.64.1 (2026-12-16)

A small fix and dependency updates. The database schema stays at 20, and
going back to 0.64.0 stays possible.

### Upgrading

- No configuration changes. An installation in managed mode can upgrade from
  the Release tab or with `varlatch upgrade --remote`.

### Fixed

- A secret typed only halfway at a hidden prompt is dropped when a signal
  ends the prompt. It could reach the shell before.

### Dependencies

- The dashboard is built with the patched Convex client 1.48.0. Its
  advisories are about Convex's development tool, which Varlatch does not
  ship.
- The build tools use the patched semver and minimatch releases.

## 0.64.0 (2026-12-11)

Optional hosted services: backups off your server, replication between
backups, and a watcher that tells you when your server goes quiet. All three
are off until you turn them on, and nothing new is sent before then. The
hosted service is not open for sign-up yet. The database schema stays at 20,
and going back to 0.63.1 stays possible.

### Upgrading

- An installation in managed mode can upgrade from the Release tab or with
  `varlatch upgrade --remote`.
- **Check your backup destinations file.** A file that names a destination,
  or any setting of one, twice is now refused. It used to load, and the last
  one won. Remove the duplicate before you upgrade.

### Hosted services

- **Hosted backup.** `sudo varlatch admin backup pair`, or
  `sudo varlatch setup --backups hosted`, sends your encrypted archives to
  the hosted backup service, alone or next to your own bucket. The service
  never has your keys. The server can deliver archives but not read them
  back: to check or restore one, you give a Download Token or your Archive
  Read Key for that one command. On a Linux host, a web upgrade asks for one
  too when the hosted service is your only destination. In a managed
  container, it asks you to confirm that there is no off-site copy to check.
  `varlatch doctor` and
  `varlatch admin backup status` report on it. See
  [Hosted backup](docs/operations/hosted-backup.md).
- **Replication.** `sudo varlatch admin replication enable` also sends
  encrypted changes as they happen, so you can recover what came after the
  last full backup. `sudo varlatch setup --restore-latest` restores the
  newest copy that passes its checks, from a replica or a full backup. See
  [Replication](docs/operations/replication.md) for what it does not
  protect.
- **The offline watcher.** `sudo varlatch admin watcher pair` has your
  server send a small heartbeat every 5 minutes. When they stop, the watcher
  service tells you. The heartbeat carries no secret. Each change is in the
  audit log, and `varlatch doctor` says whether the server is being watched.
  See [The offline watcher](docs/operations/watcher.md).
- All three also work in a [managed
  container](docs/operations/hosted-backup.md#set-up-in-a-container), with its
  configuration and keys still mounted read-only. Redeploy the
  container once on this release's image before you set one up.
- The dashboard shows replication and the watcher once they are set up.

### API and SDK

- **The SDK no longer follows a redirect when it sends something.** Every
  `VarlatchClient` request other than `GET` and `HEAD` now fails on a
  redirect instead of sending its content to another address. The `/v1` API
  never redirects. If a proxy redirects your writes, point the client at the
  final URL. A custom `fetch` that returns the redirect makes the request
  throw `RedirectRefusedError`.
- A custom `fetch` must not repeat a request marked `SEND_ONCE` (check with
  `isSendOnce(init)`), for example after refreshing a session on a `401`.
- New read-only routes for Installation Admins:
  `GET /v1/installation/watcher` and `GET /v1/installation/replication`, with
  `getInstallationWatcher()` and `getInstallationReplication()` in the SDK.

## 0.63.1 (2026-12-11)

Fixes to upgrades in managed mode, and a button to look for a newer release.
The database schema stays at 20, and going back to 0.63.0 stays possible.

### Upgrading

- No configuration changes. An installation in managed mode can upgrade from
  the Release tab or with `varlatch upgrade --remote`. Then redeploy the
  container once on this release's image: the first fix below is in the
  launcher, which an upgrade from inside does not replace.

### Added

- **Check now** on the Release tab: an installation in managed mode looks for
  a newer release at once, instead of at its next daily check.

### Fixed

- An upgrade in managed mode no longer makes the container unhealthy while
  the backup before it runs for longer than two minutes. Until now a reverse
  proxy that follows the container's health, such as Coolify's, then stopped
  sending it requests, so Varlatch was unreachable for the rest of that
  backup.
- The Release tab no longer says the launcher did not answer while that
  backup runs. It says how long the backup can take instead.
- While Varlatch restarts during an upgrade, the Release tab says so and
  keeps showing the progress, instead of an error about the response.
- `varlatch upgrade --check`, run inside the container, could not save its
  cache there and reported that GitHub could not be reached.

## 0.63.0 (2026-12-11)

Post-quantum keys where devices and the standards support them: on the
tailnet, for passkeys and for remote renewal. The database schema goes to 20,
and going back to 0.62.0 stays possible.

### Upgrading

- No configuration changes. An installation in managed mode can upgrade from
  the Release tab or with `varlatch upgrade --remote`.

### Security

- A device on your tailnet now reaches `varlatchd`'s tailnet listener over a
  post-quantum connection (X25519 with ML-KEM-768) when the device runs
  Tailscale 1.106 or later. An older device still connects, without it:
  update Tailscale on the machines that read secrets this way.
- New passkeys use ML-DSA, a post-quantum algorithm, when the device or
  password manager supports it. Existing passkeys keep working, and other
  devices keep making the usual kind.
- Certificates `varlatchd` obtains itself (`listen_https`) now have a P-384
  key instead of P-256, from the next renewal.
- A machine with remote renewal on now signs its requests with a post-quantum
  key (ML-DSA-65) as well, when both the server and its CLI are on this
  release. Machines already set up keep working with their one key. To add the
  second, sign in on the machine again and run
  `varlatch session remote-renewal enable`. The database schema goes to 20,
  which 0.62.0 can still open.
- Built with Go 1.27.5 and `golang.org/x/net` 0.64.0, which fix two ways to
  make a server spend too much CPU (GO-2026-7051 and GO-2026-7052).
- **Check if you use OIDC sign-in, or an OAuth connection with ID tokens,
  with your own issuer:** a token signed with an RSA key shorter than 2,048
  bits is now refused.

## 0.62.0 (2026-12-09)

Managed container upgrades now support the documented `/keys` backup
layout and can proceed with a verified local backup when an Installation
Admin explicitly accepts that there will be no off-site copy. The database
schema stays at 19.

### API compatibility

- `GET /v1/installation/release` can now return `warn` as a preflight item
  status when an upgrade can proceed after explicit confirmation. Update
  clients that validate this enum to accept `warn` and distinguish it from
  a failed check.

### Self-hosting

- Managed container upgrades now accept a `backup_destinations_file` on the
  read-only keys mount (`/keys`), as well as on the configuration mount
  (`/etc/varlatch`). An installation set up as
  [Docker and Coolify](docs/self-hosting/docker-and-coolify.md) describes
  (keys on `/keys`, only `varlatchd.conf` mounted under `/etc/varlatch`)
  could not upgrade from the Release tab: the pre-flight and the launcher
  refused a destinations file on `/keys`. Both now apply one shared rule:
  the destinations file and its write credentials may live on either
  read-only mount, never on the data volume or the runtime volume, given as
  absolute paths, as regular files, and reached through no path on either
  writable volume. The launcher change needs the 0.62.0 image.
- A managed container with no usable off-site backup destination (none,
  hosted-only or upload-only) can now upgrade without an off-site copy, once
  an Installation Admin confirms it. In the Release tab the backup line warns
  instead of failing, and the upgrade dialog asks you to type
  `no off-site copy` before the passkey step. From the CLI, run
  `varlatch upgrade --remote --without-offsite-backup` (`--yes` for
  scripts). The launcher still takes and checks its offline snapshot on the
  server and still undoes a failed upgrade on its own; only the off-site
  upload and read-back are skipped. The confirmation is bound to the passkey
  approval, varlatchd accepts it only when the off-site check really fails,
  and the launcher checks again before stopping Varlatch. The waiver shows in
  `launcher status` and in the `installation.upgraded` audit event
  (`offsite: "waived"`). Requires both a 0.62.0 or later launcher and a
  serving daemon that supports the waiver. See
  [Upgrading without an off-site copy](docs/operations/upgrade.md#upgrading-without-an-off-site-copy).

## 0.61.0 (2026-12-09)

Follow-ups to the managed launcher in 0.60.0. Installation Admins now see a
small update icon in the sidebar when a newer release is out, and a new
`launcher restore` command restores the pre-upgrade backup after an
irreversible upgrade without resetting the launcher. The database stays on
schema 19, so going back to 0.60.0 or 0.59.0 stays possible.

### Upgrading

- No configuration or schema changes. Installations in managed mode can
  upgrade from the Release tab or with `varlatch upgrade --remote`.

### Dashboard

- An update icon next to the brand mark in the sidebar shows Installation
  Admins that a newer release is available. Its tooltip shows the running
  and the latest version, and it opens the Release tab. It stays visible
  when the sidebar is collapsed.
- The rollback refusal on the Release tab now names `launcher restore`.

### Self-hosting

- `launcher restore <operation-id>`, run as a one-off with the container
  stopped, restores the snapshot taken before an irreversible upgrade under
  the release it was taken with. It keeps the launcher floor and history,
  marks the restored-from release so it is not offered again
  (`launcher clear-undone` re-arms it), and is crash-safe: an interrupted
  restore is finished or refused at the next start, and a half-restored
  database is never served. See
  [Upgrading](docs/operations/upgrade.md) and
  [Docker and Coolify](docs/self-hosting/docker-and-coolify.md).
- `varlatchd admin doctor` on a managed container no longer makes the
  launcher log "staged upgrade request ended without commit" warnings when
  nothing was requested. A real request that meets a busy operation lock is
  retried and logged at INFO.

### CLI

- A secret prompt interrupted by a signal discards unread input before
  echo comes back, so a half-typed secret is neither shown nor left for the
  shell.

## 0.60.0 (2026-12-09)

The single-container image can now upgrade itself from inside. A launcher
runs `varlatchd` in the container, and in managed mode it takes an upgrade
requested from the Release tab or with `varlatch upgrade --remote`, after a
passkey approval. It verifies the release, takes a backup, swaps, and goes
back on its own when the new release does not come up. Irreversible steps
need `VARLATCH_RELEASES_ACCEPT` and a second approval. Installations without
GitHub access can upload a release with `--from-dir`. This release moves the
database to schema 19, which is rollback-safe from 0.59.0.

### Upgrading

- Schema 19 adds indexes on organizations (Root KEK version and rotation
  state). 0.59.0 opens a schema 19 database, so going back to 0.59.0 stays
  possible.
- Direct migration from a 0.23.1 Compose installation is removed. To move a
  0.23.1 installation, migrate to 0.58.0 or 0.59.0 first, then upgrade (see
  [Migrating an installation to Varlatch 0.50](docs/operations/migrate-to-0.50.md)).
- The 0.23.x TypeScript server, the TypeScript CLI and their Convex
  backend are no longer part of the repository.

### API

- `GET /v1/installation/release` can return the preflight check id
  `launcher` (in place of the host helper's line) for the single-container
  image run by the launcher, and adds `launcherMode` (`managed` or
  `pinned`) and a `launcher` summary (including `accept` for
  `VARLATCH_RELEASES_ACCEPT` state and `previousSnapshot` for rollback
  refusal details). Upgrade requests add `kind` (`upgrade` or `rollback`),
  the `awaiting-approval` state for the second passkey approval of an
  irreversible container upgrade, `POST /v1/installation/upgrade-request/{upgradeRequest}/confirm`,
  `POST /v1/installation/upgrade-request/upload` (offline `--from-dir`
  release upload into a launcher-managed container),
  and optional fields `launcherPhase`, `reasonDetail`, `snapshotArchiveId`,
  `snapshotSha256`, `snapshotPath`, `operationId`, `class`,
  `irreversibleReasons`, `fromDigest`, `toDigest`, `approvalDeadline`, and
  `warning`; `version` is no longer required when `kind` is `rollback`.
  `GET /v1/installation/release` also adds optional `launcher.arch`,
  `launcher.trustState` (TUF root version and expiry or built-in root),
  `outboundGitHubDenied`, and format-3 `target.verified.securityFloor` and
  `target.verified.minimumLauncher`.
  Clients that switch on preflight ids or upgrade request states should
  treat unknown values gracefully.

### CLI

- `varlatch upgrade --remote [--from-dir <dir>] [<version>] [--rollback]` upgrades a
  container managed by the launcher from a machine signed in to the
  installation: it files the request, prints the approval link for a
  passkey approval (a phone works), and follows the upgrade to its result.
  `--from-dir <dir>` uploads release files (and optional Sigstore TUF
  metadata under `tuf/`) offline for installations without GitHub access.
  Irreversible upgrades require `VARLATCH_RELEASES_ACCEPT=<version>` on the
  container (single-use) and a second passkey approval after the pre-flight
  backup succeeds, before Varlatch stops. `--rollback` steps back to the
  previous release when safe, or refuses and names the pre-upgrade snapshot
  archive, SHA-256, path, and manual restore steps.

## 0.59.0 (2026-12-07)

Remote renewal for the desktop apps and the CLI: cancel a waiting request,
see when a renewal chain ends, and remember on the machine that remote
renewal was turned off. Edge profiles get their account picture, and
Windows no longer fails to save CLI files another program has open for a
moment. This release keeps schema 18 and is rollback-safe from 0.58.0.
From 0.57.0 or earlier, upgrading includes 0.58.0's database upgrade to
schema 18, which is NOT rollback-safe: take a backup before upgrading.

### API

- `GET /v1/me/credentials` adds `chainEndsAt` to a session's
  `remoteRenewal`: the chain's start plus the installation's current
  chain maximum age, the latest any renewal of it can last.

### CLI

- `varlatch session renew --remote --cancel [--server <url>] [--json]`
  cancels the waiting request (81), with the same `--json` document; with
  no request waiting it now exits 0 with the outcome `none`. A command
  already waiting with `--wait` for the same server ends with `cancelled`
  on its next check. `--cancel` with `--wait` is a usage error.
- Windows (Go CLI): saving `credentials.json`, `settings.json`, pending
  sign-ins and the remote renewal files no longer fails with "Access is
  denied" while another program has the file open for a moment (another
  varlatch command reading it, a virus scanner, the search indexer). The
  replace is retried for up to 2 seconds, then fails saying another
  program kept the file open.
- Remote renewal turned off stays off on the machine. After `varlatch
  session remote-renewal disable`, or once the server refuses a request
  or closes one because it was turned off in the dashboard,
  `varlatch status --json` gives the server's `remoteRenewal`
  `"disabled": true` (`enrolled` keeps its meaning; left out when false,
  an addition to schema version 1). `remote-renewal enable` then refuses
  with the rule `disabled` and exit 79 ("Remote renewal was turned off
  for this session; sign in again, then turn it on.") instead of saying
  the machine is already enrolled, and `session renew --remote` refuses
  a new request with the rule `disabled`, exit 79, without contacting
  the server. A request already waiting is settled on the next contact
  (normally `cancelled` with the rule `disabled`, exit 81), and one
  approved before it was turned off is still installed. Signing in again
  starts a new session that can be enrolled.
- `varlatch browser list` gives Edge profiles their account picture.
  Edge names it `Edge Profile Picture.png`, not
  `Google Profile Picture.png`, so signed-in Edge profiles had shown a
  letter in the menu bar, tray and Omarchy pickers.

### Dashboard

- Account, Sessions shows, while a CLI login's renewal chain can still be
  renewed, when the chain ends (relative, with the exact time on hover).

### Documentation

- Added the [Renew from your phone](docs/renew-from-your-phone.md) guide
  covering phone passkeys, installation settings, enrolling and turning off
  remote renewal, ntfy notifications, approving and denying requests, desktop
  apps, scripting exit codes, and troubleshooting, and corrected
  [Passkeys and sessions](docs/reference/passkeys-and-sessions.md) on pending
  chain-end retries before `disabled` refusals, `--cancel` outcomes for
  already-closed requests, and `--wait` behaviour when a fresh request starts.

## 0.58.0 (2026-12-05)

Renew a machine's CLI session from your phone: the machine asks, you
approve with a passkey on the dashboard, and it carries on without
signing in again. Set a notification URL to be alerted when a request
comes in. The Go CLI can open each server's links in a chosen Chrome,
Chromium, Edge or Brave profile, optionally as an app window, which the
desktop apps use to show each server's profile with its picture. This
release is NOT rollback-safe: it upgrades the database to schema 18, and
a 0.57.0 server can no longer open it. Take a backup before upgrading.

### API

- A person can keep one **notification URL** (Go server, `/v1/meta` lists
  `account.notification-url`): where a person's machines will announce
  their remote renewal requests, as a plain-text POST an ntfy topic
  accepts (with `Title` and `Click` headers). `GET /v1/me/notification-url`
  shows whether one is set and its host only, never the URL, whose path
  can itself be a publishing secret. Setting or changing it takes a
  trusted passkey with user verification: `POST
  /v1/me/notification-url/options` checks the URL and gives a challenge
  bound to it and to the dashboard session, and `PUT
  /v1/me/notification-url` sends the URL again with the assertion.
  `DELETE /v1/me/notification-url` clears it with the dashboard session
  alone. Only absolute https URLs without a user name or password whose
  host resolves to public addresses are accepted, and every delivery
  checks the addresses again as it connects, follows no redirect and uses
  no proxy; `outbound_allow` never applies to a notification URL. See
  [Notification URL](docs/reference/notification-url.md).

- Remote renewal (varlatchd only): a machine can ask its person to renew
  its CLI session from their phone, without signing in at the machine.
  The dashboard pages and the CLI commands are below.
  - A machine enrolls first: `POST /v1/auth/renewal-enrollments` proposes
    an Ed25519 key for the CLI session it presents, proved with that key
    in the `Varlatch-Renewal-Proof` header. The person confirms it on the
    dashboard with a trusted passkey and user verification
    (`/v1/me/renewal-enrollments/{enrollment}`, `.../options`,
    `.../confirm`). `GET /v1/auth/renewal-enrollments` and
    `POST /v1/auth/renewal-enrollments/cancel` read and cancel it.
  - `POST /v1/auth/renewals` asks for a renewal with the hash of a new
    token the machine made; the token itself is never sent. A resend with
    the same `operation_id` returns the same request. A new request is
    refused with the rule that applies (`details.rule`). The cooldown
    after a denial and the per-person limits (3 waiting, 10 a day) answer
    `RATE_LIMITED` with `Retry-After`. `GET /v1/auth/renewals` reads the
    request, as its source or as the renewed session, in any state.
    `DELETE /v1/auth/renewals/{renewal}` cancels it.
  - The person sees waiting requests at `GET /v1/me/renewals`, and one
    request with the expiry approving it would give at
    `GET /v1/me/renewals/{renewal}`. They approve it with a trusted
    passkey and user verification (`.../options`, then `.../approve`), or
    deny it (`.../deny`). Only the machine's own person can open, approve
    or deny a request; anyone else is told it belongs to another account.
  - The renewed session lasts the installation's renewal length (2 hours
    by default), never past the chain's maximum age (7 days by default)
    from the first enrollment. Approving lowers the current session's
    expiry to the renewed one's when it is later. The renewed session's
    first use replaces the current one.
  - `POST /v1/auth/renewal-chains/end` ends a machine's chain from the
    bearers it holds, in any state; only the newest one ends the whole
    chain. Revoking any session of a chain with
    `DELETE /v1/me/credentials/{credential}` ends the whole chain.
    `POST /v1/me/credentials/{credential}/remote-renewal/disable` turns
    remote renewal off for a machine.
  - `GET /v1/me/credentials` adds `remoteRenewal` to a session of a chain.
  - `GET` and `PUT /v1/installation/remote-renewal` (Installation Admin)
    read and change whether remote renewal is allowed, the renewal length
    (30 minutes to 24 hours) and the chain's maximum age (1 to 30 days).

### Server

- **Database schema versions 17 and 18, not rollback-safe** (compatible
  from 18). A 0.57.0 server can no longer open the upgraded database. The
  image's start does not apply them; run `varlatch upgrade` on a systemd
  host, or `varlatchd admin schema upgrade` before starting this release.
  - Schema 17 adds two tables, `notification_urls` and
    `notification_url_challenges`. A notification URL is sealed under the
    Root KEK and never stored in plaintext; Root KEK rotation verifies and
    rewraps it.
  - Schema 18 adds remote renewal's columns on `credentials` and
    `installation`, and the tables `renewal_enrollments`,
    `renewal_requests` and `renewal_challenges`. It is what ends the
    rollback window: an older server does not know which sessions a
    renewal replaced and would accept them again.
- Three new audit events: `identity.notification_url_set`,
  `identity.notification_url_changed` and
  `identity.notification_url_cleared`, each with the host only. Alerts
  that cannot be delivered are logged with the request and a reason,
  never the URL or what the receiver answered beyond its status code.
- A remote renewal request now alerts its person's notification URL once
  it is saved: the title names the machine, the text the estimated extra
  time, and the click-through opens the request's page
  (`/me/renewals/<id>`) on the dashboard. No token or secret is sent. A
  request alerts at most once (a resend with the same `operation_id`
  sends nothing), and an alert not sent yet is dropped as soon as the
  request is approved, denied, cancelled, refused, capped, ended with its
  chain or expired. A slow or broken receiver never holds up the request.
  A server without a public URL sends no alert.
- New audit events: `authentication.renewal_enrollment_requested`,
  `authentication.renewal_enrollment_confirmed`,
  `authentication.renewal_requested`, `authentication.renewal_approved`
  (with the passkey and user verification), `authentication.renewal_denied`,
  `authentication.renewal_expired`, `authentication.renewal_cancelled`,
  `authentication.renewal_refused` (with the rule),
  `authentication.renewal_capped`, `authentication.renewal_lapsed`,
  `credential.activated`, `credential.superseded`,
  `credential.expiry_capped` and `installation.remote_renewal_changed`.
  `credential.revoked` names the reason `chain_ended` or `self_ended` for
  a chain's sessions.

### CLI

- New `varlatch browser` commands (Go CLI) choose which browser and
  profile opens a server's links: `browser list` shows the Chrome,
  Chromium, Edge and Brave installations found here and their profiles
  (with the account each is signed in to; `--profile` takes a profile's
  directory, local name or account),
  `browser set --server <url> <install> [--profile <name>] [--app]` and
  `browser set --default ...` store a choice in `settings.json`,
  `browser show` and `browser unset` read and remove it, and
  `browser open` opens one link through it (`--system` for the default
  browser once; `--url-stdin` to keep the link off the command line;
  `--json` says what opened, never the link). `varlatch login` and a
  guided `varlatch init` open the sign-in page in the server's chosen
  profile, in an app window with `--app`. When the choice cannot be used
  (not installed, profile gone, did not start), the link opens in the
  default browser and one line on standard error says what to fix; the
  sign-in itself is unchanged. Flatpak, Snap, Firefox and browsers whose
  data directory a managed policy sets are not supported yet. Inside an
  agent-safe run and in assisted mode the commands and the browser
  sign-in are refused. See
  [Opening links in a chosen browser profile](docs/reference/browser-profiles.md).
- `varlatch browser list --json` gives each profile an `avatar` (the
  path of its account picture, only when it is a regular PNG file of at
  most 1 MiB in the profile's directory) and a `color` (`#rrggbb`), each
  absent when not established, so the desktop apps can show a profile's
  picture or coloured letter. The plain `browser list` is unchanged. See
  [Opening links in a chosen browser profile](docs/reference/browser-profiles.md#listing-as-json).
- The Go CLI now locks `settings.json.lock` while it changes
  `settings.json`, so two Go commands changing it at once no longer drop
  each other's changes. The TypeScript CLI does not take the lock.
- Remote renewal in the Go CLI: a machine renews its CLI session with
  your approval on another device (a varlatchd server from this release).
  - `varlatch session remote-renewal enable [--server <url>]` enrolls the
    machine: it makes an Ed25519 key in `remote-renewal/` next to
    `credentials.json` (owner-only), and you confirm it with a passkey on
    the page it prints. Only a session signed in at this machine with the
    browser or a code can be enrolled; `login --token` and sessions an
    older CLI stored are refused. `disable` stops new requests.
  - `varlatch session renew --remote [--server <url>] [--wait] [--cancel]
    [--json]` asks for the renewal, or resumes the one already sent. The
    exit status tells approved (0), still waiting at the end of `--wait`
    (75), denied (77), refused or sign in again (79), expired (80),
    cancelled (81) and unreachable (69) apart. Every command that contacts
    the server installs an approved renewal first, and `varlatch run`
    checks every minute while its command runs.
  - `varlatch logout` and a new sign-in end an enrolled session and every
    renewal of it. When the server cannot be reached the CLI says so and
    retries on its next contact; `varlatch session cleanup` retries at
    once, and `logout --forget-chain` removes it locally only.
  - `varlatch status --json` gives a server a `remoteRenewal` object when
    there is something to report (an addition to schema version 1), read
    offline.
  - A browser or device sign-in now records how it was made
    (`signInMethod` in `credentials.json`; a token or OIDC entry is
    written as before), and every Go command that changes
    `credentials.json` holds `credentials.json.lock` and writes it
    durably. A server older than the CLI answers the new commands with a
    message that it does not support remote renewal.
  See [Renewing from your phone](docs/reference/passkeys-and-sessions.md#renewing-from-your-phone).

### Dashboard

- What the server last answered definitively about an access (the
  organization's Connections and sync targets, a project's moves and
  import allowances, a move) is now kept per list, whichever page's
  request received it, not per open page. A page you return to, or
  another page showing the same list, starts from that answer: a refusal
  followed by a failure of another kind no longer shows actions again
  until a read succeeds. The Connections page follows it too: after such
  a refusal its cached list and its actions stay hidden. The answer is
  forgotten with the list (on sign-out, for instance), and a list that is
  reset must be read again before it grants. The server decides every
  action as before.
- A list of connections or integrations that is still loading, was
  refused, or failed with nothing loaded no longer reads as "none".
  Revoking a connection, rotating an item, the item panel, the save
  review and deleting an environment now say Varlatch could not check
  which integrations are involved, instead of "No integration uses this
  connection" or "No integration pushes this item". After a refusal
  followed by a failure of another kind, the refused list kept from
  before is no longer shown on cards, in counts, or as names in the audit
  log; a list loaded before a failure of another kind still is. An
  integration whose connection could not be checked is shown as "via a
  connection", not "via a revoked connection", and the Connections page
  and the Integrations tabs say their list could not be loaded rather
  than that there are none. Removing the GitHub App or rotating its key
  no longer counts integrations or installations it could not check, nor
  calls installations unconnected, and adding an integration says when
  the existing connections could not be checked instead of choosing a
  new one for you; if they stop being known while you review an
  integration on an existing connection, the dialog goes back to choosing
  the connection. A confirmation to revoke a connection or an
  integration, remove the GitHub App or delete an environment closes when
  a list it names things from is refused while it is open, and deleting
  an environment no longer asks about it once you have moved to another.
- Remote renewal pages (Go server). A machine's renewal request opens
  at `/me/renewals/<id>`, where its notification links: the page names
  the account and the dashboard address first, then the machine, how long
  its session has left or how long ago it expired, the request's address
  and user agent (as untrusted text) and the exact expiry approving
  gives, and says when approving ends the current session earlier.
  Approve takes a trusted passkey with user verification; Deny takes
  none. A request that was denied, expired, cancelled, capped by the
  chain's maximum age, refused or ended says why, and a quote that went
  stale reloads the page. Opened under another account, the page names
  no one and does not say whether the request exists. A banner on every
  page and a list under Account, Sessions show pending requests.
- `/me/renewal-enrollments/<id>` confirms a machine's enrollment with a
  trusted passkey, and **Test on this phone** checks that the phone has a
  passkey that works, without confirming anything.
- Account, Sessions shows whether each CLI login has remote renewal on,
  turns it off for a machine, and revoking a session of a renewal chain
  says it revokes the session and its renewals. The notification URL is
  set or changed there with a trusted passkey and cleared without one;
  only its host is shown.
- Installation, Remote renewal lets an Installation Admin allow or block
  remote renewal and set the renewal length (30 minutes to 24 hours) and
  the chain's maximum age (1 to 30 days). A change someone else saved
  meanwhile is reloaded instead of overwritten.

## 0.57.0 (2026-12-04)

Move an existing Coolify application into Varlatch: plan the move, review
which variables become Secrets and which stay in Coolify and why, then
hand it over with a passkey approval. Varlatch only reads Coolify while
doing so, and the new integration's first push sends nothing. Undo takes
the move back in Varlatch alone. An admin can let a member move one
application with an import allowance. A Coolify application integration
can name runtime-only and build-only variables. The off-site backup check
no longer fails on copies made before a schema upgrade. This release is
rollback-safe from 0.56.0: a 0.56.0 server still opens its database.
From 0.55.0 or older, upgrade to 0.56.0 first.

### API

- `POST /v1/organizations/{org}/projects/{project}/moves` plans moving an
  existing Coolify application into a new root environment of the
  project, without changing the application. varlatchd reads the
  application once through one of the organization's Coolify Connections
  (GET requests only: the version, the application and its variables)
  and stages each variable it can take over as a Secret exactly as
  Coolify holds it; nothing else is created yet. The answer names every
  variable, whether it can be taken over, what Coolify gave for it
  (a value, empty, null, withheld from the token, or locked) and why not,
  never a value. It needs `config.sync.manage` on the organization,
  `project.manage` on the project, and `config.value.write`,
  `secret.reveal` and `config.value.read` for an environment of the
  chosen tier. Coolify 4.7 is supported.
  `GET .../moves/{move}` reads a planned move back for 30 days.
- `POST .../moves/{move}/handover` hands a planned move over: varlatchd
  creates the root environment, writes the staged variables into it as
  Secrets, and creates an active Sync Target for the application with
  removing orphans and redeploying off. Its ledger records every variable
  as already written, so the first run sends nothing to Coolify. Only the
  person who planned the move hands it over, from a dashboard session,
  with a passkey approval (operation `sync.move.handover`) every time;
  no other credential can ask for or use that approval. Before anything is
  created varlatchd reads the application again (the version and its
  variables, GET requests only). If anything the approval covered has
  changed since the plan (a variable in Coolify, the Coolify version, the
  contract, the connection, who could read the values, the allowance, the
  environment's name or the application's claim), the move is invalidated,
  the approval is closed, nothing is created, and the request answers
  the new error code `MOVE_CHANGED` (409) with the reason; plan again to
  continue. A read that fails changes nothing, and the approval stays
  usable until it expires. On a member's path the import allowance is
  consumed by the handover.
- `GET .../moves` lists a project's moves, newest first, a page at a time
  (`limit`, 1 to 500, 100 by default, and `cursor` from the previous
  page's `nextCursor`), with the same fields as a read: an admin sees the
  moves of the tiers they could plan, a member the moves they planned
  through an allowance.
- `POST .../moves/{move}/undo` undoes a handed-over move, in Varlatch
  only: nothing is sent to Coolify. It revokes the move's Sync Target
  (which stops a push in progress and never deletes what a push wrote),
  then deletes each moved variable whose value is still the one the move
  wrote, keeping one changed since and one another live Sync Target of
  the environment (or of an environment derived from it) could push: one
  that maps it, has pushed anything, or has a push in progress. Undo
  never leads to a delete in Coolify. The answer says, per variable,
  whether it was removed, kept (and why: `edited` or
  `in-use-by-another-target`) or already gone, how many pushes named it
  since the handover, and the outcome Varlatch recorded for the last of
  them by that push's own run (`confirmed`, `failed`, or `unknown` when
  the push may or may not have reached Coolify); it never says what
  Coolify holds. It needs
  `config.sync.manage` on the organization and `config.value.write` on
  the environment, or it is the member who moved the app through an
  import allowance, still holding `config.sync.import`, while the move's
  Sync Target is unchanged (pausing and resuming aside). No approval is
  asked for.
- `POST .../moves/{move}/remove-environment` removes the environment an
  undone move created when it holds nothing but what the move wrote and
  nothing its removal would revoke (a capability, an OAuth connection or a
  pending entry link) and the active Contract names it nowhere, checked
  again in the write that removes it:
  anything added in between keeps the environment (`STATE_CHANGED`). It
  also needs `project.manage`, or the same member's Undo.
- `POST .../moves/{move}/discard` discards a move that was not handed
  over (staged, or invalidated by a handover), dropping its staged
  values; it needs the permissions its plan needed.
- Who could read a moved environment's values, as an import allowance or
  a handover approval records it, now includes the organization's
  Security Control modes: a control set to a looser mode since counts as
  a wider audience (a handover is then invalidated, a plan through an
  allowance refused with `ALLOWANCE_AUDIENCE_CHANGED`), a stricter one
  does not.
- A move's `coolifyVersion`, in answers and audit events, is the
  version's numbers only (and a beta number when Coolify names one).
- A move gains `environmentId`, `targetId` and `invalidReason`. The
  approval's `operation` enum gains `sync.move.handover`, its
  `closeReason` enum gains `invalidated`, and the `ErrorCode` enum gains
  `MOVE_CHANGED` and `ALLOWANCE_AUDIENCE_CHANGED` (sent since import
  allowances, missing from the enum until now). These were closed enums,
  so a client generated from the earlier document that rejects unknown
  values needs regenerating.
- Import allowances let an admin approve one move for a member:
  `POST /v1/organizations/{org}/projects/{project}/import-allowances`
  names the connection, the application, and the new environment's name
  and tier. Only an organization admin creates one, from a dashboard
  session with a passkey approval every time; the approval records who
  would be able to read the new environment's values and that the move
  leaves an integration pushing to the application.
  A member holding the new action `config.sync.import` on the project
  plans that move with `{"allowanceId": "..."}` alone. The allowance is
  checked before the read and before the plan is staged; the plan is
  refused with the new error code `ALLOWANCE_AUDIENCE_CHANGED` (409) when
  more people or machines could read the values than were approved.
  `GET` on the same path and on
  `/v1/organizations/{org}/platform-connections/{connection}/import-allowances`
  lists them, and `POST .../import-allowances/{allowance}/revoke` revokes
  one. Allowances expire after 30 days. See
  [Integrations](docs/reference/integrations.md#letting-a-member-move-an-application-in).
- `config.sync.import` is in the admin role, implies nothing else, and is
  granted on an organization or a project only: a grant of it scoped to
  environments or a team is refused, and a team-scoped grant never
  carries it through its role. It is listed in a project's permissions
  (`GET .../projects/{project}/permissions`).
  The `Action` enum gains `config.sync.import` and the approval's
  `operation` enum gains `sync.import_allowance.create`: both were closed
  enums, so a client generated from the earlier document that rejects
  unknown values needs regenerating.
- The TypeScript SDK adds `planMove`, `getMove`, `listMoves`,
  `handoverMove`, `undoMove`, `removeMoveEnvironment`, `discardMove`,
  `listProjectImportAllowances`, `listConnectionImportAllowances`,
  `createImportAllowance` and `revokeImportAllowance`, and exports
  `SyncMove`, `SyncMoveRow`, `SyncMoveUndo`, `SyncMoveUndoItem` and
  `ImportAllowance`.
- A Coolify application Target's `runtimeOnly` and `buildOnly`
  destination options can now be set: on `createSyncTarget` and by a
  destination update (`updateSyncTarget`), each a list, or a
  comma-separated string, of env keys (at most 500 each, stored sorted and
  deduplicated). A name in both lists is refused, and so is either list
  together with `buildTime`, which sets every name's build-time flag; a
  service Target and every other platform still refuse them. An update
  that does not mention them keeps the stored ones; one that gives either,
  even empty or null, replaces it. `/v1/meta` lists the capability
  `sync.coolify-exposure`: check it before sending either option. A
  0.56.0 server refuses both with `VALIDATION_FAILED`, but the TypeScript
  server accepts and drops them. The lists work with Coolify v4.0.0 and
  later, and with a Coolify old enough to have only the `is_build_time`
  flag. Some v4.0.0 betas in between take no env flag through their API:
  there, when Coolify rejects a variable's write because of an env flag,
  the push reports a message to upgrade Coolify for that variable (a
  variable in neither list can still be written).

### Server

- **Database schema version 16, rollback-safe** (compatible from 13).
  Version 14 adds one table, `sync_moves`; version 15 adds
  `sync_import_allowances`, and the approval tables accept the approval of
  creating an import allowance; version 16 makes the approval tables
  accept the approval of a move's handover and the close reason
  `invalidated`. A 0.56.0 server still opens the database; it never reads
  the new tables or writes the new approvals. A server older
  than 0.56.0 can no longer open the database, since it would drop the
  Coolify options moved apps rely on: from 0.55.0 or older the upgrade is
  not rollback-safe. In the single-container image, deploy and start the
  0.56.0 image first, then this release; a database older than schema 11
  needs the earlier manual schema upgrade before 0.56.0 can start.
- Two new audit events: `sync.platform_values_read` (an app's variables
  read from a platform with a Connection's credential, with counts and
  never a value) and `sync.move_planned`.
- Three new audit events: `sync.import_allowance_created`,
  `sync.import_allowance_revoked` and `sync.import_allowance_consumed`.
- Two new audit events: `sync.move_handover` and `sync.move_invalidated`.
  Like every `sync.*` event, neither marks a Sync Target due.
- Four new audit events: `sync.move_undone`, `sync.move_discarded`,
  `sync.move_expired` and `sync.import_allowance_expired`. Like every
  `sync.*` event, none marks a Sync Target due.
- varlatchd now sweeps move records and import allowances every minute,
  with sync on or off: one whose
  30 days ended is marked expired (`sync.move_expired`; an allowance
  nobody used or revoked, `sync.import_allowance_expired`) and removed,
  with the staged values and the copy of the application's variables it
  kept. Records of a deleted project or environment are removed too. A
  moved app's environment, values and Sync Target are never touched.
- Creating an invitation decides again, in the write that stores it,
  that the inviter may still invite (`identity.manage`). Before, an
  invitation that named no groups and needed no approval relied on the
  check made when the request arrived, so an inviter who lost that
  permission while the request waited could still create one.
- A destination update decides which Coolify options it keeps, and
  whether a Coolify application's runtime-only or build-only names
  changed, in the write that stores it, against the Target as it is then,
  never as the request read it before: a change made in between is
  neither overwritten nor missed. The lists apply to variables Varlatch
  creates from the moment the change is saved. A push already under way
  stops at its next check, made before each request that writes to or
  deletes from Coolify, and the Target is pushed again; a read it has
  started still completes, and a write that passed its check before the
  save may still create one variable with the previous lists. A variable
  that already exists in Coolify keeps its own setting, so check and
  change an existing variable in Coolify itself.
- An update of an existing variable of a Coolify application no longer
  sends its build-time and runtime flags back, unless the Target sets
  `buildTime`: Coolify keeps a flag an update leaves out, so a change you
  make in Coolify while a push is running is no longer set back by that
  push. The older Coolify API with a single build-time setting (before
  v4.0.0) resets that flag when an update leaves it out, so a push still
  sends each variable's build-time flag on every update, and a flag
  changed in Coolify can be set back by a push. Varlatch cannot make that
  safe: upgrade Coolify to v4.0.0 or later before changing exposure flags
  in Coolify.
- `varlatchd admin public-url-changed` takes `--to`, `--ingress` and, on
  the public ingress, `--listen-https`: with them it removes the old
  passkeys only while the running `varlatchd` serves exactly that address,
  ingress and HTTPS listener, and never offline. `varlatch move` always
  passes them. `varlatchd admin move-facts` also reports the running
  ingress and HTTPS listener, and it and `varlatchd admin config check`
  report `publicUrlChangedGuard`.
- `varlatchd admin backup verify-remote` no longer records a false failure
  after an upgrade that changed the database schema. Archives made before
  the upgrade hold the older schema, which this release does not restore,
  so a check of one failed on compatibility although the copy was fine.
  Now such a copy is still downloaded, and its integrity and Root KEK match
  are checked. If its only issue is the older schema, nothing is recorded
  and the default check moves on to the next delivered archive (at most 3
  downloads). With only such copies, or with `--archive` naming one, the
  command says why and exits non-zero. A copy whose manifest disagrees
  with its status record, or of a newer schema this release does not open,
  is still recorded as a failed check. A failure recorded earlier stays
  visible until a newer remote check passes. After a schema upgrade, run
  the remote check after the next backup. The status warning for a failed
  remote check now reads "Remote copy of <id> failed its remote check".

### CLI

- `varlatch migrate --rollback` on Coolify prints the proxy configuration
  for a route to the source's dashboard, for you to install in the proxy,
  only when the recorded address's host, the dashboard's container name
  and the migration ID hold no character that could end a quoted string
  in that configuration (a quote, a backslash, a backquote or a control
  character). Otherwise it stops before the reverse begins and says which
  value it cannot use. Host names with an underscore or a trailing dot,
  and IPv4 and IPv6 addresses, are printed as before; an internationalised
  host name is printed in its ASCII (Punycode) form, the form the proxy
  matches, and `varlatch migrate`'s checks of the address ask for that same
  host.
- `varlatch move` to the public ingress now waits until `varlatchd`'s own
  HTTPS listener serves a certificate for the new address that this host
  trusts (its system roots, plus `acme_ca_root` when set) before it
  removes the old address's passkeys. Before, any certificate naming the
  new address counted, so with a certificate browsers refuse (a staging
  authority's, an expired or a self-signed one) the move removed the
  passkeys and printed links that would not open. A certificate still
  untrusted after five minutes now stops the move with its issuer, what to
  fix and the command that starts the same move again, and the old
  passkeys stay. What sits in front of the listener (a CDN, a proxy, the
  external ingress) is not checked. The move also stops, removing
  nothing, when the running `varlatchd` does not serve the move's address
  on its ingress; a `varlatchd` too old to check that as it removes the
  passkeys, or an `acme_ca_root` it cannot use, is refused before anything
  changes. `varlatch move --abandon` always names the archive and its
  restore command. Only one `varlatch move` or `--abandon` runs at a time,
  and a rerun keeps the move's `--reenroll-hours`.

### Dashboard

- A project's Integrations tab has "Move an app in": someone with
  `config.sync.manage` on the organization and `project.manage` on the
  project picks a Coolify connection, the application (from the list the
  connection's token can see, or typed) and the new environment's name
  and tier, and plans the move. The plan opens on its own page, readable
  for 30 days: what will be taken over as Secrets (with each one's build
  and runtime exposure, and whether Coolify resolves it), and what stays
  in Coolify and why (empty, null, withheld from the token, locked, set by
  Coolify, and the other reasons), never a value. Variables withheld from
  the token come with how to make them readable: give the token Coolify's
  Read sensitive permission and replace the connection's credential. When
  nothing qualifies, or Coolify cannot be read or is not 4.7, the dialog
  says so in words, and a refused tier names the permissions needed on an
  environment of that tier. Planning and new allowances need outbound
  sync with Coolify on the installation.
- A planned move's page reviews it before the handover: the names taken
  over, those Coolify resolves and those it gives only at runtime or only
  at build time, what stays in Coolify and why, who could reach the moved
  Secrets (for a member's move, the audience the admin approved; the
  approval itself names them by access mode), and what the integration may
  do from then on: ordinary writes to Coolify can begin at once, a forced
  repair every six hours rewrites what differs, and a deleted production
  variable is created again. Its planner then approves with a passkey and
  hands it over. The three outcomes read plainly: refused (nothing
  changed, the move is still planned, try again), no longer valid (the
  reason in words; plan again), or handed over (what was created, with
  links to the new environment and its integration, while the move's
  state below says what it is now). A move that was not found is not
  called still planned. When no clear answer comes back, the page says the
  result could not be confirmed. After any failed or unconfirmed action
  (handover, Undo, discard, removal) the page reads the move again and
  offers nothing until that read says what the move is now. A member's move
  whose import allowance was used, revoked or expired says so and offers no
  handover. A planned or no longer valid move can be discarded, after a
  confirmation, also while the organization is frozen.
- Undo, on a moved-in move: a confirmation first says what it does
  (revokes the integration, removes only the moved Secrets nobody changed
  and no other integration could push) and does not do (never deletes or
  changes anything in Coolify, and does not bring back what Coolify held
  before). Its report lists each name as removed, kept (changed since, or
  another integration could push it) or already gone, with the pushes
  recorded since the handover and the last one's outcome; "unknown" says
  Coolify may or may not have applied it. When the environment holds
  nothing but what the move wrote, "Remove the environment" offers to
  remove it, after its own confirmation; a refusal names what keeps it (a
  value, another integration, a derived environment, a capability, an
  OAuth connection, an entry link or the contract), and "Check again and
  remove" asks the server again while the environment is there. An Undo
  that stopped or gave no clear answer says part of it may have run, and
  that running it again is safe: an integration already revoked is not
  revoked again, and a Secret an earlier attempt removed is reported as
  already gone. From then on, until an Undo finishes or the move reads as
  undone, the move no longer says its integration keeps the application in
  step, even after a later attempt was refused. An Undo refused because the
  integration changed since the handover says it needs an Organization
  admin, and offers "Check again and undo" until the caller's access
  changes. The removal stays on offer while the project's environments
  cannot be read: only a list that loaded and leaves it out means it is
  gone.
- A project's Integrations tab lists its moves, newest first, a page at a
  time, with each one's state (planned, no longer valid with the reason,
  moved in, undone, discarded, expired), and links each to its page. An
  admin sees the moves of the tiers they may plan on; a member who holds
  "Move apps in" the moves they planned. Only the planner is offered the
  handover; Undo and the environment's removal go to someone with
  `config.sync.manage` on the organization and `config.value.write` on
  the environment (and `project.manage` to remove it), or to the member
  who made the move. The server decides, and its refusals are shown in
  words. When access is withdrawn, the list and a move's page drop what
  was read with it, and an action that answers afterwards says it ran
  without showing the move until a read succeeds again (that note then
  goes).
- Import allowances: an organization admin allows a member to move one
  application into a project, from the project's Integrations tab or a
  Coolify connection's card on Connections, approving with a passkey (the
  approval names who could reveal, use or sync the moved Secrets). Both
  places list allowances in every state (open, used, revoked, expired)
  with their expiry and the approved audience, by identity for an admin,
  and an admin revokes an open one. A member holding "Move apps in" on the
  project sees its allowances and plans with one; a refusal because more
  people could now reach the values than were approved, or because the
  allowance was used, revoked or expired, is explained; when nothing
  qualifies, the member sees what was read. Sync permissions granted on
  the project alone count as a member's: they plan through an allowance.
- While the organization is frozen for an incident, a project's
  Integrations tab and a planned move's page stay open: allowances are
  listed and revoked, planning and new allowances wait for the freeze to
  be lifted, and the integrations point to Connections.
- Access: the new action `config.sync.import` reads "Move apps in" (group
  Sync), with a "Move apps in" preset (`project.read`, `environment.read`,
  `config.metadata.read`, `config.sync.import`). Chosen, or through a
  role holding it, on environments or a team's projects, the grant form
  and the grant editor say the server refuses that scope and do not send
  it.
- The audit log describes `sync.platform_values_read`,
  `sync.move_planned`, `sync.move_handover`, `sync.move_invalidated`,
  `sync.move_undone`, `sync.move_discarded`, `sync.move_expired`,
  `sync.import_allowance_created`,
  `sync.import_allowance_revoked` and `sync.import_allowance_consumed`.
- A Coolify application integration can name runtime-only and build-only
  variables: when you add it (unless it sets build time for every name),
  and from the integration's menu ("Runtime-only and build-only names").
  A runtime-only variable Varlatch creates is not available while Coolify
  builds, so a secret never ends up in an image layer; a build-only one is
  not available to the running app (except on an older Coolify with a
  single build-time setting, which gives it to the running app too). The
  lists apply to variables Varlatch creates from the moment they are
  saved (a push already under way may still create one with the previous
  lists). Every other name gets Coolify's default for a new variable, and
  a variable that already exists in Coolify keeps its own setting: change
  it there. On an older Coolify with a single build-time setting (before
  v4.0.0), a push can set such a change back: upgrade Coolify first. The
  card lists both among the integration's options. Shown only by a server
  that takes them.

### Documentation

- New guide, [Move a Coolify app into Varlatch](docs/move-an-app-in.md):
  what a move reads and never does in Coolify, which variables it takes
  over and why others stay (default-form, runtime-only and build-only
  variables included), who may move an app, planning, reviewing who could
  reach the moved Secrets, the passkey approval and the three outcomes of
  a handover, what the integration does afterwards, Undo and its report,
  removing the environment, discarding, import allowances, and the 30 days
  records live. It is linked from the overview, the start page, the
  docs site's sidebar and the dashboard's **Move an app in** panel.
- [Integrations](docs/reference/integrations.md): the Coolify token steps
  say that moving an app in needs **Read sensitive**, on a team admin's or
  owner's token, and what a plan says without it; the import allowance
  rules cover the handover, which checks the allowance again and uses it
  up. [Security controls](docs/reference/security-controls.md) lists the
  two move approvals among those every mode asks for.

## 0.56.0 (2026-12-03)

Invite someone straight into groups and teams: they join them when they
accept the invitation, in the same step as their membership. Check an
off-site backup copy with a bucket read key given for that one check and
never stored on the host, and see a warning while no copy has been
checked. Groundwork for Coolify application Targets that keep each
variable's build-time and runtime exposure. This release is
rollback-safe: a 0.55.0 server still opens its database.

### API

- `POST /v1/organizations/{org}/invitations` takes an optional `groups`
  list of group and team IDs (at most 20, each counted once; capability
  `invitations.groups`). Naming any needs `policy.manage`, the authority
  adding a member to a group needs, besides `identity.manage`, and each
  must be a live group or team of the organization. Any role can be
  combined with groups. While `admin-step-up` is at enforce, an invitation
  that names groups is refused, since each join would need its own
  approval; in report mode each named group counts as `group.member_add`
  or `team.member_add`.
- The created invitation and `GET .../invitations` report the groups
  (`groups`: each one's ID, current name, kind, whether it was deleted,
  and once accepted whether it was joined or skipped and why). An
  invitation that names none answers as before. The listing says
  `groupsReported: true`, so a client can tell "names no groups" from an
  older server that does not report them.
- The TypeScript SDK's `createInvitation` takes `groups` and exports
  `InvitationGroup`.
- A Coolify application Target's destination may hold two new options,
  `runtimeOnly` and `buildOnly`, which only the server writes in this
  release: a create or update request that gives either is refused with
  `VALIDATION_FAILED` (an update may give back the stored value
  unchanged). `GET` answers them when a Target holds them.
- The TypeScript SDK's wait through installation maintenance (a 503
  `MAINTENANCE` answer and its `Retry-After`) ends as soon as the request's
  `AbortSignal` aborts, rejecting with the signal's reason, instead of
  sleeping out the wait first.

### Server

- **Database schema version 13, rollback-safe** (compatible from 11).
  Version 12 adds one table, `invitation_groups`; version 13 is a marker
  with no table change, so a later release that relies on the Coolify
  options can require it. A 0.55.0 server still opens the database, and
  accepts such an invitation without its groups.
- Accepting an invitation adds the person to its groups and teams in the
  same transaction as their membership, each join audited as
  `group.member_added` or `team.member_added` attributed to the inviter,
  with the invitation's ID. The inviter's authority is checked again at
  that moment: a group deleted since, every group when the inviter may no
  longer add members to groups, and every group while `admin-step-up` is
  at enforce are skipped. The membership still succeeds; each skip is
  audited as `invitation.group_skipped` with its reason and recorded on
  the invitation.
- When a Coolify application Target holds `runtimeOnly` or `buildOnly`, a
  variable Varlatch creates in Coolify, including one it creates again
  after it was deleted there, is sent as runtime-only or build-only; a
  name in neither gets Coolify's default (both), as before, and existing
  variables keep their own flags. A Coolify instance that only has the
  older `is_build_time` flag is sent that flag alone, and still makes a
  build-time variable available at runtime.
- Every path that touches a Target keeps the options: an update that does
  not mention them, a Connection re-point, a credential replacement,
  pause, resume, revoke, a backup restore, and the migration manifest.
- **Off-site backup check with a read key given for one check.**
  `varlatch admin backup verify-remote` (and `varlatchd admin backup
  verify-remote`, inside a container) downloads and checks the newest
  archive of the live database delivered to the configured destination
  (or `--archive <id>`) with a bucket read key given for that one check
  and never stored on the host. With `--ask` it asks for the key ID and
  the secret on the terminal, echo off for both, and gives the terminal
  back with echo on after Ctrl-C, a closed terminal, `SIGTERM` or a
  suspend; without `--ask` it asks on a terminal only when the
  destination's own key is upload-only. `--read-credentials-file <file>`
  reads the key from a file instead (opened as root, a regular file of
  mode `0600` at most 16 KiB, never a FIFO, and read only once the
  command runs as the data directory's owner), here and on `backup run
  --json --verify-remote`. The key reaches `varlatchd` over its control
  socket for that call only and goes to the configured destination only
  (a redirect is refused, never followed); neither process writes, logs
  or prints it, both turn off core dumps before reading or asking for
  it, and its bytes are
  overwritten after the check (best effort: copies the Go runtime and the
  S3 client make while signing are out of reach).
- A remote check records only what it found about the copy: a pass, a
  failed check, or a copy not at the destination. A key the destination
  refuses ("the key cannot read the bucket"), a network or destination
  error, too little space or an interrupted check fail the command and
  record nothing, so the archive keeps its earlier result and Root KEK
  rotation's backup gate is unchanged. Status records keep the shape the
  previous release reads, so rolling back stays possible.
- An archive delivered to another destination than the configured one is
  refused before any key is asked for or anything is downloaded, naming
  both destinations.
- A remote check checks free space before downloading, never downloads
  more than an archive can be or than the free space allows, refuses to
  unpack an archive whose manifest lists more than the data volume holds,
  and stops once it would write past the space it found at the start,
  the restore's writes in the unpacked copy included; a full disk is this
  host's failure, never recorded as the copy's. It runs as its own
  admitted work under maintenance admission, for at most
  6 hours, and stops when the command that started it is interrupted,
  releasing the backup lock.
- `verify-remote` prints each check's own result and whether it was
  recorded, and says "Remote copy verified" only for a copy that passed
  every check with its result saved.
- **Visible warning for unchecked off-site backups.** While the live
  database's archives delivered to the configured destination have no
  checked remote copy, `backup status` and the dashboard warn (`No remote
  copy has been checked yet: run varlatch admin backup verify-remote with
  a key that can read the bucket`) instead of hiding it, and `varlatch
  doctor` reports it as an advisory failure (`backups.status`), never a
  mandatory one. A check of an earlier database's archive, or of a copy
  at another destination, does not clear it.
- A release download (the CLI and installers an installation serves)
  whose host answered just as the stall bound cancelled the request
  could be taken as a complete, empty file; it now fails as the host
  not answering in time.
- `varlatchd admin migrate state --write` accepts a migration journal in
  a reverse migration's phases, or rolled back, only from a reverse already
  under way, or as the reverse's first phase (`rollback`) over the same
  migration's open journal, and not once that journal records the end of
  the rollback window. Anything else is refused and nothing is written.
- `varlatchd admin migrate state` no longer writes the end of the rollback
  window into the migration journal when it reads it: a read never writes.
  The end is still recorded when the migration opens, and by an offline
  `admin migrate state --write`. A server whose database is schema 11 or
  later still refuses every reverse migration (its journal, barrier and
  export) whether or not the journal records that end, and `varlatch
  migrate --rollback` still refuses before it changes anything. For a
  migration an older release opened, the end may then be recorded only by
  a later locked write, so `varlatch upgrade` can ask you to confirm
  ending a rollback window that has in fact already ended (or need
  `--end-rollback-window` when it runs without a terminal).

### CLI

- `varlatch invite <name> [--role viewer|member|admin] [--group
  <name-or-id>]...` invites into groups and teams. Each `--group` is
  resolved by ID or exact name before anything is created: an unknown or
  ambiguous name, a form it does not take (`--group=<name>`), a missing
  value, or a server without `invitations.groups`, creates nothing. The
  printed result names the groups.
- Correction to the 0.55.0 notes: the conformance runs that show the
  TypeScript CLIs listing viewers in `member list` and `member exposure`,
  and inviting with `--role viewer`, use the TypeScript CLIs 0.22.4 and
  0.23.0 against this server, not 0.21.0 and 0.22.0.
- `varlatch self-update` still replaces the file it runs from (through any
  symbolic link to it), and says which file it replaced. When that file's
  name still holds the old version (such as `varlatch-0.54.1`), it adds a
  one-line hint that the name no longer matches the release inside, to
  rename it and update any link that points to it if you keep versioned
  file names. It never renames anything itself.

### Dashboard

- Access, People: the invite dialog lists the groups and teams you may add
  members to, to pick from (hidden on an older server, without
  `policy.manage`, or when the list cannot be read). A group picked but no
  longer confirmable blocks the invitation until it is confirmed again or
  removed, and a link whose groups the server did not confirm says so.
  Pending invitations show their groups, and a new link keeps the ones
  still there: the old link is revoked only once the new one carries them,
  and only while the server reports invitations' groups.
- The audit log describes `invitation.group_skipped`.
- On Access, Grants, a link with `?subject=` preselects that person or
  group only when you can see them in the list. Without `identity.read`, a
  link naming a person no longer chooses them for a new grant.
- Tab bars under a page header no longer show a stray vertical
  scrollbar; they still scroll sideways on narrow screens.

### Dependencies

- Tailwind CSS 4.1.18 in the dashboard's build (from 4.1.13). Its native
  package no longer downloads and unpacks anything at install, so the
  workspace no longer resolves `tar` at all: the override that pinned it
  for that install step is gone, and so is the TypeScript CLI's unused
  `tar` dependency (it calls the system `tar` command).

## 0.55.0 (2026-12-02)

A third built-in organization role, **viewer**, for people who need to see
what exists but must change nothing. A viewer sees which projects,
environments and items exist, and each item's metadata, in every tier,
and no values and no Contract; grants add more. The dashboard now shows
each person the controls their access on that project and environment
allows, from a new per-project permissions report, and an open dashboard
starts over when the person's role in an organization changes. **This release is not rollback-safe, and it closes the window for
migrating back to the TypeScript server**: take a backup first, and see
Upgrading below for the one-off schema upgrade the container image needs.

### API

- Invitations, role changes, identities, `/me/permissions`, removals and
  the exposure report accept or report the role `viewer`. A viewer sees
  every project, environment and item, and each item's metadata, in
  every tier, and no values and no Contract. Grants add access as for any
  role.
- `PATCH /v1/organizations/{org}/members/{member}` moves between any two
  of admin, member and viewer, ranked in that order. A change to a higher
  role is a promotion (`member.promote`), refused while the organization
  is frozen. A change to a lower role is a demotion (`member.demote`),
  allowed then. The same role is a no-op: it records nothing, needs no
  approval, and is allowed while frozen (admin to admin was refused
  before). Step-up approval titles name both roles, for example `Change
  "Ada" (idn_...) from admin to viewer`.
- Validation and strict retrieval no longer list an enum item's allowed
  values in an invalid value's reason when the caller cannot read the
  Contract (no `contract.read`, machines included). The reason reads "not
  one of the Contract's allowed values", and the verdict is unchanged.
- The TypeScript SDK exports `OrgRole` and uses it for `createInvitation`,
  `changeMemberRole` and an identity's `orgRole`.
- `GET /v1/organizations/{org}/projects/{project}/permissions` (capability
  `projects.permissions`) reports the caller's role, allowed project-scoped
  actions, and for each live environment its allowed actions and
  tailnet-conditional actions (`conditionalActions`), without grant or
  requirement ids. The TypeScript SDK adds `myProjectPermissions` and
  exports `ProjectPermissions` and `EnvironmentPermissions`.
- `POST /v1/organizations/{org}/members/{member}/exposure/confirmations`
  checks the caller's authority to confirm, from where the version's value
  lives, before it reads the person's exposure. A caller who may not
  confirm gets the same refusal whether or not the person received the
  version.

### Server

- **Database schema version 11, not rollback-safe.** The role checks of
  memberships, invitations, removals and the authority recorded at a
  removal accept `viewer`. The tables are rebuilt with every row, index
  and foreign key kept.

### CLI

- `varlatch invite <name> --role viewer` invites a viewer (the default stays
  `member`), and `varlatch member role <member> admin|member|viewer` moves a
  member between any two roles, printing both the new role and the previous
  role returned by the server (and the grants-stay reminder on demotions).
  `varlatch member list` and `varlatch member exposure` display `viewer` in
  text and JSON output.
- The TypeScript CLIs 0.21.0 and 0.22.0 list viewers in `member list` and
  `member exposure`, and their `invite --role viewer` works against this
  server. Their `member role` cannot set `viewer`: use this release's CLI or
  the dashboard.

### Dashboard

- When your role in an organization changes, an open dashboard drops
  everything it loaded and holds for that organization under the old
  role (pages, cached data, unsaved drafts, dialogs, downloads and step-up
  approvals), and shows that organization again only after it has read
  your new role. It reads your role again when the role-change
  signal arrives, when live updates reconnect, and while they are down.
- Access, People now has a role picker for invitations (`viewer`, `member`
  and `admin`, defaulting to `member`), a `viewer` role badge and help text,
  and one role-change dialog covering every pair of roles. Demotions list
  the Grants that stay (waiting for in-flight lookups and requiring
  reconfirmation if the person's role changes while the dialog is open),
  and moving someone to `viewer` also lists their personal environments.
- Project summaries, environment headers, the values grid, the item panel
  and the Contract page say "health unavailable" and leave out the Missing
  filter while the Contract is loading or cannot be read. A missing
  permission and a failed load are reported differently.
- Project rename and delete, environment creation and deletion (including
  derived environments by parent permission), per-environment value edit,
  add, delete and rotate controls, and the Contract editor, publish and
  rules controls are shown or hidden using the caller's per-project
  permissions (`GET .../projects/{project}/permissions`), hiding write
  controls while permissions load and keeping server-refusal handling as a
  fallback on older servers. Controls for organization-wide actions are
  hidden when the caller may not use them. Creating Grants, roles, groups,
  teams and network requirements needs only `policy.manage`; seeing the
  lists needs `policy.read`.
- In Access, a list that fails to load says so and offers Try again
  instead of reporting that there are none, and a refused credential or
  capability revocation is reported.

### Dependencies

- Dependency updates for published advisories:
  - `minimatch` 11.0.9 in the OpenAPI type generator's dependencies
    (GHSA-cf2h-pxjq-68xw, quadratic compile time for long wildcard
    patterns). It is build tooling and ships in no release artifact; the
    generator's only use of it matches remote `$ref` header rules, which
    the protocol configuration does not set.
  - `ws` 8.23.1 under the Convex client (GHSA-37g9-w4hg-h9qr, ws below
    8.23.0). Only the client's Node transport uses it; the dashboard uses
    the browser's own WebSocket.
  - `tar` 8.0.4 (GHSA-25mm-r35j-6hgm, tar 7.5.22 and later 7.x releases;
    fixed only in 8.x), for the Tailwind CSS native package's install step
    and as the TypeScript CLI's declared dependency. Neither reaches a
    Varlatch release: the dashboard ships as built files, and the
    TypeScript CLI calls the system `tar` command, not the library.

### Upgrading

- The release is not rollback-safe: once upgraded, an older `varlatchd`
  refuses the database. Going back means restoring the backup taken
  before the upgrade. On a host, upgrade with `sudo varlatch upgrade`
  and its confirmations ([Upgrade](docs/operations/upgrade.md#upgrade));
  the web app's upgrade guides you to that command. In a container, follow
  [Upgrading by digest](docs/self-hosting/docker-and-coolify.md#upgrading-by-digest)
  for a release that is not rollback-safe: take a backup, stop the old
  container, run the new image once with `admin schema upgrade` on the
  same volume, then deploy the new digest.
- Upgrading closes the window for migrating back to the TypeScript server
  (`varlatch migrate --rollback`), as soon as the upgrade starts, even if
  the upgrade then fails.
- A migration straight from the TypeScript server into this release has no
  rollback window. `varlatchd` records that in its migration journal as
  the migration opens (and whenever `admin migrate state` reads it), and
  `varlatch migrate` copies that record. `varlatch migrate --rollback`
  refuses before it changes anything, whatever release of `varlatch`
  opened the migration or asks for the reverse. This `varlatchd` refuses a
  reverse migration's journal, barrier and export as well.
  `varlatchd admin migrate state` reports `reversible`. The TypeScript
  installation's data volumes stay until `varlatch migrate --finish
  --delete-old-data` (see
  [the migration guide](docs/operations/migrate-to-0.50.md#no-rollback-window-into-schema-11-or-later)).
- In the container image, an older database is no longer upgraded when
  `varlatchd` starts, because this upgrade is not rollback-safe: use the
  container procedure above.

## 0.54.1 (2026-12-01)

0.54.0 was tagged but never published: advisories published after its
release checks had passed failed the release's dependency audit. 0.54.1 is
that release with the dependency updates below.

Root KEK rotation follow-ups. In the container image, the new `varlatchd
admin kek promote` changes the key files at the end of a rotation or an
abort in one one-off container, in place of the printed shell command
chains. `varlatchd admin kek verify` exits with status 3 only when the key
positively does not match the installation, and the rotation and recovery
guides keep every key file on any other failure. The database stays at
schema version 10, so rolling back to 0.53.0 is safe.

### Server and Operations

- `varlatchd admin kek verify` exits with status 3, printing `KEK
  verification failed: the key does not match this installation (exit
  status 3).`, only when the file holds a key, every Root KEK version's
  canary was read and decoded, and the key fails authentication against
  all of them; every other failure (the file or the database could not be
  read, a version row could not be read or decoded, a canary is a
  malformed envelope, the file holds no key, the installation is not
  initialized) exits 1. `admin kek restore` and `admin kek combine` say so
  when they could not check a key against every version, instead of
  calling it a mismatch. The recovery
  steps in docs/operations/key-rotation.md and docs/self-hosting/operate.md
  now remove a key file only on that positive mismatch and keep every file
  on any other failure, and keep the escrow a checked staged copy came
  from.
- `varlatchd admin kek promote --abort --next-fingerprint <fingerprint>`
  run again after it removed the aborted key (`root-kek-next` gone,
  `root-kek` holding the active version) reports the cleanup already done
  and exits 0, instead of refusing.
- `varlatchd admin kek rotate finish` on a host runs its backup check under
  the keys directory's lock, for the active version read under it, and
  `varlatchd` takes its data directory's lock before it reads the key
  files, so a concurrent `admin kek promote` cannot change them in
  between.
- In the container image, `varlatchd admin kek rotate begin` refuses a
  leftover `root-kek.new` or staged copy that is a symlink, a directory, a
  FIFO or a device (which `admin kek promote` would refuse at the end of
  the rotation), naming the entry and how to remove it on the host.
- `varlatchd admin kek rotate begin` with `--out` or `--custody-method` as
  its last argument, with an empty value, or followed by another flag, is a
  usage error (exit 64) wherever it is parsed. `--out --json` no longer
  writes an escrow file named `--json`, and `--custody-method
  --confirm-escrow` no longer takes the flag as the method; called
  directly, a value-less flag could index past its arguments and crash.
- New `varlatchd admin kek promote [--abort --next-fingerprint
  <fingerprint|none>] [--confirm-no-offhost-backup] [--json]` changes the key
  files at the end of a rotation in the container image. In the image,
  `rotate finish` and `abort` now print a `docker run ... admin kek promote`
  line (`promote --abort --next-fingerprint <fingerprint>` for abort) instead
  of a chain of shell commands: one one-off container that mounts the host
  keys directory read-write for this step only, and the data directory and
  the configuration read-only, with no network. Its only substitutions are
  the host paths, inside single quotes in `--mount
  type=bind,source='<host path>',...` arguments (a host path with a single
  quote, a double quote, a comma or a newline is not supported), and the deployed image
  digest (`docker inspect -f '{{index .RepoDigests 0}}' "$(docker inspect -f
  '{{.Image}}' <container>)"` prints it). `promote` runs only in the image
  (on a host it refuses and points to `rotate finish` and `rotate abort`),
  and only while varlatchd is stopped: it refuses while the lock varlatchd
  holds on `varlatchd.lock` in the data directory for its whole life is
  held, and holds a shared lock on it until it ends. It takes an exclusive
  lock on the keys directory before any check, as the key file steps of a
  host's `rotate finish` and `rotate abort` now do, so two of them never
  interleave; it re-reads `root-kek` right before renaming over it. It
  refuses when `root_kek_file` is the next key's name (`root-kek-next`) or
  when `root-kek` and `root-kek-next` are one file (hard links). When it
  finishes a rotation (`root-kek-next` holds the active version) it checks
  the backup as `rotate finish` does (the printed command carries
  `--confirm-no-offhost-backup` when no off-host destination is configured).
  `--abort` removes `root-kek-next` only while it is the file `rotate abort`
  read (a salted fingerprint of it, printed by abort), so a saved command
  run again later keeps a fresh key made for the next rotation, and it
  refuses when `root-kek` holds a retired version (the rotation switched).
  `promote` runs only while the database (opened read-only) is idle with no
  rotation in flight, and checks
  every key it keeps or installs against the active Root KEK canary. It
  refuses a `root-kek`, `root-kek-next`, `root-kek.new` or staged copy that
  is a symlink, a directory or a FIFO (it opens key files with `O_NOFOLLOW`
  and `O_NONBLOCK` and checks the open file is a regular file of key size).
  When `root-kek-next` holds the active version it stages a copy in a new
  file (`O_EXCL`), fsyncs it, renames it over `root-kek`, fsyncs the
  directory and reads `root-kek` back; only then does it remove leftover
  copies and, once `root-kek-next` is checked to be the file it read,
  `root-kek-next`, and fsyncs the directory again. Run again after an
  interruption, it completes the same steps; it refuses, changing nothing,
  when neither `root-kek` nor `root-kek-next` holds the active version.
  Without `--abort` it keeps a `root-kek-next` that does not hold the active
  version. Before, the printed shell commands could be broken by an
  operator's path, could follow a symlinked leftover, and removed
  `root-kek-next` with no directory fsync after the rename.
- On a host, `finish` and `abort` change the key files the same way (the
  key directory opened once, no symlink followed, no FIFO opened, a staged
  copy under a new random name instead of `root-kek.new`, the directory
  fsynced after the rename and after each removal), and refuse a key file
  that is not a regular file. `begin` removes a leftover copy only after the
  same checks, and refuses when `root-kek` is a symlink, so it never removes
  a file `root-kek` points to.
- `varlatchd admin kek rotate finish` refuses, and removes nothing, when
  neither `root-kek` nor `root-kek-next` holds the active Root KEK version
  (read again just before any removal). Before, if `root-kek-next` changed
  after the operator checked it, `finish` skipped the copy and still removed
  the rotation drop-in and `root-kek-next`. `abort`'s cleanup of a stray
  `root-kek-next` refuses the same way.
- `varlatchd admin kek rotate finish` on an already finished rotation checks
  that `root-kek` holds the active Root KEK version before it reports the
  rotation finished or asks for a restart, and refuses otherwise. `finish`
  and `abort` remove a leftover `root-kek.new` only once a key file is known
  to hold the active version: a refusal keeps it (it may be the one copy
  that does) and names it. `abort` with no rotation in progress now shows
  that refusal instead of saying there is nothing to abort, and on a host
  `begin` removes a leftover `root-kek.new` only after the same check.
- `varlatchd admin kek rotate status` says which key file holds the active
  Root KEK version (`Active key in:`, `activeKeyFile` in `--json`), checking
  a leftover `root-kek.new` (`newVersion`) and each staged copy
  (`stagedFiles`, with the version each holds) too. It reads them without
  following a symlink or blocking, and only when they are regular files of
  key size, so a FIFO under a leftover's name cannot hang `status` or the
  image's start-time schema check; it says why a leftover was not read. It,
  and the doctor in the image, advise removing a leftover copy only while
  `root-kek` holds the active version (in the image, with `admin kek
  promote`); otherwise the next action says to keep it and how to check it
  with `varlatchd admin kek verify --file`. In the image, `begin` no longer
  refuses a leftover when `root-kek` holds the active version: it keeps it
  and says `promote` removes it.
- Every varlatchd command (`serve`, `admin`, including `admin outbound
  check`, and the doctor) reads whether it runs as the container image
  through one helper, `keyenv.InImage`, instead of repeating the
  environment check.

### Dependencies

- Dependency updates for published advisories: `react-router-dom` and
  `react-router` 7.18.7 in the dashboard (GHSA-2rq8-3rm6-2w8f, a denial of
  service during server-side rendering; GHSA-qhgm-jj2j-75wj, prototype
  pollution in the deserializer of framework-mode data requests), and
  `cross-spawn` 7.1.2 through the MCP SDK (GHSA-ghv9-86vm-4v8m, command
  injection when spawning batch files on Windows). The dashboard renders in
  the browser only, with no server rendering or framework-mode data
  requests, and the MCP server never spawns a process through the SDK, so
  no installation was exposed.

### Documentation

- [Rotating the Root KEK](docs/operations/key-rotation.md): an abort whose
  last check refuses the copy back (because `root-kek-next` changed and no
  longer opens the active version) has already aborted in the database; the
  guide now gives the steps to recover the active version from escrow,
  on a host and in the image, without ever leaving `root-kek-next` missing,
  and with Shamir shares read from stdin rather than command arguments.
- The same guide keeps the changed `root-kek-next` and any plain escrow copy
  in a private recovery directory made with `mktemp -d`, says how to find it
  again after a retry, and ends with an explicit cleanup command, including
  when a check fails. It and [Operate and recover](docs/self-hosting/operate.md)
  now give the `docker run` commands for `kek restore` and `kek combine` on
  image-only installs (a private output directory, `-i`/`-t`, the deployed
  image digest) and the install step into the keys directory.
- [Operate and recover](docs/self-hosting/operate.md) installs a key
  recovered in the image as `root-kek` only after `kek verify` confirms it
  opens the active Root KEK version, and both guides remove the recovered
  copy when that check fails. A failed install is told apart from a failed
  check: the verified copy is kept, and removed only once the installed
  `root-kek` itself passes `kek verify`. In the rotation guide's recovery
  steps, a key is checked before it is installed, and a source (a plain
  escrow copy, or a key recovered into the image's output directory) is
  removed only when the source itself fails `kek verify`, never because
  the installed copy did. Shamir shares are typed with the terminal's echo
  off (`stty -echo`).
- [Rotating the Root KEK](docs/operations/key-rotation.md) gives the image's
  last step as the `admin kek promote` one-off container (and `promote
  --abort` for an abort) in place of the shell command chains.

## 0.53.0 (2026-11-30)

Online Root KEK rotation: `varlatchd admin kek rotate` replaces the
installation's Root KEK in place without downtime, rewrapping Organization
KEKs, JWT signing keys, and draining audit-export credentials while leaving
stored values and per-version DEKs untouched. The database goes to schema
version 10, safe to roll back to 0.52.0.
Limited OIDC bindings are hardened against tokens and rollbacks that would
read their limits as a plain claim.

### Server and Operations

- **Online Root KEK rotation (ADR-0066, phase 1; Go server only).**
  `varlatchd admin kek rotate begin|run|status|finish|abort` drives an
  escrowed, crash-safe, abortable Root KEK rotation on both systemd hosts
  (managing `/etc/systemd/system/varlatchd.service.d/rotation.conf`) and the
  container image (`/keys/root-kek-next`):
  - `begin` generates version N+1, verifies paste-back escrow (or writes a
    `0600` file via `--out` with `--custody-method`), installs the systemd
    drop-in, inserts the `pending` row in `root_kek_versions`, and records a
    Custody Attestation for version N+1 in the same transaction.
  - `run` restarts `varlatchd` to load both keys, transitions through
    `rewrapping` and `verifying` (rewrapping Organization KEKs one transaction
    at a time while serving continues), and commits the atomic switch
    (rewrapping JWT signing keys and draining audit-export credentials,
    updating `installation.kek_canary` and `installation.root_kek_version`,
    retiring version N, and returning `key_rotation_state` to `idle`).
  - `finish` refuses until a verified backup archive under version N+1 has
    been delivered to the currently configured `backup_destination` (or
    explicitly confirmed when no off-host destination is configured), then
    promotes `root-kek-next` over `root-kek` (preserving owner and mode),
    removes the drop-in and old key file, and restarts `varlatchd` with
    version N+1 alone (including on re-run if an earlier restart failed after
    file cleanup).
  - `abort` abandons a `pending`, `rewrapping`, or `verifying` rotation,
    rewrapping moved Organizations back to version N and reporting the exact
    HMAC window for approvals and idempotency keys created under version N+1.
  - `status` reports the active version, rotation state, `root_kek_versions`
    rows, Organizations per version, key files on disk, and next step (online
    or offline, with `--json`).
  - [Rotating the Root KEK](docs/operations/key-rotation.md)

- **Limited OIDC bindings hardened (ADR-0060).** A verified token that
  carries a claim whose name starts with `varlatch:` is refused before any
  binding is matched (`reserved-claim` in its `authentication.failed`
  event). A binding whose stored limits this server does not understand
  matches no token, and still counts as limited for its identity.
  A binding that itself requires a claim named `varlatch:...` (possible
  only for one created before 0.51.0, which reserved the prefix) now
  matches no token: recreate it with another claim name.
- **A Capability used more than once, revoked during an exercise, gives
  nothing.** The exercise checks it again in the job that records
  `capability.exercised`, as a single-use one already was.
- `varlatchd admin schema identity --json` adds `limitedOidcBindings`, the
  number of live limited OIDC bindings.

- **Backups, custody, guards, and doctor checks across Root KEK rotation
  (Go server only).**
  - Backups run during `idle` and `pending` (using the active version's canary)
    and refuse during `rewrapping`, `verifying`, and `aborting`. `admin kek
    verify`, `restore`, and `combine` verify against all rows of
    `root_kek_versions`, report the matched version, refuse overwriting the
    active `root_kek_file` with a non-active version (including through
    symlinks or missing-file paths), and warn when writing a non-active
    version elsewhere.
  - `varlatch upgrade`, `varlatch upgrade --rollback`, the dashboard Release
    tab pre-flight (`in-the-way`), container image automatic schema upgrades,
    `admin schema upgrade`, and `admin migrate` refuse while a rotation is
    open (`pending`, `rewrapping`, `verifying`, `aborting`, or switched but
    not yet finished), and fail closed if rotation status cannot be read.
  - `varlatch upgrade --rollback` warns when rolling back past 0.53.0 on a
    rotated installation (`root_kek_version > 1`). Start-time relabelling and
    offline `varlatchd admin kek relabel` repair Organizations left with
    `root_kek_version = 1` by older releases.
  - `varlatch doctor` adds advisory check `kek.rotation` (reporting `FAIL` as
    advisory when a rotation is open, unfinished, missing/mismatched
    `root-kek-next`, or has a stray file/drop-in; `PASS` with an informational
    note when Organizations were relabelled at start; and `UNKNOWN` when
    `varlatchd` is not running or rotation status cannot be read) and reports
    the newest retained backup archive per Root KEK version in
    `backups.status`.

- **Audit events (Go server only).** Added five installation-scoped audit
  events (`installation.kek_rotation_started`, `installation.kek_rotated`,
  `installation.kek_rotation_aborted`, `installation.kek_retired`, and
  `installation.kek_version_relabelled`), alongside
  `installation.custody_attested` for version N+1.

- **Database schema version 10 (rollback-safe to 0.52.0).** Adds
  `root_kek_versions` (with a partial unique index enforcing at most one
  in-flight rotation row) and seeds the current active version row from
  `installation`.

### Upgrading

- `varlatch upgrade --rollback` to a release before 0.51.0, and
  `varlatch migrate --rollback` to the TypeScript release, refuse while a
  limited OIDC binding (`exerciseOnly` or `singleExchange`) is live, and
  say how many there are: revoke them first, and create them again once
  the installation runs 0.51.0 or later.
- Your identity provider must not let workloads set claims whose names
  start with `varlatch:`.
- The single exchange of a token does not span a migration back to the
  TypeScript release and forward again. After such a round trip, wait 24
  hours and 60 seconds from the migration back before creating limited
  bindings again.


## 0.52.0 (2026-11-29)

Upgrades from the web app: on a systemd host, an Installation Admin can
upgrade to the next release from the dashboard's Release tab, after a
check of everything the upgrade needs and a passkey step-up, through a
root helper the host turns on with `sudo varlatch upgrade --enable-web`.
Webhook URLs are now stored encrypted, and `varlatchd` and `varlatch
doctor` check the key files on the host. The database goes to schema
version 9, safe to roll back to 0.51.0.

### Dashboard

- **Upgrade to the next release from the Release tab (ADR-0065, phase 2;
  the Go server on a systemd host whose operator ran `sudo varlatch upgrade
  --enable-web`).** When every line of the pre-flight passes, the new
  seventh one among them (the host helper is installed and answered at the
  last release check), the tab shows **Upgrade to <version>**. It says what
  happens and that Varlatch is unavailable for about a minute, then asks
  for your approval with a trusted passkey. The tab then follows the host:
  waiting for it (with a cancel until it takes the request, and "too late"
  after), verifying the release, backing up and checking the delivered copy,
  restarting, checking health, done; it says when the host did not answer,
  and each refusal or failure in words, with what it changed, and reloads
  once the new release answers. A version the host undid is not offered
  again; a newer one is. While the button is offered, the tab looks every
  10 seconds, so another admin's request and its progress show up. Every
  signed-in dashboard shows "Varlatch is restarting for an upgrade" before
  the stop. The commands stay on the card. The audit log describes the new
  upgrade events.
  [Upgrading from the web app](docs/operations/upgrade.md#upgrading-from-the-web-app)

- **The Release tab checks an upgrade before you run it (ADR-0065, phase
  1; the Go server only).** When a newer release is known, the tab shows
  whether it is rollback-safe for the release this installation runs, a
  pre-flight checklist (the host's release check ran in the last 36 hours
  and verified the release; a backup destination with a delivery in the
  last 24 hours; a Custody Attestation for both keys; free space for the
  snapshot and the database copy; no upgrade, rollback, restore hold,
  maintenance or open rollback window in the way; the release declared
  rollback-safe for exactly this one), each failure with what to do, and the
  exact commands for this installation: `sudo varlatch upgrade <version>`
  on a systemd host, one release at a time for a jump that skips releases;
  the verified digest, the schema check and the redeploy steps for Coolify
  and Docker. The server says how `varlatchd` runs, so the "as a service /
  in a container" choice is gone from the tab.
  [The pre-flight checklist](docs/operations/upgrade.md#the-pre-flight-checklist)

### API

- **Upgrades asked for in the web app: the request route (ADR-0065, phase
  2; the Go server on a systemd host, capability `installation.upgrade`).**
  `GET /v1/installation/upgrade-request` is the last request and how far
  the host got with it; `POST` files one for the release the Release tab
  offers when every pre-flight line passes, with a step-up approval with a
  trusted passkey bound to that request (operation
  `installation.upgrade`); `POST .../{upgradeRequest}/cancel` cancels it
  until the host takes it, and says when it was too late. New audit
  events: `installation.upgrade_requested`, `_cancelled`,
  `_cancel_too_late`, `_refused` and `_undone`; `installation.upgraded`
  says `source: web` and the request for an upgrade a request asked for.
  The dashboard's live updates gain an `installation` event, the restart
  notice. A record of the request that cannot be read is named in the
  state's `unreadable`, never an error. The pre-flight's in-the-way line
  fails for a version root's upgrade journal says the host undid after the
  stop, or rolled back from, so it is not offered again; its helper line
  fails when the helper could not take the last request. The pre-flight
  line ids (`UpgradePreflightLine.id`, new in phase 1 above) gain
  `helper`, the host helper's line; no earlier release has the enum.

- **`GET /v1/installation/release` answers more (the Go server only).**
  New members, absent from a server that does not send them: `deployment`
  (`systemd` or `image`), `schemaVersion`, `target` (what the host verified
  of the newer release, or why it could not), `rollbackSafe` and
  `preflight` (the checklist's lines). Existing members are unchanged.

### CLI

- **`varlatch whoami` no longer shows a placeholder as your email.** An
  account with no email address, as every passkey-only account is, holds a
  placeholder address under the reserved `.invalid` domain
  (`<identity>@varlatch.placeholder.invalid`), and `whoami` printed it on
  its `Email` line as if it were yours. The human output now leaves the
  line out for such an address, as the dashboard already did. `whoami
  --json` is unchanged: `identity.email` still holds what the server sent,
  and a script tells a placeholder by its `.invalid` ending.

- **A host helper for upgrades asked for in the web app (ADR-0065, phase
  2; systemd hosts only, off unless you turn it on).** `sudo varlatch
  upgrade --enable-web` installs root oneshot units: `varlatch-upgrade.path`
  and `.service`, which run `varlatch upgrade --from-request` when
  `varlatchd` writes a request; `varlatch-upgrade-recover.service`, which
  finishes or undoes an interrupted upgrade at boot (`varlatch upgrade
  --recover`); and the daily release check's timer, which also records the
  helper's heartbeat. It writes `/etc/varlatch/web-upgrade.conf` and makes
  the root-only `/var/lib/varlatch-upgrade/taken`, and refuses when that is
  not on the data directory's file system. `--disable-web` removes them.
  The helper takes a request by renaming it into that directory, reads it
  as untrusted input, finds and verifies the newest release itself, refuses
  what `sudo varlatch upgrade <version> --yes` would not do without an
  override (and a version the host undid, or when no backup destination is
  configured), and runs the same engine with its snapshot uploaded and
  checked off the host before anything stops (`admin backup run --json
  --verify-remote`). It records each step for the dashboard through the
  new `varlatchd admin upgrade-request record`. A run that cannot take a
  request leaves it in place, records the problem in the helper's
  heartbeat and tries again a minute later; `varlatch doctor` reports a
  unit systemd failed (`release.web-upgrade-units`). `varlatch setup` asks
  whether to turn it on, default no.
  [Upgrading from the web app](docs/operations/upgrade.md#upgrading-from-the-web-app)

- **`varlatch upgrade --check` verifies the newer release it finds.** It
  downloads that release's `SHA256SUMS`, its signature, `release.json` and
  `varlatchd-image.txt`, verifies them as an upgrade would, and records
  what they declare (or why they did not verify, which it also says on
  standard error) through the new `varlatchd admin release-check
  record-target`, in `release-target.json` beside the check's record. The
  check's own answer and exit status are unchanged. Nothing schedules the
  check yet:
  [Scheduling the release check](docs/operations/upgrade.md#scheduling-the-release-check)
  gives a systemd timer and a cron line.

### Server

- **Schema version 8, rollback-safe.** `approval_intents` takes the new
  operation `installation.upgrade`: `varlatch upgrade` makes both approval
  tables again with their rows; the release before opens the database as
  it is. A reverse migration to 0.23.1 leaves such approvals out.

- **A new audit event, `installation.upgraded`.** The release an upgrade
  went to records it once per upgrade, from root's upgrade journal
  (`/etc/varlatch/upgrade.json`), when it serves: from, to, the journal's
  id, the new binaries' SHA-256, the pre-upgrade snapshot's archive, the
  start and end times, and `source: host`. It has no actor and no
  Organization; Installation Admins see it in the installation's audit log.

- **Key files are checked before `varlatchd serve` reads them.** A Root KEK
  or backup key file that is not a regular file stops the start, with exit
  78. One its group or others may read is logged as a warning at each start
  and fails `varlatch doctor`, but the server still starts. Tighten it to
  0600, or 0400 in the container image.
- **No tailnet join key stays on disk after the join.** `varlatch setup`
  removes its copy, `/etc/varlatch/tailnet-auth-key`, once the node has
  joined. A new advisory `doctor` check, `tailnet.auth-key`, reports any
  auth key file still there after the join.
- **The bucket key is checked.** `doctor` fails a bucket key file
  (`writeCredentialsFile`) that is open to others, writable by its group,
  or readable by a group other than the service's (`files.bucket-key`).
  Each upload logs the same warning. A new advisory check,
  `backups.bucket-key-read`, asks the destination whether the key may
  read archives, with one `HEAD` request that downloads nothing.
  [Scoping destination credentials](docs/operations/backup.md#scoping-destination-credentials-per-provider)

- **Webhook URLs are stored encrypted (the Go server only; database schema
  9).** A webhook's URL may carry a token, so it now rests sealed under its
  Organization's key, as its signing secret does. Every reader (the API,
  delivery, the member review, the audit events' redaction, the outbound
  destinations check in the dashboard and in `varlatchd admin outbound
  check`) opens the envelope and refuses a URL whose envelope does not
  open. At each start, and on every delivery pass, `varlatchd` seals the
  URL of every webhook that has none yet: existing ones, imported ones, and
  ones a restore brings in. This release still keeps the plaintext copy
  beside it, so the release before works after a rollback; while both
  exist, the plaintext copy is the URL read, and the envelope is sealed
  again when it holds another one. The next release removes the plaintext
  copy, and the envelope becomes the only source.

### Upgrading

- Schema 9 is rollback-safe: it adds one column. The container image
  upgrades it at start; a systemd host runs `varlatch upgrade`. Rolling
  back to 0.51.0 keeps every webhook working. A URL changed there is the
  one this release reads, and is sealed again when this release starts.
  `varlatchd admin outbound check` reads the Root KEK file once a webhook
  URL is sealed, as the other offline admin commands do.

## 0.51.0 (2026-11-27)

New ways for brokers and agents to use a Secret without reading it, on the
Go server: Capabilities issued for another broker, one-time codes (TOTP)
from a stored seed, OAuth connections that keep their tokens current,
one-time entry links through which someone enters a Secret's value, and
destinations for brokers that type into pages and applications. The
container image now upgrades the database schema when it starts, when the
previous release can still open the result. The database goes to schema
version 7, safe to roll back to 0.50.2.

### API

- **Capabilities issued for another broker, exercise-only credentials, and
  tokens exchanged once (#421, the Go server only).** Existing calls are
  unchanged; `/v1/meta` lists `capabilities.delegate`,
  `capabilities.single-use` and `auth.oidc.limits`, which a client checks
  before it relies on a limit (a server without them ignores the new
  members). [Brokers on many machines](docs/reference/ci-and-machines.md#brokers-on-many-machines)
  shows the calls.
  - A new action, `capability.issue`, granted like any other but held by no
    built-in role, lets a service, workload, ci or broker identity issue a
    Capability for the broker it names (`brokerIdentityId`). Only that
    broker can exercise it; the issuer can list and revoke it, never
    exercise it. Removing the issuer's grant refuses the next exercise;
    retiring the issuer revokes what it issued, as retiring a broker or an
    agent does, also when an earlier release retired it after a rollback:
    the start after it revokes what that retirement left live.
  - `singleUse` at issuing: exercised once.
  - An OIDC binding takes `exerciseOnly` (the exchanged credential exercises
    the broker's Capabilities and is refused everything else, reads
    included), `runIdClaim` (only Capabilities whose `runId` equals that
    claim of the token) and `singleExchange` (each token exchanges once, by
    its issuer and `jti`, or by the token itself without a `jti`; always on
    with `exerciseOnly`, off for existing bindings). Claim names that start
    with `varlatch:` are reserved. An identity's live bindings for one issuer
    must be all limited or all unlimited; mixed ones exchange nothing.
  - The `Action` enum gains `capability.issue`: a client generated from the
    earlier document that rejects unknown values needs regenerating.
  - The database schema is version 4 (two new tables). It is rollback-safe:
    on an earlier release, as after a reverse migration to 0.23, an
    exercise-only credential, a limited binding, a delegated Capability and a
    single-use Capability are refused, never unlimited.
- **One-time codes (TOTP) from a stored seed (#417, the Go server only).** An
  item can hold the seed of one-time codes, given as an `otpauth://` URI;
  exercising a Capability that names it gives the code and how long it is
  valid, never the seed. Existing calls are unchanged; `/v1/meta` lists
  `values.totp`. [One-time codes](docs/reference/one-time-codes.md) shows the
  calls.
  - `otpauth` goes where `value` would, when setting a value, in a change set
    and when starting a rotation (which then gives the codes of both seeds):
    an earlier server refuses the request. `value` is no longer a required
    member of those requests in the document; one of the two is.
  - An exercise takes `minValiditySeconds` (else the next code, with its
    start) and `fresh` (a code not given before, else 429), and its items
    carry `kind`, `expiresAt`, `expiresInSeconds`, `notBefore` and
    `startsInSeconds` for a code.
  - No retrieval, run, export, scan, integration or reference delivers a
    seed. Items that hold one are listed with `totp` (issuer, account,
    digits, period, algorithm). A disclosure that names one and says
    `totpSeeds` discloses it to whoever holds `secret.reveal`, audited.
  - `callerView.withheld` gains the reason `one-time-code` with `requires:
    secret.use` (strict retrieval): both were closed enums, so a client
    generated from the earlier document that rejects unknown values needs
    regenerating.
  - `varlatch values set` and `values rotate` take `--totp`; the dashboard
    adds, replaces and reveals seeds.
  - The database schema is version 5 (one new table). On an earlier
    release, as after a reverse migration to 0.23, an item that holds a seed
    has no value and cannot be deleted there (it returns live once a server
    that knows seeds is back, unless a value was written under that name).
- **OAuth connections with token write-back (#418, the Go server only).** An
  item can be an OAuth connection: Varlatch keeps the client secret and the
  refresh token, refreshes in one place, and an exercise gives the access
  token and when it expires. Existing calls are unchanged; `/v1/meta` lists
  `oauth.connections`. [OAuth connections](docs/reference/oauth-connections.md)
  shows the calls, and what to register at
  [Google](docs/reference/oauth-google.md),
  [Microsoft](docs/reference/oauth-microsoft.md) and
  [another provider](docs/reference/oauth-generic.md).
  - New operations under `…/environments/{environment}/oauth-connections`:
    list, make, look up, change, discover a provider, connect (a person, in
    their session: authorization code with PKCE), refresh, disconnect. An
    earlier server answers 404.
  - An exercise's items gain `kind: oauth`; `minValiditySeconds` refreshes
    first; 429 with `Retry-After` when there is no token now, reason
    `connection-unavailable`, and 403 when a person has to act.
  - A connection can name the hosts its token may go to: issuing a Capability
    for another destination is refused (`connection-host`), and so is an
    exercise (`destination-mismatch`).
  - No path delivers a refresh token or a client secret, `secret.reveal`
    included. Items are listed with `oauth` (preset, grant, status, account).
  - `callerView.withheld` gains the reason `oauth-connection` (strict
    retrieval), a closed enum: a client generated from the earlier document
    that rejects unknown values needs regenerating.
  - A generic provider's addresses are all on one host, or on hosts the
    request names (`provider.endpointHosts`), which are then in the redirect
    URI; the dashboard shows them before the client secret can be typed. A
    connection to a person's account is made, and once connected deleted, by a
    person.
  - A connection belongs to the Organization: when the member who connected
    it leaves, the background refreshes that keep its refresh token alive go
    on. Disconnect it to end them.
  - The dashboard makes, connects, pauses, changes and disconnects them.
  - The database schema is version 6 (two new tables). On an earlier
    release, as after a reverse migration to 0.23, a connection has no value
    and nothing refreshes it; a reverse migration carries no tokens.
- **One-time entry links for a secret's value (#426, the Go server only).** An
  application makes a link with which a person enters one Secret's value on
  Varlatch's own page, once, so the application never handles it. Existing
  calls are unchanged; `/v1/meta` lists `values.entry-links`.
  [Entry links](docs/reference/entry-links.md) shows the calls.
  - New operations: `…/environments/{environment}/entry-links` (make, list,
    look up, cancel), and `/v1/entry-links/lookup` and `/submit`, which need no
    credential but the link's own secret (and a signed-in person's bearer, for
    a link that is not open to anyone). An earlier server answers 404, and 401
    without a credential.
  - Two new actions, `entry-link.create` and `entry-link.create-open` (a link
    whoever has it can use), held by no built-in role and counting for
    service, workload, ci and broker identities. They read, reveal and replace
    nothing. A person makes links with `config.value.write`, and sees and
    cancels their own without it. The `Action` enum
    gains both: a client generated from the earlier document that rejects
    unknown values needs regenerating.
  - A link lives an hour at most, works once, and only while the item is what
    it was when the link was made. `accepts: otpauth` takes the seed of
    one-time codes. OAuth connections are not entered through a link.
  - A link ends with the credential that made it: revoked, its identity
    retired, a service credential expired, an OIDC binding revoked, any of a
    person's credentials revoked from elsewhere, their other browsers signed
    out (Sign out everywhere else), or their membership ended. An exchanged
    credential's or a bearer's expiry and a sign-out end none.
  - Under `passkey-verification`'s enforce, a link open to anyone is refused.
  - `value.written` gains `entryLinkId`; an event without an actor can be what
    somebody did with a link open to anyone, which `actor=varlatch` leaves out.
  - The dashboard and the CLI (`values ask`, `asked`, `ask-cancel`) make, list
    and cancel links.
  - The database schema is version 7 (one new table). An earlier release
    ignores it, and a reverse migration carries none of it.
- **Destinations and targets for brokers that type (#419, the Go server
  only).** A Capability can name pages (`web:https://portal.example.com/login`)
  and desktop applications on the broker's machine (`app:CRM Client@idn_…`) as
  destinations, and `pipe:` (a JSON document over a pipe) and `field:` (typed
  into a field) as targets. Hosts and the targets of a request are unchanged.
  `/v1/meta` lists `capabilities.destination-kinds` and
  `capabilities.target-kinds`.
  [Pages, applications and pipes](docs/reference/typed-destinations.md) says
  how they are compared, and what a broker can still do: Varlatch compares what
  the broker reports.
  - An exercise's `destination` is `{ host, port }`, `{ url, topUrl? }` or
    `{ app }`. An address that could be read two ways matches nothing; queries
    and fragments are neither compared nor recorded. Audit events have the
    page's path and the application's name, never a window's title.
  - Pages over `http:` are allowed when they are written out. The dashboard
    marks them: they are not encrypted.
  - Issuing refuses hosts beside pages or applications (`mixed-destinations`),
    an application on another machine than the broker's (`app-machine`), and a
    target no destination takes (`target-without-destination`). An exercise
    refuses a placement its destination does not take
    (`placement-not-for-destination`).
  - Audit events gain `destinationKind`, `selector` and `topDestination` for
    these kinds. A `;` or a character that does not show in a target's name is
    percent-encoded in `targets` and `placements`; `field:` and `pipe:` take
    neither.
  - An OAuth connection's hosts bind pages too, and a connection that names
    hosts goes to no application.
  - No schema change. On an earlier release, as after a reverse migration to
    0.23, such a Capability matches nothing.

### Server

- **The container image upgrades the database schema when it starts.** An
  installation that runs the image is upgraded by deploying a newer
  release's digest, but `varlatchd` never upgraded the database schema
  there: on a database of an older schema the new container stopped with
  `run varlatch upgrade`, a command for systemd hosts, and kept restarting
  until the previous digest was deployed again. This happened from 0.50.0
  to 0.50.2 (schema 2 to 3). Now, in the image, `varlatchd serve` applies
  the schema upgrade itself before it serves, when the upgrade is
  rollback-safe (the release that wrote the database still opens it
  afterwards), and logs it; the previous digest then still serves the
  upgraded database, with no restore. An upgrade that is not rollback-safe
  is refused and changes nothing, and the message gives the steps: a
  backup with the previous image, then `varlatchd admin schema upgrade`
  with the new image in a one-off container. A systemd installation is
  unchanged: `varlatch upgrade` applies the schema upgrade, with its
  snapshot and its way back. `varlatchd admin schema status` in the image
  says which of the two an upgrade is.

### Upgrading

- The container image: an installation on 0.50.0 or 0.50.2 can set this
  release's digest and redeploy; the schema upgrade runs at start. See
  [Upgrading by digest](docs/self-hosting/docker-and-coolify.md#upgrading-by-digest).

## 0.50.2 (2026-11-26)

A security fix release. 0.50.1 was tagged but never published: its changes
are part of this release.

### Server

- **Retiring an identity revokes its Capabilities.** Retiring an identity
  did not revoke the Capabilities issued for it, or the ones it issued as a
  Broker: a retired identity's Capabilities kept working until they
  expired, up to 24 hours, and worked again if the identity was
  reactivated. Now retiring an identity revokes them, and issuance checks
  the Broker and the Agent again before a Capability is created. At first
  start after upgrading, the server revokes any Capability an earlier
  release left behind this way: issuing and exercising Capabilities answer
  503 until that one-time cleanup finishes. The database goes to schema
  version 3 (indexes only, safe to roll back).
- **Revoking a browser credential ends its session.** Revoking another
  browser's credential, or signing out everywhere else, left that
  browser's session in place, so it could sign itself back in without its
  passkey for as long as the session lasted. Now revoking a browser
  credential ends the session it came from, and Sign out everywhere else
  (the new `POST /v1/me/sessions/sign-out-others`) ends every other
  browser's session, including browsers that held no valid credential at
  the time. Signing out ends the session on the server, and if the server
  cannot end it the page says so.

### Upgrading

- A systemd installation: `varlatch upgrade`, which applies schema version
  3 (`varlatchd admin schema upgrade`).
- The container image: set the new digest from this release's
  `varlatchd-image.txt` and redeploy. From 0.50.0, the 0.50.2 image does
  not upgrade the schema itself and stops on the older database: run its
  `varlatchd admin schema upgrade` once first, as
  [Upgrading by digest](docs/self-hosting/docker-and-coolify.md#upgrading-by-digest)
  describes, or upgrade straight to a later release.
- `varlatch migrate` now starts from 0.23.1, the patched TypeScript
  release: upgrade a 0.23.0 installation to 0.23.1 first. A rollback within
  the window returns to 0.23.1.

### CLI


- **`varlatch migrate --rollback` no longer removes what the rebuilt
  TypeScript installation took in once it may have served.** In 0.50.0, once
  the rollback had started the rebuilt 0.23.0 installation on its address, a
  `--resume` whose start of it failed again, a failed check of the public
  URL, a failed tailnet handoff, or `--abort` could undo the rollback and
  remove its fresh volumes, with every write made to it since. The journal
  now records a start of the rebuilt release (`rollback.servedAt`) just
  before it is started. From then on any failure, a failed start included,
  stops with the fresh volumes and the `rollback-transfer` phase kept: fix
  the cause, then run `varlatch migrate --resume`. `--abort` refuses from
  that state. Before then, `--abort` undoes the rollback as before, a
  failed check of the fresh volumes in the transfer leaves it pending
  (repair, then `--resume`), and every repair printed keeps `varlatchd`
  stopped. A rollback begun by 0.50.0 and interrupted in its transfer
  counts as started, and `--resume` records it so at once. An undo of a
  rollback begun by 0.50.0 puts the TypeScript installation back on its own
  volumes but does not delete the fresh ones (`rollback.keptVolumes`, shown
  by `--status`): check which still exist, then reconcile and remove them.
  A 0.50.0 CLI does not read a rollback journal of 0.50.2: use 0.50.2 to
  resume it.
- **The tailnet handoff of `varlatch migrate` waits for Tailscale to free
  the name.** Tailscale does not make a machine name free again the moment
  a node lets go of it: a rename to it a second later is accepted, but
  applied as `<name>-1`. In 0.50.0 the handoff renamed the new node right
  after the old one, so the name could read back as `<name>-1`, the
  handoff failed, and its undo could fail the same way giving the old node
  its name back, leaving both installations closed until the name was
  renamed by hand. Now, on Tailscale, a rename that reads back as the name
  with such a number, or that is refused as taken, while the API lists no
  other device under the name, is made again after 1, 2, 3 and then every
  5 seconds, for up to 45 seconds within the handoff's deadline, and the
  CLI prints `Waiting for the tailnet to release the name <name>`. This
  holds for the migration, its undo and the rollback. A name another
  device holds, or any other name read back, still fails at once. The
  undo's two renames share its 60 seconds: when the first leaves too
  little time for the second, the undo is left pending, and `varlatch
  migrate --resume` runs it again. Nothing changes on Headscale.
- **Tailnet handoff errors no longer drop a confirmed name refusal or claim a
  listed holder when the wait ends.** When a tailnet rename retry's read-back
  is cut short by the release deadline after a stale first listing, the
  handoff keeps the last confirmed name error instead of reporting the stale
  read-back. When a pending undo's deadline runs out after a taken-name
  refusal where an earlier listing showed no other device under the name,
  the error now states that no device was listed instead of sending the
  operator to rename or delete another device.

## 0.50.0 (2026-11-25)

### What 0.50.0 is

0.50.0 is a new Varlatch server and a new CLI (ADR-0059). The server is one
program, `varlatchd`: the API, the dashboard, the live views, the sync to
platforms, the audit export and the backups, with its database (SQLite) in
one directory of its own. It runs as a systemd service on Linux (amd64 and
arm64), or as the container image `ghcr.io/varlatch/varlatchd`, with a
read-only root filesystem if you like. The CLI is one program too, for Linux,
macOS and Windows. The `/v1` API, the encryption
and the semantics of values, Contracts, grants and audit are those of 0.23.0;
the differences are listed below.

What left:

- **Docker Compose, PostgreSQL and Convex**, for the server. Nothing of
  Varlatch's but `varlatchd` runs on the host. (Convex stays a platform
  values can be synced to.)
- **Node.js.** The CLI is a native program; `varlatch-cli-<version>.cjs` is
  not published any more.
- **The server's `VARLATCH_*` settings** and `.env`. The server reads one
  file, `/etc/varlatch/varlatchd.conf`. The variables the CLI and
  applications read (`VARLATCH_TOKEN`, `VARLATCH_SERVER` and the like) stay.
- **`NODE_EXTRA_CA_CERTS`**, for the server: it trusts the system's
  certificate authorities, or the file `SSL_CERT_FILE` names.
- **`varlatch adopt`, and the Compose forms of `setup`, `doctor`, `move`,
  `upgrade` and `admin`** (`--dir`, `admin backup create` and `verify`). The
  Go CLI's forms of those commands are a Go installation's: see `varlatch
  --help`. For a Compose installation keep the 0.23.0 CLI, as `varlatch-ts`.
- **The backup timer of `infra/host-backup`.** `varlatchd` makes its backups
  itself (`backup_interval`), to the same kind of destination, under the same
  Backup Encryption Key.

### Upgrading to 0.50.0

A Compose installation is not upgraded in place: `varlatch migrate` moves it,
with a dry run, a short downtime and 30 days to go back. Follow
[Migrating an installation to Varlatch 0.50](docs/operations/migrate-to-0.50.md).

1. **Upgrade to 0.23.0 first**, with its published images, and let it run.
   `varlatch migrate` starts from that release only.
2. **Before:** Docker Compose 2.32.0 or later; a backup destination with read
   credentials; the Backup Encryption Key and the Root KEK. Look for settings
   without a counterpart: `varlatch migrate` carries the outbound allow list
   over and warns of `NODE_EXTRA_CA_CERTS`.
3. **The dry run** (`varlatch migrate --dry-run`) copies and checks everything
   with no downtime, and says how long the migration will take.
4. **The migration.** People sign in again, with the same passkey. CLIs,
   machine credentials, OIDC and applications keep working at the same
   address, released CLIs included.
5. **After, check:** `sudo varlatch doctor`; `sudo varlatch admin backup run`
   and `sudo varlatch admin backup test-bucket`; `sudo varlatch admin outbound
   check`; the Sync Targets, the webhooks and the audit export in the
   dashboard; a sign-in and a `varlatch run` from a client. Do not start,
   recreate or redeploy the old installation.
6. **To go back** within 30 days: `varlatch migrate --rollback`, which keeps
   what changed since. **When you are sure:** `varlatch migrate --finish`,
   which cannot be undone.

The CLI on each machine: `varlatch self-update` of a CLI before 0.50 cannot
install 0.50.0 (it installs nothing, and answers that the release has no
single-file CLI). Run `install.sh` (or `install.ps1`), or `brew upgrade
varlatch` ([Install the CLI](docs/reference/install-the-cli.md)).

An archive made by a release before 0.50 is turned into one 0.50 restores with
`varlatch migrate --from-archive`. An installation of a 0.50 prerelease is upgraded
in place, with `sudo varlatch upgrade`. From 0.50.0-rc.4 on, `sudo varlatch
upgrade --rollback` goes back to the release the last upgrade came from; to
0.50.0-rc.2 or rc.3 it prints the commands to run by hand instead
([Go back](docs/operations/upgrade.md#go-back)).

After every restore, the installation is held: it serves, and what it would
deliver or destroy on its own waits for `sudo varlatch admin restore resume`
([Backup and recovery](docs/operations/backup.md)).

### Security

- **Dependencies with published advisories are updated:** `klauspost/compress`
  (GO-2026-6865), `andybalholm/brotli` (GO-2026-6888), `golang.org/x/net`
  (GO-2026-6860, GO-2026-6866) and `golang.org/x/crypto` (GO-2026-5932). The
  prereleases before this one called the affected code of the first two, in
  `varlatchd` and in the CLI's Broker; the others were linked and not called.
  The image's base is distroless on Debian 13, whose certificate authorities and
  time zones are current. A nightly check now names any advisory that concerns
  code the programs call.

### API

- **`GET /v1/installation/listeners` has a new node check reason,
  `TAGS_DIFFER`.** On a self-hosted control server (Headscale) the tailnet
  node's tags are its pre-auth key's, and when they are not `tailnet_tags`
  the node check fails with `reason: TAGS_DIFFER`: tailnet access stays
  closed until they match, and `observed.warnings` names both sets (`varlatch
  doctor` says it too). `ObservedCheck.reason` is a closed enum, so a client
  generated from the earlier document that rejects unknown values needs
  regenerating; the dashboard shows the new reason.
- **The published OpenAPI document now matches what the server returns.**
  The test suite checks the `/v1` responses it receives against
  `openapi.yaml` (status, content type and JSON body, errors included),
  and the bodies of requests the server accepted; query parameters and
  headers are not checked, nor is `POST /v1/tokens/convex`, which is
  outside the contract. The document was corrected where it differed. The
  server itself did not change, so these are corrections, not API
  changes, though a client generated from the document may notice them:
  - An identity in the identity listing carries no `createdAt`. It never
    did.
  - A newly created identity (`POST /v1/organizations/{org}/identities`)
    is no longer described as a full identity. It carries `id`, `name`,
    `kind`, `disabled`, `credential` and `credentialExpiresAt` only: no
    `createdAt`, `lastSeenAt`, `email`, `image`, `orgRole` or
    `removedAt`. Its `kind` is one of the machine kinds (never `human`),
    and `disabled` is always `false`.
  - An audit event's `resource`, `authorization`, `tailnetContext` and
    `metadata` may be `null`.
  - Every operation now documents its error responses, including the
    installation endpoints' 403 and the tailnet endpoints' 401.
  - An Organization rename's `name` is limited to 200 characters after
    trimming, which the schema no longer states as a raw length.

### Access

- **A route inside a Project or an environment checks the Organization
  first.** A caller with no role, no Grant and no machine identity in the
  Organization now gets the answer for an unknown Organization (404
  `RESOURCE_NOT_FOUND`, "Organization not found") before the Project or
  environment is looked up, whatever the path names. This includes the
  capability routes, which answered "Not found" to another Organization's
  machine, and requests whose body would not have passed validation. A
  person's refusal is audited as `authorization.denied` with no `action`
  and no Project or environment. Members, including those whose only
  authority is a Grant scoped to a Project or an environment, and the
  Organization's own machines are not affected.

### Dashboard

- **Cached 0.23.0 dashboards clear after a migration to 0.50 (#470).** The Go
  server's dashboard HTML and `/varlatch-config.js` now answer
  `Cache-Control: no-cache`, and the 0.23.0-only `/convex/*` and legacy
  Better Auth `/auth/` paths (plus `POST /auth/varlatch-token` without a
  CSRF header) send `Clear-Site-Data: "cache"` without clearing cookies so
  browsers drop a cached 0.23.0 page on its first call.
- **Live updates say nothing about an Organization you may not read.** The
  Go server's stream kept sending change signals (which domains changed and
  when, never what) to members of an Organization frozen for an incident,
  and to people whose sign-in `passkey-verification` refuses. 0.23.0 sent
  them none. A stream that loses an Organization this way closes
  (`scope-changed`), and the dashboard reconnects and refreshes.
- **The Installation pages give a Go installation's commands and settings.**
  Release, Archives, Tailnet and Outbound gave a Compose installation's
  (`--dir`, `.env` variables, the Tailscale sidecar), which the Go CLI
  refuses. They name `varlatchd.conf`'s settings now, and the commands for a
  service or for the container image.
- **Deletion notices and outbound refusal texts name SQLite and
  `outbound_allow in varlatchd.conf`** instead of PostgreSQL and
  `VARLATCH_OUTBOUND_ALLOW`; the CLI's deletion notice is neutral for both
  servers.
- **An address without a page shows a not-found page** of the dashboard,
  with its navigation and a way back, where the router's developer error
  page ("Unexpected Application Error!") showed. A page that fails shows a
  plain message with Reload and a way back, and never the error's text.
- **Access, People: someone who may not read the members is told so**,
  where the page said "No members yet". Invite shows only to someone who
  may invite. The server refused both before too.
- **The Audit page fits a phone's width.** It scrolled sideways at 390
  pixels, and long words in an event were cut off.

### CLI

- **`varlatch migrate` adds headroom to its downtime projection (#468).** The dry
  run adds a quarter of the measured export, import and check time (at least
  30 seconds), shown as headroom in its report and JSON and counted against
  `--max-downtime`.
- **`varlatch --help` shows a Go installation's host commands.** It had a
  Compose installation's (`setup --dir`, `adopt`, `admin backup create`, the
  Compose `upgrade`), which the Go CLI refuses, and neither `migrate` nor
  `tailnet repin`; `varlatch tailnet --help` has `repin` now, and `varlatch
  help migrate` prints its help. `varlatch agents guide self-hosting` gives
  commands the Go CLI has.
- **`varlatch setup` with a tailnet asks for the address people open**
  (`--public-url`), without which no passkey could be enrolled, and copies
  the node's auth key to `/etc/varlatch/tailnet-auth-key` for the service,
  wherever the file you give is kept. `--tailnet-https-port` turns the
  tailnet browser endpoint on.
- **`varlatch migrate` warns of `NODE_EXTRA_CA_CERTS`.** The old server trusts
  the certificate authorities in that file; the new one does not read the
  variable. The preflight names the file (it does not read it) and says where
  the new server takes one: the system's trust store, or `SSL_CERT_FILE`. See
  [What you need](docs/operations/migrate-to-0.50.md#what-you-need).
- **`varlatch migrate` finds a Coolify installation's Compose project.** A
  directory Coolify deploys from can hold the repository's
  `docker-compose.yml` beside the file that runs, and plain `docker compose`
  reads the wrong one there, possibly another installation's project on the
  same host; a directory with Coolify's `docker-compose.yaml` only was
  refused. `migrate` now takes the project, its directory and its files
  from the containers' labels, names them in every `docker compose` command
  (the TypeScript CLI's backup included), keeps them in the journal, and
  refuses what does not agree instead of guessing. `--rollback` gives a
  Coolify installation its fresh volumes by the names its rendered file
  uses, and reaches Postgres on its network; before, the fresh volumes were
  not used there. It refuses, before the import, before the address moves,
  before Go stops and on every `--resume`, an installation that is not on
  its fresh volumes (one deployed again from Coolify meanwhile is not), and
  says how to put it back. After a rollback, `--finish --delete-old-data`
  removes the volumes recorded when the rollback began, each checked to be
  the same, the project's and unused, and discards Go's copy only after
  them. A container of the same project from another directory on the host
  is refused before every command that changes something. Its
  containers must all be made from the same list of files. `.env` is read
  as Compose reads it (quotes, comments, `export`). `--finish` removes only
  the volumes the installation's containers were on when it began, each
  checked to be the same one right before. `--rollback` makes its fresh
  volumes under names no volume has, labelled, and its undo removes only
  those.
- **`varlatch migrate` on Coolify no longer depends on a domain set back in
  Coolify.** Coolify applies a domain when containers are made, so a domain
  moved without a deploy does nothing, and after a deploy of the new
  application both containers answered for it, at random. The migration now
  stops the TypeScript dashboard's container for the transfer, and starts it
  again when it is undone. `--rollback` begins only once a route you put in
  Coolify's proxy, which it prints, reaches the TypeScript installation, and
  starts what answers behind it first, the old Tailscale sidecar included.
- **`varlatch migrate --rollback` with the old containers or images gone.**
  It pulls the images it needs before anything is done, and makes the
  containers again from the journal, the Compose files and the volumes the
  migration now records when it begins; another volume is refused. On
  Coolify, where the TypeScript server starts before Go's barrier, it starts
  only behind the migration's own gate, read from its state volume before
  anything starts: without that gate (its volume or file lost) it would take
  requests again. The container whose gate was read is the one that starts. A
  migration is refused in its preflight where that gate could not be held
  (the state directory not on a named volume, whole). An undo stops the services the rollback started, and no
  others. The route's check follows no redirect to another address.
- **`varlatch migrate` needs Docker Compose 2.32.0 or later**, and refuses an
  earlier one before anything is done. An earlier one left PostgreSQL on its
  old volume when a rollback gave it a fresh one, which the rollback
  noticed, and undid, only then. An undo does not depend on it.
- **An undone rollback never leaves both servers taking requests.** It puts
  the TypeScript installation's gate back before anything else, and lifts Go's
  barrier last, only while that gate is there. With the gate back, Go takes
  requests again also when the rest of the TypeScript installation cannot be
  put back yet (`varlatch migrate --resume` does, later); without it, Go stays
  behind its barrier and the message says what to do.
- **`varlatch migrate --rollback` and the tailnet certificate.** The old node
  is asked for a certificate only once it has heard of its name again, not
  three times in a row right after the rename.
- **`varlatch migrate` into the image: no surprises in the downtime.** The
  image's user's programs get an environment of their own (a temporary
  directory it can write in, checked before anything), and the tailnet's
  reach check that cannot be made on this host (a missing program, a
  permission) is undone at once, not tried again until the transfer's timeout.
- **Coolify: the Go service's host paths are the defaults.** The README said
  `VARLATCH_DATA_DIR`, `VARLATCH_KEYS_DIR` and `VARLATCH_CONFIG_FILE` change
  them; Coolify ignores those.
- **`varlatch migrate --rollback` makes the dashboard again** once the
  rebuilt server starts. Its nginx resolves the server's address once, and
  one that kept running could answer 502 when the address had changed.
- **`varlatch setup` on a terminal shows the first administrator's link.**
  In 0.50.0-rc.2 and earlier it showed `/enroll#[redacted]`, so an
  interactive setup could not go on without a link from `varlatchd admin
  bootstrap --revoke-unused`. Setup without a terminal, and the links of
  `varlatch invite`, `move` and `admin reenroll`, were not affected. In
  assisted mode setup neither asks nor shows anything on the terminal, as
  without one: a coding agent would read the link and the keys.
- **`varlatch migrate` says what an undo, a rollback and a wait are doing.**
  Each step says when it starts, every 15 seconds while it lasts (how long
  so far, and what it waits for) and when it ends, where a minute or more
  could pass without a line; so do the final copy and `--finish`'s archive.
  Not with `--json`. A pipe nobody reads holds no step up, and a closed one
  no longer ends `varlatch migrate` half way. An undo stopped anywhere is
  finished by `--resume` or `--abort`, as before, and the tests now stop it
  between its steps.
- **`varlatch self-update` on Windows waits for a file another process
  holds.** A virus scanner or an indexer reading the new binary made it
  fail with "The process cannot access the file because it is being used by
  another process". It now tries again for up to 5 seconds, with the old
  binary in its place between the tries, and then fails as before. If the
  old binary cannot be put back, it now says where that is, where it said
  that nothing had changed.
- **`varlatch upgrade --rollback`** returns to the release the last upgrade
  came from (0.50.0-rc.4 or later): with every change, when the release you
  leave declared itself rollback-safe for that one and that one opens the
  database as it is; otherwise by restoring the snapshot from before the
  upgrade, after listing what is lost (`--accept-data-loss` without a
  terminal). See [Go back](docs/operations/upgrade.md#go-back).
- **A `varlatch upgrade` that is cut short loses nothing.** From the stop
  until it is over, `varlatchd` does not start, or answers `503` to all but
  `/healthz` and does nothing in the background; `sudo varlatch upgrade`
  finishes the upgrade or undoes it.

### Server

- **`varlatch migrate --rollback` with a dashboard open.** The rollback's
  barrier waited for every request, and an open dashboard's live updates are
  one that does not end: the rollback was undone, with the new server serving
  on, for as long as anyone had the dashboard open. The barrier ends them now,
  and dashboards reconnect by themselves.
- **The dashboard checks your access again when its live updates come back.**
  What was signalled while they were down is lost, a change of your own role
  among it: a secret you had revealed stayed on the page until its five minutes
  were over. Now what is revealed is masked, and the organizations read again.
- **Backup archives are compressed** (zstd), before they are sealed. An
  installation's audit history takes a fraction of the room it took; sealed
  values little less. `varlatchd` reads the archives 0.50.0-rc.1 to rc.3 and
  their converter made; those prereleases do not read the new ones ("Unsupported
  archive format"). `admin backup run` prints both sizes.
- **An archive's check asks what a restore asks.** A backup's own check,
  `--verify-remote` and `admin backup restore --check` also read the archive's
  settings and its database's installation; the last two also make a
  restore's writes, in a copy they throw away. An archive whose settings
  could not be read passed them and was then refused. A restore does all of
  it before it changes the data directory.
- **An offline backup does not take its time.** `admin backup run` with
  `varlatchd` stopped, `varlatch migrate --finish`'s final archive, the
  converter's, and the copy `varlatch migrate --rollback` is made from were
  paced as if somebody were served meanwhile.
- **The check of a backup's remote copy checks that it is that archive.**
  `admin backup run --verify-remote`, and with it `varlatch migrate --finish
  --delete-old-data`, accepted any archive sealed with the same keys at the
  new one's place in the bucket, such as an older one. It now fails the check,
  and `--finish --delete-old-data` deletes nothing.
- **No warning that can never clear.** With a bucket key that only uploads, no
  remote copy can be checked from the host: until a first check was made, the
  backup status has no warning of it, and `varlatch doctor` says that none
  was made.
- **A restored installation is held until you resume it.** An archive brings
  back what was changed since it was made: a deletion cancelled since, a
  webhook removed since, an old value. After every restore (`varlatch setup
  --restore`, `varlatch admin backup restore`, in the image too) `varlatchd`
  serves, but its background work does not run (sync, webhooks, audit
  export, organization deletion) and no local backup is removed, until
  `varlatch admin restore resume` (audited as
  `installation.restore_resumed`). `varlatch admin restore status`,
  `varlatch doctor`, `/readyz` (`"held":true`) and the log say so. `varlatch
  upgrade` and a migration's rollback are refused until then. It holds
  background work only: people and credentials in the archive can still
  read and write, so keep clients away until you put right what changed.
  Deadlines go on meanwhile, as on a stopped server: at the resume, due
  deletions run, an export being drained past its deadline is given up, and
  webhooks may repeat events.
- **Messages name a Go installation's settings.** The outbound policy's
  refusals, the audit export and the GitHub App registration told the host
  operator about environment variables of 0.23.0; they name `outbound_allow`,
  `audit_export` and `public_url` in `varlatchd.conf`, and so does the CLI.
- **`varlatch doctor` reads the release check** that `varlatch upgrade
  --check` records (`release.latest`): it fails, as an advisory, on a newer
  release, and says how to upgrade a service or an image.
- **The container image works with a read-only root filesystem.** SQLite
  had nowhere to put its temporary files there, so a larger write failed
  with a server error while smaller ones went on: enrolling the first
  passkey, `admin bootstrap --cli-credential`, a new machine identity, and
  a change set of five values or more (an import). The image now sets
  `SQLITE_TMPDIR` to the data directory, and `varlatchd` does the same by
  itself wherever it finds no writable temporary directory. It refuses to
  start, and says what to set, when the data directory is not writable
  either. The tailnet reach check keeps its state in the data directory
  too when it has no other place. None of these files stays there: SQLite's
  have no name in the directory, and the reach check removes its own.
- **A stop during a certificate issuance ends `varlatchd`.** With
  `listen_https`, the Go server kept trying again without end after a stop
  interrupted an issuance or a renewal, until it was killed (after the 30
  seconds of the shipped systemd unit). It no longer does.
- **The image gets 30 seconds to stop on Coolify.**
  `infra/coolify/varlatchd.compose.yml` sets `stop_grace_period: 30s`, as
  the systemd unit has it; Docker's default, 10 seconds, can cut off
  requests in flight. For `docker run`, give `--stop-timeout 30`.
- **`varlatchd admin`, run as root, works as the data directory's owner**, the
  user the service runs as, and leaves no file of root's there. What an
  earlier prerelease's commands left is given to the owner by the next one.

### Tailnet

- **varlatchd's tailnet node no longer starts on a cached network map.**
  Tailscale's embedded client keeps the node's own map on disk and, at the
  next start, was up on it before it had spoken to the control plane. A node
  renamed, retagged or moved since could read back as it was: `varlatchd
  admin tailnet enroll` refused (or held) a node by a name of an earlier
  start, which failed a handoff resumed after an undo, and varlatchd judged
  its pin, tags and name by that map until the new one came. A map on disk is
  never read now, and the tailnet listener opens only once the control plane
  has answered. The client may still write the node's own map (its name,
  tags and addresses, no peers) while it runs, for which it has no switch;
  varlatchd removes it when the node starts and when it stops. A restart
  while the control plane is unreachable keeps the tailnet listener closed
  until it answers.
- **The tailnet listener opens when the control plane recovers, without a
  restart.** A control plane that limited the node's registration (HTTP 429)
  while varlatchd started left the tailnet listener closed until varlatchd
  was restarted. It is waited for now, however long it takes, and the host
  commands and the restore's probe wait too, within their own time. The log,
  `varlatch doctor` and the listeners report's `warnings` say what the node
  waits for: its control plane, or a login or an approval there. A node the
  control plane refuses (an auth key it does not take) keeps the listener
  closed as before, and they say so until varlatchd is restarted. The
  control plane's own words are no longer logged or shown by `varlatchd admin
  tailnet open` and the other host commands: such an answer can repeat the
  auth key it was given.
- **The handoff's host commands wait for the control plane's change to reach
  the node**, for 30 seconds at most, and refuse as before, naming what the
  node is and what it must be, when it does not. `admin tailnet enroll` takes
  the node's name and, on a self-hosted control server, its tags from one
  reading of the node, and pins that one: it could succeed with the name seen
  first and the tags later, under another name. `admin tailnet certificate
  obtain` and `take-name` wait for the name and for the control plane to list
  exactly that name among the node's certificate domains: before it does, the
  node itself refuses the certificate, so the handoff's three attempts could
  be spent at once.
- **`varlatch doctor` no longer advises a re-pin for a node that has not
  joined yet.** Right after `setup` with tailnet ingress, its `tailnet.pin`
  failed with `not-enrolled` and said to run `varlatch tailnet repin`, though
  there is no pin yet. It now says that the node has not joined, and to wait.
  A node that does not know its tailnet now (`tailnet-unknown`) is not sent to
  re-pin either: there is nothing to compare its pin with.

### Documentation

- **Sharing the host with other workloads.** [Host requirements](docs/self-hosting/requirements.md#sharing-the-host-with-other-workloads)
  explains how a host's other containers can take CPU from Varlatch, with a
  measurement on a small host shared with Coolify, whose scheduler does its
  periodic work at the start of every minute. Its settings for a Compose
  installation, and those of
  [Deploying on Coolify](infra/coolify/README.md#sharing-the-host), are for
  0.23.x.

### Releases

- **The Go line's container image is published with each release.** A
  release of 0.50.0 or later pushes `ghcr.io/varlatch/varlatchd:<version>`
  for linux/amd64 and linux/arm64, built from the release's own binaries,
  signed by the release workflow like the TypeScript images (the signature
  is in `ghcr.io/varlatch/varlatch-signatures`), with build provenance and
  an SBOM. Only the version's tag is pushed, never `latest`. The release is
  published only once the image is checked on both platforms, and its
  `varlatchd-image.txt`, listed in the signed `SHA256SUMS`, gives the
  image's digest to pin ([verifying a release](docs/operations/verify-release.md#the-go-lines-image-0500-and-later)).
- **Release gate and upgrade verification:** `release.json` checks against
  0.50.0-rc.4 (#467), the systemd upgrade suite adapts expectations to the
  source release's capabilities (#469) and pins 0.50.0-rc.4's `install.sh`
  hash (#468), and the remaining conformance inventory entries are closed.

## 0.50.0-rc.4 (2026-11-25)

The fourth prerelease of the Go line (ADR-0059), to test upgrades, going
back and restores, and the Go installation's documentation. **It is a
prerelease and not for production.** The TypeScript line (0.23.x) is
unaffected: its images, Compose set and CLI do not change.

- **What it contains.** As in 0.50.0-rc.3: `varlatch`, the CLI, for Linux,
  macOS and Windows on amd64 and arm64; `varlatchd`, the server, for Linux
  on amd64 and arm64; `install.sh` and `install.ps1` for this version; the
  `varlatchd` systemd unit and its example configuration; the server's
  container image and `varlatchd-image.txt`; `release.json`, the release's
  manifest, checked against 0.50.0-rc.3 (#461). `SHA256SUMS` lists every
  asset and is signed keyless by the release workflow; the installers check
  the signature before they install anything.

Changes since 0.50.0-rc.3, by pull request. Most changes were reviewed on
branches of their own and merged together, by #463, #332, #464 and #465;
where a change had a pull request of its own, it is named too.

- **`varlatch migrate --rollback` with a dashboard open (#465).** The
  rollback's barrier waited for every request, and an open dashboard's live
  updates are one that does not end by itself. While anyone had the dashboard
  open, the rollback ran out of its drain and was undone. The barrier now
  closes admission first and ends live-update streams while it drains. Behind
  the barrier new streams are refused as maintenance, and dashboards reconnect
  by themselves.
- **The dashboard checks your access again when its live updates come back
  (#465).** Signals sent while live updates were down are lost, including a
  change of your own role. A secret revealed on the page stayed visible until
  its five minutes ended. What is revealed is now masked on reconnect, and the
  organizations are read again.
- **Backup archives are compressed (#465).** Format 3 archives are now
  compressed with zstd before they are sealed, and `admin backup run` prints
  both the database size and the archive size. An installation's audit history
  takes a fraction of the space it took; sealed values compress little.
  `varlatchd` still reads the uncompressed archives that 0.50.0-rc.1 to rc.3
  and their converter made; those earlier prereleases answer a compressed
  archive with "Unsupported archive format".
- **An archive's check asks what a restore asks (#465).** A backup's own
  check, `--verify-remote` and `admin backup restore --check` now also read
  the archive's settings and its database's installation. `--verify-remote`
  and `admin backup restore --check` also run a restore's writes in a
  temporary copy they throw away. A restore runs all of these checks before
  it changes the data directory.
- **Faster offline backups, frozen copies and migration imports (#465).**
  `admin backup run` with `varlatchd` stopped, `varlatch migrate --finish`'s
  final archive, the converter, and the copy `varlatch migrate --rollback`
  makes are no longer paced as if clients were being served. `varlatch
  migrate` also imports several rows per statement, with a page cache for its
  indexes.
- **Documentation and notices (#465).** Updated
  [backup and recovery](docs/operations/backup.md),
  [migrating to 0.50](docs/operations/migrate-to-0.50.md),
  [upgrading](docs/operations/upgrade.md), `go/README.md` and
  `THIRD-PARTY-NOTICES.md` for compressed archives, the rollback drain and
  going back by hand to a release before rc.4.
- **Dependencies with published advisories are updated (#464).** Updated
  `klauspost/compress` (GO-2026-6865), `andybalholm/brotli` (GO-2026-6888),
  `golang.org/x/net` (GO-2026-6860, GO-2026-6866), `golang.org/x/crypto`
  (GO-2026-5932) and the `golang.org/x` modules they need, and regenerated
  `THIRD-PARTY-NOTICES.md`. Earlier prereleases called the affected code of
  the first two in `varlatchd` and in the CLI's Broker; the others were linked
  and not called. The container image now uses distroless on Debian 13, with
  current certificate authorities and time zones.
- **`varlatch doctor` no longer advises a re-pin for a node that has not
  joined (#464).** Right after `setup` with tailnet ingress, `tailnet.pin`
  failed with `not-enrolled` and advised `varlatch tailnet repin` when no pin
  existed yet. It now reports that the node has not joined and to wait. A node
  that does not know its tailnet (`tailnet-unknown`) is not advised to re-pin
  either.
- **Upgrading from 0.23.0 documentation (#464).** Documented in
  [migrating to 0.50](docs/operations/migrate-to-0.50.md) and
  [install the CLI](docs/reference/install-the-cli.md) what 0.23.0's
  `self-update`, dashboard and `upgrade` report about 0.50 and what to run
  instead.
- **Security scans, tailnet tests and CI (#464).** Added a nightly and manual
  `govulncheck` job in `go.yml` that fails only on advisories affecting called
  code. Updated `image-scan.yml` to read the image reference attached to a
  release (`varlatchd-image.txt` for a Go release, `varlatch-release.json` for
  a TypeScript release) and scan both the latest release and 0.23.0's images
  while supported. Added tests for forged tailnet and forwarding headers,
  PROXY preambles, host listeners and browser endpoint refusals, updated the
  conformance inventory, and fixed `go/install/test-upgrade.sh` on hosted
  runners with world-writable `/usr/local/bin`. No change to what is shipped.
- **`varlatch upgrade --rollback` (#332)** returns to the release the last
  upgrade came from (0.50.0-rc.4 or later), with that release's kept
  binaries. When the release you leave declared itself rollback-safe for that
  one, and that one opens the database as it is, the database stays with
  every change. Otherwise the snapshot from before the upgrade is restored,
  and every change made since it was taken is lost: the command first lists
  what that takes back, revocations, removals and rotations first, and asks
  (`--accept-data-loss` without a terminal; `--yes` alone is not enough).
  After a snapshot was restored it says what to do again, and the
  installation is held until `varlatch admin restore resume`. A rollback is
  held, undone and finished as an upgrade is, and an undone one can be run
  again. It refuses while a migration, a backup or a restore holds the
  installation, for an upgrade made before the migration, and after a
  rollback or an upgrade that was undone. See
  [Go back](docs/operations/upgrade.md#go-back).
- **To a release before 0.50.0-rc.4** (an upgrade from rc.2 or rc.3),
  `--rollback` is refused and prints the commands to run by hand, and how to
  go back on each (#332). Those releases have no hold after a restore: read
  [the page](docs/operations/upgrade.md#to-a-release-before-0500-rc4) before
  the first command.
- **An upgrade that is cut short loses nothing (#332).** From the stop until
  the upgrade is over, `varlatchd` does not start, or is held: it answers
  `503` to everything but `/healthz` and does nothing in the background.
  Before, it could serve in between, after a reboot for example, and a change
  it accepted was lost when the upgrade was undone. `sudo varlatch upgrade`
  finishes the upgrade when its checks are recorded as passed, and undoes it
  otherwise: the original database, with its own write-ahead log, stays
  beside the new one until the end is recorded, and each record survives a
  power cut before what it says is counted on. `varlatch doctor`, the log and
  a held `varlatchd`'s `/readyz` say that an upgrade is not over. When the
  record is damaged or gone, the command prints what there is and the ways
  on, and overwrites nothing.
- **What `varlatch upgrade` refuses before it changes anything (#332):** a
  configuration other than the one the service starts with, binaries or
  working directories that others than root can change, disks too small, and
  a place where what it writes cannot be made to survive a power cut.
- **Where things are (#332).** The snapshot from before an upgrade is in
  `/usr/local/lib/varlatch/snapshots`, root's alone (it was in
  `/var/lib/varlatch/upgrades`, which the service can write). The new
  `varlatch` is installed before the new `varlatchd`, so the installed one
  can always read the upgrade's record.
- **Upgrading from 0.50.0-rc.2 or rc.3** is made by that release's own
  `varlatch`, as before. Cut short, it is gone on with by the `varlatch` that
  is installed then (#332): undone while the original database is in place;
  once the upgraded one is there, finished when it is the original's and the
  new release's checks pass, or else stopped, with both databases kept and
  the commands for either way.
- **`varlatchd admin`, run as root, works as the data directory's owner
  (#455, in #332).** It opens what only root may read, then becomes the user
  the service runs as, before it works in the data directory. On rc.2 and
  rc.3, `admin backup restore`, `admin backup run` with `varlatchd` stopped,
  `maintenance begin`, and `varlatch migrate` into a systemd host left files
  of root's there, which `varlatchd` then could not open; what they left is
  given to the owner by the next command. No `chown` is needed after a
  restore any more. `setup --restore` refuses a `varlatchd` of an earlier
  release beside it.
- **`varlatch admin backup restore` (#332)** has `--check`, which checks that
  the archive would restore and changes nothing, also while `varlatchd`
  runs. It refuses while an upgrade or a rollback is not over.
- **Documentation of going back, of a held upgrade, and of restores without
  a `chown` (#332)**, in the skill's self-hosting page too.
- **`varlatch upgrade` is tested on systemd (#332).** By hand, on a
  GitHub-hosted machine: from the last prerelease and on, with kills at each
  step of the upgrade, its undo and the rollback, the commands by hand, the
  removal and a restore. The tests that need root run in CI as root. No
  change to what is shipped.
- **A restored installation is held until you resume it (#454, in #463).** An
  archive brings back what was changed since it was made: a deletion
  cancelled since, a webhook removed since, an old value. After every restore
  (`varlatch setup --restore`, `varlatch admin backup restore`, in the image
  too) `varlatchd` serves, but its background work does not run (sync,
  webhooks, audit export, organization deletion) and no local backup is
  removed, until `varlatch admin restore resume` (audited as
  `installation.restore_resumed`). `varlatch admin restore status`,
  `varlatch doctor`, `/readyz` (`"held":true`) and the log say so. `varlatch
  upgrade` and a migration's rollback are refused until then. It holds
  background work only: people and credentials in the archive can still read
  and write, so keep clients away until you put right what changed. Deadlines
  go on meanwhile, as on a stopped server: at the resume, due deletions run,
  an export being drained past its deadline is given up, and webhooks may
  repeat events.
- **Upgrades and backups on a newer schema this release opens (#452, in
  #463).** `varlatch upgrade`, `admin backup run` and the restore's check
  wanted the database's schema to be this release's, so a release gone back
  to could neither publish a backup nor upgrade again. They accept a newer
  schema whose `compatible_from` lets this release open it. `varlatch
  upgrade` refuses a release whose schema is below the database's, before it
  asks or ends a migration's rollback window. A restore checks the schema of
  the archive's own database before it replaces the live one. No published
  release is affected: they have one schema.
- **The check of a backup's remote copy checks that it is that archive
  (#463).** `admin backup run --verify-remote`, and with it `varlatch migrate
  --finish --delete-old-data`, accepted any archive sealed with the same keys
  at the new one's place in the bucket, such as an older one. It now fails
  the check, and `--finish --delete-old-data` deletes nothing. With a bucket
  key that only uploads, no remote copy can be checked from the host: until a
  first check was made, the backup status has no warning of it, and `varlatch
  doctor` says that none was made.
- **Live updates say nothing about an Organization you may not read (#463).**
  The Go server's stream kept sending change signals (which domains changed
  and when, never what) to members of an Organization frozen for an incident,
  and to people whose sign-in `passkey-verification` refuses. 0.23.0 sent
  them none. A stream that loses an Organization this way closes
  (`scope-changed`), and the dashboard reconnects and refreshes.
- **`varlatch setup` with a tailnet asks for the address people open
  (#463)** (`--public-url`), without which no passkey could be enrolled, and
  copies the node's auth key to `/etc/varlatch/tailnet-auth-key` for the
  service, wherever the file you give is kept. `--tailnet-https-port` turns
  the tailnet browser endpoint on.
- **Messages and pages name a Go installation's settings and commands
  (#463).** The outbound policy's refusals, the audit export and the GitHub
  App registration named environment variables of 0.23.0; they name
  `outbound_allow`, `audit_export` and `public_url` in `varlatchd.conf`, and
  so does the CLI. The dashboard's Release, Archives, Tailnet and Outbound
  pages gave a Compose installation's commands (`--dir`, `.env` variables,
  the Tailscale sidecar), which the Go CLI refuses; they give those for a
  service or for the container image.
- **`varlatch doctor` reads the release check** that `varlatch upgrade
  --check` records (`release.latest`): it fails, as an advisory, on a newer
  release, and says how to upgrade a service or an image (#463).
- **`varlatch --help` shows a Go installation's host commands (#463).** It
  had a Compose installation's (`setup --dir`, `adopt`, `admin backup
  create`, the Compose `upgrade`), which the Go CLI refuses, and neither
  `migrate` nor `tailnet repin`; `varlatch tailnet --help` has `repin` now,
  and `varlatch help migrate` prints its help. `varlatch agents guide
  self-hosting` gives commands the Go CLI has.
- **`varlatch migrate` warns of `NODE_EXTRA_CA_CERTS` (#463).** The old
  server trusts the certificate authorities in that file; the new one does
  not read the variable. The preflight names the file (it does not read it)
  and says where the new server takes one: the system's trust store, or
  `SSL_CERT_FILE`. See
  [What you need](docs/operations/migrate-to-0.50.md#what-you-need).
- **A key in the environment is found in any spelling (#463).** `varlatchd`
  refuses to start with the Root KEK or the Backup Encryption Key in its
  environment; in the container image, `varlatchd admin` and the CLI refuse
  too. Hex in mixed case, and base64 that mixes its two alphabets, were not
  seen.
- **The Go installation's documentation (#450, in #463).** Running,
  configuring, backing up and restoring, moving, removing, the outbound
  policy, verifying a release and setting up with an agent are rewritten for
  0.50, with a new [self-hosting overview](docs/self-hosting.md) and
  [upgrade page](docs/operations/upgrade.md). On the documentation site the
  Compose guide moves to `/self-hosting/compose/`, marked as for 0.23.0 and
  earlier. A test checks that every `varlatchd.conf` setting is in the
  configuration reference and the example file, where `tailnet_control_url`
  was missing.
- **README, threat model, CONTEXT and SECURITY for the Go server (#463).**
  The single process, the database's triggers, SQLite's freed space and the
  live-update stream's limits replace Convex, PostgreSQL roles and Better
  Auth. The guarantees say what the code does, and name the test, replay or
  suite that proves each, which a test checks. New tests prove that each of
  the 40 `admin-step-up` operations asks for approval, and that decryption
  follows its audit commit.
- **More is tested before a release (#463).** G5's rehearsal runs on 0.23.0's
  published images for each release and every night. The nightly conformance
  run in the container image has a read-only root filesystem and no tmpfs.
  The migration rehearsal reports each step's time, can keep a restored copy
  in memory, and writes on Go after a migration. No change to what is
  shipped.
- **Prerelease only.** It is published as a GitHub prerelease and never
  becomes the latest release. What follows the latest release (`varlatch
  upgrade` and the release notice of a final release, `varlatch
  self-update` without `--prerelease`, the Homebrew formula) does not offer
  it; a Go CLI or host that runs a prerelease is offered it by `varlatch
  self-update` and `varlatch upgrade`. `varlatch migrate` migrates from the
  last TypeScript release's published image (0.23.0) only.

## 0.50.0-rc.3 (2026-11-24)

The third prerelease of the Go line (ADR-0059), and the first to publish
the server's container image, to test that image and more of the Go CLI
against real installations. **It is a prerelease and not for
production.** The TypeScript line (0.23.x) is unaffected: its images,
Compose set and CLI do not change.

- **What it contains.** As in 0.50.0-rc.2: `varlatch`, the CLI, for Linux,
  macOS and Windows on amd64 and arm64; `varlatchd`, the server, for Linux
  on amd64 and arm64; `install.sh` and `install.ps1` for this version; the
  `varlatchd` systemd unit and its example configuration; `release.json`,
  the release's manifest, checked against 0.50.0-rc.2 (#431). New: the
  server's container image, and `varlatchd-image.txt`, which records it.
  `SHA256SUMS` lists every asset and is signed keyless by the release
  workflow; the installers check the signature before they install
  anything.

Changes since 0.50.0-rc.2, by pull request:

- **The container image (#433, #434, #437).** The release pushes
  `ghcr.io/varlatch/varlatchd:0.50.0-rc.3` for linux/amd64 and
  linux/arm64, built from the release's own binaries. It is signed keyless
  by the release workflow (the signature is in
  `ghcr.io/varlatch/varlatch-signatures`) and carries build provenance and
  an SBOM for each platform; an image built on a self-hosted runner has its
  SBOMs as release files instead, listed in `SHA256SUMS`. Only the
  version's tag is pushed, never `latest` or a minor version's. The release
  is published only once the image has passed its checks on both
  platforms.
- **`varlatchd-image.txt` (#433).** One line, the image's tag and the
  digest to pin, listed in the signed `SHA256SUMS`; the release notes name
  the same reference. [Verifying a release](docs/operations/verify-release.md#the-go-lines-image-0500-and-later)
  has a script that checks the record, the image's signature and its
  attestations by digest, and stops at the first failure. It is the
  reference `varlatch migrate --to-image` takes.
- **A version's image is pushed once (#434, #437).** The release workflow
  runs one release of a tag at a time and builds the image only when it
  knows that the version has no GitHub release and no image yet; any
  answer that does not say so stops it. A run that fails after the push
  resumes with the failed jobs, and pushes nothing again.
- **`install.sh` updates an existing Go install again (#429, #430).** In
  0.50.0-rc.2 it took every installed Go `varlatch` for a Homebrew copy and
  refused to replace it, a run over its own fresh install included. It now
  tells a Homebrew copy by where the file is, as `varlatch self-update`
  does, with every link on the way resolved. A link into a Homebrew
  directory that no longer exists is refused too, and `CDPATH` has no
  effect. `install.ps1` was not affected. To update 0.50.0-rc.2, run
  `varlatch self-update`, or this release's `install.sh`: 0.50.0-rc.2's own
  copy still refuses.
- **`varlatch self-update` on Windows waits for a held file (#448).** When
  another process holds the old or the new binary (a virus scanner, an
  indexer), the replacement is tried again for up to 5 seconds, with the old
  binary in its place during the waits; before, it failed at once. When the
  old binary cannot be put back, the message says where it is.
- **`varlatch migrate --to-image`, refused clearly (#435).** A reference
  without a tag, or otherwise not pinned, was refused with a message whose
  reference was masked. The refusal now names the repository and the digest
  when the value is an image reference by digest, does not show any other
  value, and gives the form to use, `repository:tag@sha256:<digest>`.
- **`varlatch migrate` from a Coolify installation (#436).** A directory
  Coolify deploys from can hold the repository's `docker-compose.yml`
  beside the file that runs, and plain `docker compose` read the wrong one
  there, possibly another installation's project on the same host; a
  directory with Coolify's `docker-compose.yaml` only was refused.
  `migrate` now takes the project, its directory and its files from the
  containers' labels, names them in every `docker compose` command (the
  TypeScript CLI's backup included), keeps them in the journal, and refuses
  what does not agree instead of guessing. An installation with one
  `docker-compose.yml` migrates as before.
- **The address transfer on Coolify (#436).** A domain moved in Coolify
  without a deploy does nothing on the host, and after a deploy of the Go
  application both containers answered for the name, at random. `migrate`
  now stops the TypeScript dashboard's container for the transfer, and
  starts it again when it is undone; nothing depends on a domain set back
  in Coolify.
- **`--rollback` (#436).** It gives a Coolify installation its fresh volumes
  by the names its rendered file uses; before, they were not used there. On
  Coolify it begins only once a route you put in Coolify's proxy, which it
  prints, reaches the TypeScript installation, and only behind the
  migration's own gate. It pulls the images it needs and makes missing
  containers again before anything is done, and refuses volumes other than
  those the migration recorded; `--finish` removes no others either. After
  a rollback, do not Deploy or Redeploy the TypeScript application in
  Coolify: Coolify's own file still names the volumes from before the
  migration. The rollback and the
  [migration guide](docs/operations/migrate-to-0.50.md) say so.
- **An undone rollback never leaves both servers taking requests (#436).**
  The TypeScript installation's gate is put back first, and Go's barrier is
  lifted last, only while that gate is there.
- **`varlatch migrate` needs Docker Compose 2.32.0 or later (#436)**, and
  refuses an earlier one before anything is done.
- **The container image works with a read-only root filesystem (#457).**
  SQLite had nowhere to put its temporary files there, so a larger write
  failed with a server error while smaller ones went on: enrolling the first
  passkey, `admin bootstrap --cli-credential`, a new machine identity, and a
  change set of five values or more (an import). The image now sets
  `SQLITE_TMPDIR` to the data directory, and `varlatchd` does the same by
  itself wherever it finds no writable temporary directory. It refuses to
  start, and says what to set, when the data directory is not writable
  either. The tailnet reach check keeps its state in the data directory too
  when it has no other place. None of these files stays there: SQLite's have
  no name in the directory, and the reach check removes its own.
- **`varlatch setup` on a terminal shows the first administrator's link
  (#451).** In 0.50.0-rc.2 and earlier it showed `/enroll#[redacted]`, so an
  interactive setup could not go on without a link from `varlatchd admin
  bootstrap --revoke-unused`. Setup without a terminal, and the links of
  `varlatch invite`, `move` and `admin reenroll`, were not affected. In
  assisted mode setup neither asks nor shows anything on the terminal, as
  without one: a coding agent would read the link and the keys.
- **`varlatch migrate` says what an undo, a rollback and a wait are doing
  (#446).** Each step says when it starts, every 15 seconds while it
  lasts (how long so far, and what it waits for) and when it ends; so do the
  final copy and `--finish`'s archive. Not with `--json`. A pipe nobody
  reads holds no step up, and a closed one no longer ends `varlatch migrate`
  half way. On Coolify, `--resume` before the domain's move is seen says the
  whole step again. rc.2's entry on #423 is corrected: Ctrl-C or a kill ends
  `varlatch migrate` at once, and the old node can stay on the tailnet until
  `--resume`.
- **A stop during a certificate issuance ends `varlatchd` (#440).** With
  `listen_https`, the server kept trying again without end after a stop
  interrupted an issuance or a renewal, until it was killed (after the 30
  seconds of the shipped systemd unit). `infra/coolify/varlatchd.compose.yml`
  gives the service 30 seconds to stop, as the unit does; for `docker run`,
  give `--stop-timeout 30`.
- **varlatchd's tailnet node starts on no cached network map (#444).** After
  a rename, a node that started again could read its old name and tags from
  a map on its disk: `varlatchd admin tailnet enroll` then refused a node
  that was right, or accepted one by a name only the cache gave it. The node
  now starts on the map the control plane sends at that start, and
  `enroll`, `admin tailnet certificate obtain` and `take-name` wait, at most
  30 seconds, for what they expect of the node before they refuse it. A
  control plane that puts the node off (a rate limit) or does not answer is
  waited for, and the listener opens without a restart. One that refuses the
  node keeps it closed until varlatchd is restarted, whatever a check finds
  meanwhile. The control plane's own words, which can repeat the auth key,
  are in neither the log, `open`, `enroll` nor the probes' answers, and a
  message of the tailnet client's log with the key in it is not logged.
  `varlatch doctor` says to move the node's state directory away only for a
  node no control server ever registered; any other keeps it. The client may
  still write the node's own map while it runs; it is never read, and is
  removed at start and at stop.
- **Not-found and error pages in the dashboard (#439).** An address
  without a page shows a not-found page of the dashboard, with its
  navigation and a way back, where the router's developer error page
  showed. A page that fails shows a plain message with Reload and a way
  back, and never the error's text. In an Organization frozen for an
  incident the banner stays above the not-found page.
- **Access and Audit in the dashboard (#439).** Under Access, People,
  someone who may not read the members is told so, where the page said "No
  members yet", and Invite shows only to someone who may invite; the server
  refused both before too. A members list that cannot be read says so, with
  Try again. The Audit page fits a phone's width.
- **The migration's rehearsals (#435, #447).** Fixes to the rehearsal harness
  for the image target and for a public address with its own certificate
  authority; Coolify and the Tailscale sidecar together, and `--resume` after
  a kill. No change to what is shipped.
- **The release process (#438).** The G1 gate reads its walkthrough record
  from a commit of its own (`walkthrough_ref`), which differs from the
  candidate it judges only in regular files added or changed under
  `docs/evidence/`. No change to what is shipped.
- **CI (#441, #442, #443).** CI takes MinIO's pinned image from its own
  cache, and pulls it with retries when the cache has none. The migration's
  gate (G5) has 45 minutes. No change to what is shipped.
- **Tests (#445).** Three Go tests no longer pick a port and let it go before
  they use it. No change to what is shipped.

- **Prerelease only.** It is published as a GitHub prerelease and never
  becomes the latest release. What follows the latest release (`varlatch
  upgrade` and the release notice of a final release, `varlatch
  self-update` without `--prerelease`, the Homebrew formula) does not offer
  it; a Go CLI or host that runs a prerelease is offered it by `varlatch
  self-update` and `varlatch upgrade`. `varlatch migrate` migrates from the
  last TypeScript release's published image (0.23.0) only.

## 0.50.0-rc.2 (2026-11-23)

The second prerelease of the Go line (ADR-0059), published to test more of
the Go CLI and server against real installations. **It is not for
production.** The TypeScript line (0.22.x) is unaffected: its images,
Compose set and CLI do not change.

- **What it contains.** As in 0.50.0-rc.1: `varlatch`, the CLI, for Linux,
  macOS and Windows on amd64 and arm64; `varlatchd`, the server, for Linux
  on amd64 and arm64; `install.sh` and `install.ps1` for this version; the
  `varlatchd` systemd unit and its example configuration. New:
  `release.json`, the release's manifest (#324). `SHA256SUMS` lists every
  asset and is signed keyless by the release workflow; the installers
  check the signature before they install anything.

Changes since 0.50.0-rc.1, by pull request:

- **Organization administration in the Go CLI (#290).** `varlatch org`,
  `project`, `env-create`, `env-delete`, `identity`, `member`,
  `credential`, `invite`, `tailnet` and `audit` run in the Go CLI, as in
  the TypeScript CLI. A subcommand the Go CLI does not have yet says so
  and exits 1.
- **`varlatch security` (#299).** `varlatch security status`, `report`,
  `controls` and `set` run in the Go CLI, as in the TypeScript CLI.
- **Deletion, freezes and the audit export in the Go CLI (#302).**
  `varlatch project delete`, `org delete` (scheduled, approved or
  cancelled), `org deletion`, `org freeze`, `org unfreeze`, `audit-export`
  and `audit export` run in the Go CLI, as in the TypeScript CLI: each
  destructive command asks for the target's name again before it writes,
  and the audit export's secret key is read from standard input, a file
  or a hidden prompt, never the command line.
- **`varlatch scan` (#301).** Looks for the values of your Secrets in
  files or staged changes, in every encoded form, and reports each finding
  by path, line and item, never the value; `varlatch:allow` markers, a
  baseline and `--json` as in the TypeScript CLI.
- **`varlatch sync check` and `sync push` (#310).** Run in the Go CLI, as
  in the TypeScript CLI.
- **`varlatch run --strict` (#306).** One strict retrieval; every value is
  checked as the command will receive it, and any violation (names and
  reasons, never a value) stops the run with exit 78 before the command
  starts.
- **The local Broker in the Go CLI (#308).** The Broker's placement and
  streaming rules, as the TypeScript CLI has them. No command of this
  prerelease uses it.
- **Host commands of a Go installation (#316).** `varlatch admin backup
  run`, `backup status`, `backup test-bucket`, `backup restore`, `admin
  security reset`, `admin unfreeze`, `admin outbound check` and `admin
  maintenance` run `varlatchd admin` on the installation's host. A Compose
  installation's host commands stay the TypeScript CLI's.
- **`varlatch self-update` (#327).** Replaces the Go CLI with the newest
  Go release, a prerelease only when this binary is one or with
  `--prerelease`. It verifies the release's signature before it downloads
  anything else, checks the binary against `SHA256SUMS`, runs it once, and
  only then puts it in place. It never goes to an older release without
  `--allow-downgrade`, and a Homebrew or winget copy is told to use its
  own package manager. `install.sh` now replaces the TypeScript CLI's
  single-file build; on a host with a Compose installation it keeps it
  beside the Go CLI as `varlatch-ts`, for that installation's host
  commands.
- **The installation serves its own CLI (#331).** With `serve_cli = on`,
  `varlatchd` serves its own release's Go CLI for every platform, and
  `install.sh` and `install.ps1` that install it from the installation.
  The files come from github.com only, through the outbound policy, are
  checked against the release's signature before anything is served, and
  are checked again at every start. Off by default.
- **Moving an installation (#345).** `varlatch move --public-url <url>`
  moves a Go installation to another address, on its host as root: it
  shows the plan, takes an archive, rewrites `public_url` (and the public
  HTTPS settings when the ingress changes), restarts `varlatchd`, and
  issues each person a re-enrollment link, since passkeys belong to an
  address. Browser sessions end and passkeys are removed; CLI, agent and
  machine credentials keep working. `varlatch move` run again finishes a
  move in progress, and `varlatch move --abandon` gives one up.
- **`varlatch tailnet repin` (#319).** Shows the tailnet `varlatchd` has
  pinned and the one it observes, and re-pins with `--yes`; a re-pin is
  recorded in the audit log as `tailnet.repinned`.
- **Public HTTPS (#323).** `varlatchd` can serve HTTPS itself with a
  certificate it obtains and renews over ACME (Let's Encrypt by default):
  `listen_https`, `listen_http_redirect`, `acme_email`, `acme_ca` and
  `acme_ca_root` in `varlatchd.conf`. Off by default.
- **The certificate issuance count (#344).** Every certificate request
  `varlatchd` makes is counted in its database, so the count survives a
  backup and a restore. With Let's Encrypt, a request that would pass its
  five certificates per name per week is refused before it is made, and
  retried once the week allows. This is schema version 2; it is
  rollback-safe, so the previous release still opens the database.
- **A self-hosted tailnet control server (#375).** `tailnet_control_url`
  can name a self-hosted control server, such as Headscale, given as
  `https://` and its IP address (a host name is refused, since the tailnet
  client would look it up through Tailscale when the ordinary lookup
  fails). On a self-hosted server the node takes its tags from its
  pre-auth key. The dashboard's Tailnet tab shows the control server.
- **The release manifest and schema upgrades (#324).** Each release
  carries `release.json`: the database schema it writes, the oldest
  schema whose `varlatchd` can still open its database, whether it is
  rollback-safe, and the release it was checked against. `varlatchd admin
  schema status` reports a database's schema, and `admin schema upgrade`
  brings it to the release's, offline.
- **The migration's rollback window in the manifest (#368).** A release's
  `release.json` (now format 2) also says what it does to a migration's
  rollback window: reversible to the last TypeScript release, or ending
  the window. A release that says neither is refused when it is built.
- **One relying party, whatever the ingress (#326).** Passkey sign-in and
  registration, like every browser request that changes something, are
  accepted only from the exact origin of `public_url`, on this machine,
  behind your own reverse proxy or with public HTTPS. A client's address
  comes from `X-Forwarded-For` only behind a trusted proxy.
- **A URL's path is not masked (#335).** The CLI's masking of credentials
  in URLs no longer masks an at-sign in a URL's path, such as
  `/@scope/package`; anything that could be a URL's credentials is still
  masked.
- **A Sync Target with an unreadable mapping (#366).** A Sync Target whose
  stored mapping cannot be read fails its own runs, said in its status,
  instead of stopping `varlatchd`.
- **TypeScript-format archives kept apart (#356).** `varlatchd`'s backup
  retention never deletes an archive the TypeScript server made, and
  `varlatchd admin backup status` lists those archives apart, as
  restorable through the coming backup converter.
- **`varlatch migrate` (#342, #348, #352, #371).** The host command that
  migrates a TypeScript installation of the last TypeScript release to a
  Go installation, on its host as root, either a host install or the
  container image's service:
  - a preflight with a fresh, verified backup, then a dry run that copies
    and checks everything against a downtime budget, with nothing closed;
  - the barrier, the final copy and its checks (every row, every encrypted
    item by keyed digests, every access decision, the audit log), then
    the address moved, the TypeScript installation marked migrated out,
    and the Go installation open;
  - every phase journalled in both installations, `--resume` and `--abort`
    from the journal, and each interruption tested to its stated end;
  - `--rollback` within 30 days, back to the last TypeScript release on a
    fresh database rebuilt from the Go installation's, which keeps serving
    until the address moves back;
  - `--finish` ends the rollback window, and `--delete-old-data` removes
    the old data after a verified final archive.

  It migrates from the last TypeScript release's published image only:
  0.23.0's, pinned by its registry digest (#402, #403); any other source
  is refused before anything is done. The tailnet name's handoff (#360,
  #365) moves the name with the migration (#379).
- **The container image's definition (#338).** `go/image` builds
  `varlatchd` and `varlatch` from the release's own assets into a
  distroless image that runs as a non-root user. The image is not
  published with this prerelease.
- **The Secret matcher holds less (#298).** The CLI's matcher keeps no
  reference to output it has already passed on.
- **Published releases checked as people install them (#334).** Each
  published Go release is installed and its signature checked on Linux,
  macOS and Windows by CI.
- **Test reliability (#336).** The CLI's masking timing tests measure
  longer runs. No change to what is shipped.
- **Test reliability (#347).** The CLI's timing tests run with the
  collector off, best of five. No change to what is shipped.
- **Test reliability (#349).** CI runs the timing tests on their own,
  after the other tests. No change to what is shipped.
- **Test reliability (#350).** `varlatch scan`'s timing test sizes itself
  by its measured run. No change to what is shipped.
- **Conformance reliability (#355).** The access suite waits for the
  server's answer before its next step. No change to what is shipped.
- **Conformance reliability (#358, #374).** Test fixtures use ports
  outside the ephemeral range, a fixture that does not start is named on
  its checks, and each failure is attributed to its own suite. No change
  to what is shipped.
- **Test reliability (#376).** The matcher's timing tests collect only
  past a heap margin. No change to what is shipped.

- **`varlatch setup` (#341).** Installs a Go installation on a systemd
  host, as root, from an empty host to a running, administered and
  backed-up installation:
  - the questions (the ingress: public HTTPS, your own proxy, this machine
    only or a tailnet; where backups go: this host or a bucket), each also
    a flag or an entry of an answers file (`--answers <file>`), so setup
    runs without a terminal too;
  - the `varlatch` system user, the data directory (checked with an fsync
    probe of its disk), the Root KEK and the backup key (made here,
    root's, 0600, never in an argument, the environment or a log), the
    configuration and the systemd unit, started and checked ready;
  - the first administrator's one-time enrollment link, shown on the
    terminal or written to `--admin-link-out <file>`, and setup waits for
    the passkey;
  - each key shown once and pasted back to check it was copied (or, off a
    terminal, written to `--root-kek-out` and `--backup-key-out`), the
    Custody Attestation recorded, a first backup made and verified, then
    `varlatch doctor`.

  Interrupted, setup run again goes on where it stopped; run again after
  it finished, it changes nothing. `varlatch setup --restore <archive>
  --root-kek-file <file> --backup-key-file <file>` restores an archive
  onto a fresh host the same way: the administrators keep their passkeys,
  so no link is issued, and a backup of the restored installation is
  verified.
- **`varlatch doctor` for a Go installation (#328, landed with #341).**
  Checks the configuration, the data directory and the key files' modes
  (read with `stat` only: doctor never opens a key file), free space, the
  disk's fsync latency, the running `varlatchd`, its backups and the keys'
  custody, and says what to do for each check that fails. It changes
  nothing; `--json` gives the report as a document.
- **`varlatch upgrade` (#330).** Upgrades a Go installation on its host,
  as root: the release's binaries and `release.json` are checked against
  its signed `SHA256SUMS` first, a release whose database schema this
  installation cannot be upgraded to is refused, a backup is made, and a
  release that is not rollback-safe is installed only with
  `--accept-not-rollback-safe`. An interrupted upgrade is finished or
  undone by the next run. `varlatch upgrade --check` records the newest
  release, which the dashboard's release notice shows.
- **A migration's rollback window and upgrades (#387).** While a
  migration's rollback window is open, `varlatch upgrade` to a release
  that ends the window says so and goes on only once you confirm it (on a
  terminal, or with `--end-rollback-window`).
- **Host commands and the keys (#391).** A host command run by hand
  outside the unit (`varlatchd admin ...`, or `varlatch admin ...`) finds
  the keys beside the configuration, where setup wrote them, only when it
  runs as root. Without a Root KEK it now says what to do: set
  `root_kek_file`, or run it as root. In the container image the CLI's
  refusal of a key in its environment also covers the keys found that
  way.
- **`varlatch run --agent-safe` and `varlatch request` (#313).** Run in
  the Go CLI, as in the TypeScript CLI, with the local Broker (#308): the
  Agent gets a placeholder for each Secret, and the Broker puts the value
  in only for the targets you allowed. `--strict` works with
  `--agent-safe` too.
- **A Sync Target that fails while it runs (#369).** An unexpected failure
  inside one Sync Target's run fails that run, counted toward its disable
  budget and said in its status, instead of stopping `varlatchd`. The log
  names the Target and the failure, never a value.
- **The tailnet name moves with the migration (#379).** For a source that
  serves a tailnet address, `varlatch migrate` moves the name to the Go
  installation's node: give it `--tailscale-oauth-client-file` (an OAuth
  client with the `devices:core` scope only) and `--tailnet-auth-key-file`
  (a reusable key with the node's tags), both from files. The Go node
  joins under a temporary name before the barrier and takes the name at
  the switch; an undo or a rollback gives the name back to the old node
  first. `--accept-rollback-certificate` goes on when the old node's
  certificate cannot be renewed to last the rollback window.
- **The tailnet node's tags on a self-hosted control server (#383).** On
  Headscale the node's tags are its pre-auth key's, and they must be
  exactly `tailnet_tags`: any other set keeps tailnet access closed until
  they match, and `varlatch doctor` names both sets and what to do (the
  API side is described under Unreleased, API: `TAGS_DIFFER`).
- **The self-hosted tailnet control server, documented (#382).** A new
  self-hosting page covers running the built-in tailnet node against
  Headscale: `tailnet_control_url` as `https://` and an IP address, the
  certificate it needs, tagged pre-auth keys, and what is refused and why.
- **`varlatch migrate` makes the host target (#392).** When `--config
  /etc/varlatch/varlatchd.conf` is not there yet, migrate makes the Go
  installation itself with setup's steps (as root, on a systemd host): the
  `varlatch` user, the data directory, the configuration from the
  source's answers and the unit, never keys, which are the source's.
  `--acme-email`, `--listen` and `--accept-existing-user` as in setup. An
  undo removes what it made; `--abort --forget-target` clears its record
  after you removed what an undo could not.
- **`varlatch migrate --from-archive` (#362).** The backup converter:
  turns an archive the TypeScript server made (format 1 or 2) into a Go
  archive (format 3) of the same installation, by the migration's own
  checks, with the archive's Root KEK and backup key from files
  (`--kek-file`, `--bek-file`) and `--out <archive>`.
- **The migration's bundles over standard input and output (#384).** The
  TypeScript side's export and the reverse's import now pass through the
  container's standard input and output, so its user never writes or
  reads your backups directory, which failed every dry run on a real
  installation. A dry run that failed can be run again.
- **An undo reopens the source in order (#386, #401).** An undo in the
  transfer lifts the source's barrier before it gives the address back,
  so the source's dashboard comes up again, and it reports the old
  installation reopened only once its public URL answers from it (up to
  `--transfer-timeout`). A dashboard that a failed start left without its
  network is made again.
- **A reverse refuses a stopped tailnet sidecar first (#389).** Where the
  TypeScript `varlatchd` runs in the Tailscale sidecar's network and the
  sidecar is stopped, `--rollback` is refused before anything is done,
  with the step to take (start the sidecar, then run it again), instead
  of failing after the rebuild.
- **The Coolify Compose file for the Go image (#390).**
  `infra/coolify/varlatchd.compose.yml` runs the Go `varlatchd` image as
  one Coolify service, pinned by its digest (an unset digest is refused),
  with the setup and upgrade steps in `infra/coolify/README.md`, for when
  the image is published.
- **Release builds hold no test overrides (#377).** The overrides the
  migration's tests and rehearsals use are built with a test tag only, and
  a check fails the build if a release binary would contain them.
- **Published releases checked before they are trusted (#395).** The
  release workflow's check of a published release refuses a draft
  release outright.
- **Old CLIs against the Go server (#397).** CI runs the last published
  TypeScript CLIs against the Go server (ship gate G2), weekly and on
  demand.
- **The ship gates' own checks (#394, #399, #400, #403, #407).** The
  nightly container conformance run serves the CLI release as the binary
  run does, and its result now counts; ship gate G1 can be run on demand;
  its browser walkthrough has a checklist and an evidence template, whose
  check refuses anything Markdown would render differently from what it
  reads. No change to what is shipped.
- **The migration's rehearsal on a real installation (#406).** The
  rehearsal checks that the source answers again after `--abort` as a
  client would, polling its address. No change to what is shipped.
- **Test reliability (#388, #393, #396, #398, #404).** More transcripts
  for `run --agent-safe --strict`, recorded from the TypeScript CLI; three
  flaky Go tests, an audit export test at an hour's boundary and the
  conformance runner's platform fakes fixed. No change to what is shipped.

- **`--rollback` after a tailnet handoff (#380).** Where the TypeScript
  `varlatchd` runs in the Tailscale sidecar's network and the migration's
  handoff stopped that sidecar, `--rollback` now starts it itself for the
  reverse's commands (the old node under its temporary name: the name
  stays with the Go node until the reverse hands it back), and an undo of
  the reverse stops it again. A sidecar you stopped yourself is still
  refused first, as in #389.
- **A restore takes the tailnet name over (#381).** `varlatchd admin
  tailnet take-name --oauth-client-file <file>` gives a restored
  installation the dead installation's tailnet name, by renaming the dead
  node and then the restored one, each read back, before `varlatchd`
  first starts. It takes the name only from a node that is not connected
  and was last seen more than 5 minutes ago, by the control plane's own
  clock, checked again right before the first rename: a node seen since
  may be the old installation still running, and there is no override.
  Interrupted, it resumes from its journal (`tailnet-takeover.json`).
  `varlatch setup --restore --tailscale-oauth-client-file <file>` runs it
  for you.
- **Headscale as the migration's tailnet authority (#385).** On a
  self-hosted Headscale, `varlatch migrate` moves the tailnet name with
  `--headscale-url https://<IP>[:port]` and `--headscale-api-key-file`, a
  key from `headscale apikeys create --expiration 1h`, or with
  `--headscale-cli <absolute path>` when migrate runs on the control
  server. The API key must expire within the hour; it is expired when the
  run ends, so each run takes a new one, and a run killed first names the
  key's prefix to expire. Both nodes must be on the same control server as
  the authority, and the tailnet HTTPS overlay is refused on Headscale,
  which issues no certificates. A resume, abort or rollback with another
  server or the other form is refused before anything is renamed.
- **A restore on Headscale (#405, #408).** `varlatchd admin tailnet
  take-name` takes the name over on Headscale too, with `--headscale-url`
  and `--headscale-api-key-file`; the URL must be `tailnet_control_url`.
  The key file, and the OAuth client file too, must be a regular file of
  mode 0600 or tighter, holding one line. A Headscale on a private address
  that the outbound policy refuses is named with the exact
  `outbound_allow` line to add. `varlatch setup --restore` drives it with
  `--tailnet-control-url https://<IP>[:port]` and
  `--headscale-api-key-file <file>` (in the answers file,
  `tailnetControlUrl` and `headscaleApiKeyFile`): the URL is written as
  `tailnet_control_url`, the key file is checked before anything is made,
  and a rerun naming another control server is refused. A fresh setup on
  a self-hosted control server is not supported yet: the URL goes with
  `--restore` only.
- **Compose settings and the outbound allow list (#410).** `varlatch
  migrate` reads a Compose service's `environment` in its list form (`- A=1`)
  too, and unquoted numbers and booleans in its map form, so preflight no
  longer fails saying the Compose project was not named. The source's
  `VARLATCH_OUTBOUND_ALLOW`, as Compose gave it to the running container,
  becomes the target's `outbound_allow`:
  - a host target migrate makes gets the same list;
  - a target you prepared without `outbound_allow` is refused before
    anything is done, with the line to add;
  - one that lacks some of the source's entries gets a warning, since a
    wider entry may cover them.

  `varlatchd admin outbound check` names `outbound_allow` in the
  configuration file, suggests the line to set with the restart a host
  install or the image takes, and lists the GitHub Sync Targets'
  destination, `https://api.github.com`.
- **The source marked migrated out with its sidecar's network (#413).** In
  the stock Tailscale topology the migration's handoff stopped the
  sidecar, which took the TypeScript `varlatchd`'s network away, so
  marking the source migrated out failed and the migration stopped in
  `switched`. The switch now starts the sidecar again for that step (its
  node under its temporary name), then stops it. `varlatch migrate
  --resume` finishes a migration stopped that way.
- **The switch, more robust (#416, #420, #423).** The sidecar is started
  for that step only when `varlatchd` shares its network; the restarted
  `varlatchd` is waited for, at most a minute, before the source is
  marked; and a stop of the sidecar is not cut short by a step that ran
  out of its time. (Corrected: this entry said that the old node never
  stays on the tailnet after an interrupted run. Ctrl-C or a kill ends
  `varlatch migrate` at once, wherever it is, so the old node can stay on
  the tailnet, under its temporary name, until `varlatch migrate --resume`
  goes on from the journal and stops the sidecar.) `ps` or `docker compose config` failing is said as such,
  without their output, and more than one `varlatchd` container is
  refused.
- **A migration after a rollback (#414).** After `--rollback` and
  `--finish --delete-old-data`, a new migration into the same data
  directory keeps Go's `backups/` and the earlier final archive in it.
  Anything else in the data directory is refused at the preflight, before
  the backup and the barrier, with what to move.
- **Backup status after a new migration (#415).** The schedule and the
  "no archive created within the last 48 hours" warning count only the
  live database's archives (the same installation, made since the
  database was), so an earlier database's archive no longer delays the
  first backup or silences the warning. Every archive is still listed;
  `varlatch doctor` judges the same way.
- **`--rollback` against the published image (#412).** The reverse's
  one-off commands named `node dist/cli.js` again after the image's own
  entrypoint, which already runs it, so every rollback of a 0.23.0
  installation failed at the import and was undone. Fixed.
- **Migrating to 0.50, documented (#372).** A new operator's guide,
  `docs/operations/migrate-to-0.50.md`, linked from the README, walks
  through a migration from 0.23.0: what it needs, the dry run and its
  report, the phases and their journal, `--resume` and `--abort`, the
  address transfer for each ingress and the tailnet handoff, the host and
  image targets, what people notice, the rollback window and `--finish`,
  and the backup converter.
- **The migration's rehearsals (#409, #411, #412, #424).** The rehearsal
  harness runs the sync case against platform stand-ins and against a
  real GitHub repository and Coolify application, the tailnet handoff on
  a Headscale of its own, and the migration of an installation restored
  from a backup archive, isolated from everything outside it. No change to
  what is shipped.
- **CI (#380, #422, #425).** G5 and the Headscale tests run in a job of
  their own beside the Go tests, which saves about 24 minutes a run; the
  go job's limit is 75 minutes and G5's tests get 25; G5's cleanup of
  abandoned runs no longer removes a live run it cannot see, such as one
  in a container. No change to what is shipped.

- **Prerelease only.** It is published as a GitHub prerelease and never
  becomes the latest release, so nothing that follows the latest release
  (`varlatch upgrade`, the release notice, `varlatch self-update`) offers
  it. The Go server has no published container image yet, and `varlatch
  migrate` migrates from the last TypeScript release's published image
  (0.23.0) only.

## 0.23.0 (2026-11-22)

The last release of the current server line: the 0.50 line replaces it.
An installation moves to it with `varlatch migrate`, which runs the
commands this release adds. An installation that never runs them behaves
as on 0.22.4.

### Server

- **`varlatchd admin migration`.** The commands the 0.50 line's `varlatch
  migrate` runs on a 0.23.0 installation:
  - `barrier` stops the installation at a fixed point: it drains the
    requests in flight, then pauses every request and background loop
    until `release` or `mark-migrated-out`. `status` shows the barrier.
  - `release` lifts the barrier: the installation serves again, as it
    was. That is how a move is called off before the switch.
  - `export` writes the installation, as it stands behind the barrier,
    to a migration bundle (a new file, mode 0600, or standard output with
    `--out -`, its summary then the last line of standard error). With `--dry-run` it
    reads a consistent snapshot of a running installation instead, with
    no barrier, to check the export before the move.
  - `mark-migrated-out` marks an installation that moved: from then on it
    answers no request, reads included. A backup of it can still be made
    (`varlatch admin backup create`), since its data no longer changes:
    the old installation's final archive. Behind the barrier, while the
    data moves, a backup is refused.
  - `import` rebuilds the database of a stopped installation from a
    bundle the 0.50 line wrote (a file, or standard input with `--in -`), which moves an installation back; once it
    commits, the installation answers requests again.
  - `backfill` finishes, in one run and with varlatchd stopped, the audit
    backfill an export needs, for a database brought forward from a
    release before 0.20.0.
- **A new audit event, `installation.migrated`.** The 0.50 line records it
  when an installation moves to it, and an installation moved back keeps
  it. The dashboard shows it as "Installation migrated"; audit exports and
  webhooks deliver it like any other event.
- An `admin migration` command that fails unexpectedly says what failed:
  a system error's code, call and path, or PostgreSQL's error code and the
  table or column it names, never what it read.
- The Convex supervisor stops the backend behind the migration barrier and
  on a migrated-out installation, as it does under a backup or restore.

### Coolify

- **Coolify installations run the release's published images.** Both
  Coolify files, `docker-compose.coolify-tailscale.yml` and the new
  `docker-compose.coolify.yml` (without the Tailscale sidecar), pull
  varlatchd, varlatch-web and convex-deploy by digest instead of building
  them from the checkout, so a Coolify installation runs exactly the
  images the release signed. `varlatch migrate` requires that of its
  source. The digests are Coolify variables, published with each release
  as `coolify-image-digests.env` and in its release notes; a deploy without
  them stops before anything starts, naming the variable.
- The release images carry the `org.opencontainers.image.version` label.

### Upgrading

Database schema: unchanged, migration 52. Check `SHA256SUMS` and its
signature as [Verifying a release](docs/operations/verify-release.md)
describes.

- The CLI: replace it with `varlatch-cli-0.23.0.cjs`, run `varlatch
  self-update`, or `brew upgrade varlatch`. It changes only its version.
- The server: to move an installation to 0.23.0, follow the 0.22.1 notes
  below with the 0.23.0 CLI and version.
- Coolify: before deploying 0.23.0, set the four variables of this
  release's `coolify-image-digests.env` (checked against `SHA256SUMS`) in
  the resource's environment, then update the repository ref as usual
  ([Deploying on Coolify](infra/coolify/README.md#upgrades)). A resource
  that deploys the canonical `docker-compose.yml` switches its Docker
  Compose Location to `docker-compose.coolify.yml` in the same upgrade.
  That file carries the Coolify settings the Tailscale one has: varlatchd
  trusts `coolify-proxy` as well as the dashboard, the dashboard and Convex
  join the default network explicitly, and `convex-deploy` runs on every
  deploy.
- Audit consumers that list the event types they accept: add
  `installation.migrated`.

Backups: archives of 0.22.4 and earlier still restore into this release.

## 0.50.0-rc.1 (2026-11-20)

A prerelease of the Go line (ADR-0059): the first release built from the
Go rewrite of the server and the CLI, published to test the installers and
the release assets. **It is not for production.** The TypeScript line
(0.22.x) is unaffected: its images, Compose set and CLI do not change.

- **What it contains.** `varlatch`, the CLI, for Linux, macOS and Windows
  on amd64 and arm64; `varlatchd`, the server, for Linux on amd64 and
  arm64; `install.sh` and `install.ps1` for this version; the `varlatchd`
  systemd unit and its example configuration.
- **Signed.** `SHA256SUMS` lists every asset and is signed keyless by the
  release workflow (`SHA256SUMS.sigstore.json`). The installers check the
  signature with the CLI's embedded verifier before they install
  anything; [verifying a release](docs/operations/verify-release.md) shows
  how to check it with cosign.
- **Prerelease only.** It is published as a GitHub prerelease and never
  becomes the latest release, so nothing that follows the latest release
  (`varlatch upgrade`, the release notice, the CLI's self-update) offers
  it. The Go server has no container image, `setup`, `upgrade` or `doctor`
  yet, and there is no migration from a TypeScript installation.

## 0.22.4 (2026-11-20)

A CLI release: a fix to the agent-safe Broker's response scrubbing. The
server is unchanged apart from its version and the CLI its image carries
(for the backup job and `/cli/varlatch.cjs`).

### CLI

- **A destination's reset ends a scrubbed response as an abort.** When a
  destination reset its connection during a scrubbed response that has no
  declared length, the Broker treated the reset as the end of the body, so
  a destination reset could release held bytes. The Broker now treats it
  as an abort: it releases nothing it holds, closes the Agent's
  connection, and reports the abort. A response that ends cleanly is
  unchanged.
- An abort after the response headers is reported once, not twice.

### Upgrading

Database schema: unchanged, migration 52. Check `SHA256SUMS` and its
signature as [Verifying a release](docs/operations/verify-release.md)
describes.

- The CLI: replace it with `varlatch-cli-0.22.4.cjs`, run `varlatch
  self-update`, or `brew upgrade varlatch`.
- The server: nothing changes but its version and the CLI in its image.
  To move an installation to 0.22.4, follow the 0.22.1 notes below with
  the 0.22.4 CLI and version.

Backups: archives of 0.22.3 and earlier still restore into this release.

## 0.22.3 (2026-11-19)

A security release for the web image. Nothing else changes.

### Web

- **nginx 1.31.9.** The `varlatch-web` image moves from `nginx:1.29-alpine`
  to `nginx:1.31.9-alpine`, which fixes the nginx2root vulnerabilities
  disclosed on 2026-11-18. The 1.29 line gets no fix. The image's
  `/convex/` location uses `resolver` with a variable `proxy_pass`, which is
  the setup CVE-2026-123634 (a use-after-free in nginx's DNS resolver)
  needs. Any installation that serves the web image is affected, whatever
  proxy sits in front of it.

### Upgrading

Database schema: unchanged, migration 52. Check `SHA256SUMS` and its
signature as [Verifying a release](docs/operations/verify-release.md)
describes.

- The server: move the `varlatch-web` image to 0.22.3. Upgrade the
  other images too, so every image runs the same version. To move an
  installation to 0.22.3, follow the 0.22.1 notes below with the 0.22.3
  CLI and version.
- The CLI: unchanged apart from its version.

Backups: archives of 0.22.2 and earlier still restore into this release.

## 0.22.2 (2026-11-17)

A CLI release: security hardening of agent file installation and of
credential display. The server is unchanged apart from its version and
the CLI its image carries (for the backup job and `/cli/varlatch.cjs`).

### CLI

- **Agent file installation.** `varlatch agents install`, `--check` and
  `--remove` stop with status 78 before reading or changing anything when
  a directory below the project (with `--scope user`, below the home
  directory) on the way to a file they manage is a symbolic link. Replace
  the link with a directory and run the command again. `varlatch init`
  still writes `varlatch.toml` in that case, prints a warning, and skips
  the agent files. A changed file is replaced as a whole and keeps its
  permission bits; `AGENTS.md` and a `CLAUDE.md` that is the same file
  stay one file, and a file with any other second name (a hard link) stops
  the command with status 78.
- **Credential display.** The CLI never prints a credential or a server
  URL's user name and password. A stored credential that cannot be sent is
  named, not quoted; such a URL is shown with `[redacted]` in their place
  in `status`, `server`, `context`, `login`, `logout`, `whoami`,
  `varlatch mcp` and every message that names a server. A URL without them
  is printed as before.
- **`varlatch init`** refuses a server URL with a user name or password
  (status 64) and writes nothing, since `varlatch.toml` is committed.
- **An empty `VARLATCH_CONFIG_DIR` or `HOME`** counts as unset: the CLI
  uses the default configuration directory and the home directory the
  operating system records. With no home directory at all, commands exit
  64 and say to set `HOME` or `VARLATCH_CONFIG_DIR`.

### Upgrading

Database schema: unchanged, migration 52. Check `SHA256SUMS` and its
signature as [Verifying a release](docs/operations/verify-release.md)
describes.

- The CLI: replace it with `varlatch-cli-0.22.2.cjs`, run `varlatch
  self-update`, or `brew upgrade varlatch`.
- The server: nothing changes but its version and the CLI in its image.
  To move an installation to 0.22.2, follow the 0.22.1 notes below with
  the 0.22.2 CLI and version.
- Scripts that run `varlatch agents install` in a checkout whose `.claude`,
  `.agents`, `.codex`, `.cursor`, `.vscode` or `.gemini` directory is a
  symbolic link now get status 78: replace the link with a directory.

Backups: archives of 0.22.1 and earlier still restore into this release.

## 0.22.1 (2026-11-16)

### Access control

- **A Grant can name only its own Organization's groups and roles.**
  Creating or replacing a Grant whose group or role belongs to another
  Organization is refused, and the Grants an identity holds count only
  through its own Organization's groups and roles.
- **Only an Organization Admin can invite an admin.** Inviting someone with
  the admin role needs a live admin of the Organization, as changing a
  member's role already does. `identity.manage`, through a Grant, a custom
  role or a machine identity, still invites members. A refused admin
  invitation answers `403 PERMISSION_DENIED` and is recorded in the audit
  log as `authorization.denied`.

### Upgrading

Database schema: unchanged, migration 52. Check `SHA256SUMS` and its
signature as [Verifying a release](docs/operations/verify-release.md)
describes.

- From 0.22.0: run `varlatch upgrade 0.22.1 --bek-file /secure/backup-key
  --kek-file /secure/root-kek-copy` on the Compose host, as
  [the Compose guide](infra/compose/README.md) describes, then replace the
  host CLI with `varlatch-cli-0.22.1.cjs`, or run `varlatch self-update`.
- From 0.21.0 or older: follow the 0.22.0 notes below with the 0.22.1 CLI
  and version.
- Scripts that invite admins with a machine credential, or as a member who
  holds `identity.manage`, now get `403`: invite them as an Organization
  Admin instead.

Backups: archives of 0.22.0 and earlier still restore into this release.

## 0.22.0 (2026-11-13)

### Sign-in

- **Signing out of the dashboard ends its access at once.** The dashboard
  uses a short-lived access token (up to 15 minutes) that it gets from
  your browser session. Signing out ended the session, but a token taken
  from it kept working until it expired. Now, when a browser session ends,
  every dashboard token taken from it stops working immediately. This
  covers signing out, ending one or all of your other sessions, a session
  that expired, and the end of every session when the installation moves
  to another address. Each token ended this way is recorded in the audit
  log as a revoked credential, with the reason `session-ended`, or
  `public-url-changed` when the installation moves to another address. A
  token is also never issued for longer than the session it comes from has
  left.
- **`varlatch login` keeps working after you sign out of the browser.** The
  CLI sign-in that the browser hands over is its own credential, for 12
  hours by default, as before: signing out of the browser does not end
  it. End it with `varlatch logout`, or under your account's Active
  sessions in the dashboard. Machine credentials and CLI sign-ins approved
  with a code are not affected either.

### Security

- **Outbound requests now refuse private and internal addresses unless the
  host allows them.** Audit webhooks, Coolify and Convex Connections (their
  checks, destination listings, delivery and redeploys), GitHub requests,
  and OIDC discovery and JWKS fetches go through one outbound policy.
  Public addresses over https are allowed as before. Private addresses
  (LAN, Docker networks, tailnet), loopback, link-local and cloud metadata
  addresses need the host operator's new `VARLATCH_OUTBOUND_ALLOW` setting;
  some reserved addresses can never be used. Every address a name resolves
  to must be allowed, redirects are never followed, and proxies from the
  environment are not used. Saving a refused webhook, Connection or OIDC
  binding fails with a message that names the kind of address, never the
  address itself. Each refusal is recorded as the audit event
  `outbound.refused`. See [Outbound policy](docs/reference/outbound-policy.md).
- **OIDC issuer fetches are bounded.** varlatchd fetches an issuer's
  discovery document and keys once at a time per issuer, waits before
  retrying an issuer that failed (30 seconds, doubling up to 10 minutes),
  and refreshes for an unknown key at most once a minute. Tokens that fail
  verification never cause a fetch.
- **Audit export to object storage.** An organization can keep a copy of its
  whole audit log in an S3-compatible bucket it controls (AWS S3, Backblaze
  B2 or another provider that honours conditional writes), with Object Lock
  retention nobody on the Varlatch side can shorten: `varlatch audit-export
  create`, the Security page, or the API. Every event of the organization is
  copied once, in order, as gzipped NDJSON batches, with an hourly heartbeat
  object that shows at the bucket when the copy stops. Before saving,
  Varlatch writes a test object and checks that the bucket refuses to
  overwrite it, and reads its retention back where the key may. Creating an
  export and lengthening or strengthening its retention need no approval; a
  new destination, a new key, a shorter or removed retention and removal
  always need the approval of the person asking, with a trusted passkey,
  whatever the security controls' modes, and machine credentials can never
  make them. The key is never shown, logged or audited. Changes are refused
  while the organization is frozen or being deleted; delivery continues.
  When an organization is deleted, its export delivers the final events for
  up to 30 days, then its key is cleared; the deletion confirmation, in the
  dashboard and in `varlatch org delete`, says so when an export exists, or
  that the export's state could not be read; the CLI says it after
  scheduling, since its `--confirm` prompt sends no request. The Security
  page and `varlatch security status` show the export to admins: whether it
  is delivering, its destination, retention and Object Lock, the last write
  and heartbeat, what is pending, the last error, and a short checklist.
  Nothing changes for an organization until an admin creates an export: its
  Security page only says it is not set up. See
  [Audit export](docs/reference/audit-export.md).
- **Incident freeze: stop all access to an organization at once.** During
  an incident an admin can freeze an organization from its Security page
  (`varlatch org freeze <slug> --reason <text> --confirm <slug>`). Every
  read and write of its members and machine identities is then refused
  with `ORGANIZATION_FROZEN`, values included, so `varlatch run`, CI jobs
  and deploys that fetch from it fail. What keeps working: signing in,
  reading members, machines, credentials, grants and the audit log,
  revoking access (credentials, grants, Capabilities, OIDC bindings,
  invitations, members), pausing Sync Targets, adding a Tailnet
  Requirement, changing security controls and cancelling a pending
  deletion. Webhooks keep delivering the audit log; Sync Targets stop
  pushing and resume when the freeze is lifted. Lifting always needs an
  admin's approval with a trusted passkey (`varlatch org unfreeze <slug>`),
  or the host operator's `varlatch admin unfreeze --org <slug> --confirm
  <slug>`. Recorded as `organization.frozen` and `organization.unfrozen`;
  each refused request is recorded as `authorization.denied` with the
  reason `organization_frozen`. If your deploy or rollback credentials come
  from Varlatch, keep a break-glass credential outside it before you rely
  on the freeze. See [Incident freeze](docs/reference/incident-freeze.md).
- **Runners and scripts: `ORGANIZATION_FROZEN` is final.** It answers HTTP
  409 with `Retry-After: 300`. The CLI exits with status 77 and never
  retries it; back off in your own runners too.
- **Requirement protection can now be enforced.** With `varlatch security
  set requirement-protection enforce` (or from the Security page), editing
  or removing one of the organization's Tailnet Requirements needs the
  approval of the person asking, with a trusted passkey, for exactly that
  change. A stolen sign-in or a machine credential with `policy.manage` can
  then no longer remove a Requirement from off the tailnet; a machine
  credential is refused outright. Creating a Requirement, and an edit that
  changes nothing, need no approval. `varlatch tailnet remove` waits for the
  approval like `varlatch security set`; the dashboard opens the approval
  dialog. The audit events `requirement.updated` and `requirement.revoked`
  name the approval used. Every control stays off until an admin turns it
  on. See [Requirement
  protection](docs/reference/security-controls.md#requirement-protection).
- **Credential lifetime can now be enforced.** With
  `varlatch security set credential-lifetime enforce --default-ttl <s>
  --max-ttl <s>` (or from the Security page), a machine credential issued
  without a lifetime (creating a service, workload or broker identity, or
  `varlatch credential issue` without `--ttl`) gets the organization's
  default lifetime, and one asked for above the maximum is refused with
  `CREDENTIAL_LIFETIME_EXCEEDED`; nothing is issued. Credentials that
  already exist keep their expiry. People's sign-ins, OIDC and agent-run
  credentials keep their own, shorter limits. No approval is involved in
  issuing; lengthening the lifetimes or turning the control down needs
  one, like any loosening. The `credential.issued` audit event says
  `lifetimeDefaulted` when the default was applied. See [Credential
  lifetime](docs/reference/security-controls.md#credential-lifetime).
- **Admin step-up: approvals for machine identities are built.** Creating a
  machine identity, issuing a credential, reactivating an identity, and
  adding or removing an OIDC binding each need the approval of the person
  asking, for exactly that request, while `admin-step-up` is enforced; a
  machine credential is refused. With every control off nothing changes. See
  [Admin step-up](docs/reference/security-controls.md#admin-step-up).
- **Admin step-up: approvals for Grants, roles, groups and teams are
  built.** Creating, replacing or revoking a Grant; creating, changing or
  deleting a role, a group or a team; adding or removing their members; and
  giving a team a project or taking it away each need the approval of the
  person asking, for exactly that request, while `admin-step-up` is
  enforced; a machine credential is refused. Revoking a Grant stays possible
  during an incident freeze and still asks. With every control off nothing
  changes. In report mode, a Grant replacement or a role edit that only
  reorders actions is no longer counted. Every approval summary, Tailnet
  Requirement edits and removals included, quotes every name and value and
  names each existing item by its id. See [Admin
  step-up](docs/reference/security-controls.md#admin-step-up).
- **Dashboard: adding or removing a group or team member, and giving a
  team a project or taking it away, now show an error when they fail.**
  They used to fail silently.
- **Admin step-up: approvals for people are built.** Inviting someone as an
  admin, promoting a member, demoting an admin (yourself included) and
  removing someone each need the approval of the person asking, for exactly
  that request, while `admin-step-up` is enforced; an admin invitation by a
  machine credential is refused. Leaving an organization and inviting a
  member never ask. The last-admin rule still refuses first, before any
  approval, and again when it is used. Removing someone and demoting an
  admin stay possible during an incident freeze and still ask. With every
  control off nothing changes. See [Admin
  step-up](docs/reference/security-controls.md#admin-step-up).
- **Admin step-up: approvals for integrations are built.** Creating,
  changing or deleting a webhook; creating a connection, replacing its
  credential or revoking it; and registering, importing, replacing the key
  of or removing the GitHub App each need the approval of the person asking,
  for exactly that request, while `admin-step-up` is enforced; a machine
  credential is refused. A webhook address, a credential and a private key
  are covered by the approval without being stored in it. Importing an App,
  replacing its key and connecting an installation send nothing to GitHub
  before the approval. Revoking a connection stays possible during an
  incident freeze and still asks. With every control off nothing changes.
  See [Admin step-up](docs/reference/security-controls.md#admin-step-up).
- **GitHub App registration is staged.** When an approval is needed, the
  App GitHub hands over is kept as pending, its key encrypted, until it is
  attached; with none needed, it is attached in the same transaction, as
  before. A registration start now returns its `id`. New routes attach
  (`POST …/github-app/registrations/{registration}/attach`) or discard
  (`DELETE …/github-app/registrations/{registration}`) a pending
  registration; one not attached within an hour loses its key, recorded as
  `sync.github_app_registration_abandoned`. A registration that already
  ended is refused without a link to delete its App, which may be the one
  attached. Migration 50. With every control off, the registration start's
  `id` and the two new routes are the only visible changes.
- **Admin step-up: approvals for deletion and export are built.** Deleting a
  project, scheduling an organization's deletion and exporting Secrets to a
  `.env` file from the dashboard each need the approval of the person
  asking, for exactly that request, while `admin-step-up` is enforced; a
  machine credential is refused. Scheduling a deletion still waits the full
  period, and still needs a second admin's approval when there is more than
  one admin. An export's approval covers the exact set of Secret names in
  the file; if a value changes while the export is being prepared, nothing
  is disclosed and the dashboard repeats it with the same approval. With
  every control off nothing changes. See [Admin
  step-up](docs/reference/security-controls.md#admin-step-up).
- **Admin step-up can now be enforced.** With
  `varlatch security set admin-step-up enforce` (or from the Security
  page), each of its 40 operations needs the approval of the person
  asking, with a trusted passkey that verifies them, for exactly that
  request: creating machine identities and issuing their credentials,
  reactivating them and managing their OIDC bindings; Grants, roles,
  groups and teams, their members and a team's projects; inviting an
  admin, promoting, demoting and removing members; webhooks, connections
  and the GitHub App; deleting a project, scheduling the organization's
  deletion and exporting Secrets to a `.env` file. A stolen sign-in can no
  longer make these changes without the person's passkey, and a machine
  credential is refused outright, so automation that makes them stops:
  look at report mode first. Value reads, `varlatch run`, sync and the
  other changes never ask. If nobody can approve, the host operator's
  `admin reenroll` enrolls a trusted passkey, and `admin security reset
  --control admin-step-up` turns the control off and closes its open
  approvals. Every control stays off until an admin turns it on, new
  installations included; with every control off nothing changes, apart
  from `security.enforce.admin-step-up` in `GET /v1/meta` and `enforce`
  in the control's `availableModes`. See [Admin
  step-up](docs/reference/security-controls.md#admin-step-up), including
  the order in which the controls refuse a request.
- **Approval summaries say where a credential's lifetime comes from.**
  Creating a machine identity with a credential, and issuing one, now
  say whether the lifetime shown was asked for, is the organization's
  default under `credential-lifetime`, or is none because none was asked
  for.
- **Fixed: a refused approved request is recorded in the audit log.**
  When an admin-step-up or requirement-protection operation used its
  approval and then found that the person had lost the action meanwhile,
  it was refused but left no `authorization.denied` event. It now records
  one, the same as for any other refusal, and the approval stays unused.
- **Fixed: a refused freeze, lift or control change is recorded in the
  audit log.** When freezing an organization, lifting its freeze or
  changing a security control found, inside its transaction, that the
  person had lost `organization.manage` meanwhile, it was refused but left
  no `authorization.denied` event. It now records one, once, while at least
  one security control is at `report` or `enforce`. For a control change
  that is the state before the change. With every control off nothing
  changes: the same answer and no new event.
- **The API description documents every approval.** Each route that can
  answer `STEP_UP_REQUIRED` declares that answer and the
  `Varlatch-Approval` header.
- **Removing a trusted passkey needs an approval** once you are a member of
  an organization that enforces a control (any of the four). Removing an
  unconfirmed passkey never does. If you lose your trusted passkeys, the
  host operator's `admin reenroll` enrolls a new one, and `admin security
  reset` turns the control off.
- **Passkey verification can now be enforced.** With
  `varlatch security set passkey-verification enforce` (or from the
  Security page), the organization refuses requests by a person's
  dashboard or CLI sign-in unless it was made with a trusted passkey that
  verified them with a PIN, fingerprint or face. It applies to every
  route of the organization, retrieval, validation and export included;
  the dashboard's live updates leave the organization out. Machine
  credentials, other organizations and people outside the organization
  see no change, and a refusal comes after every other one, so it reveals
  nothing to outsiders. The dashboard offers to sign in again; the CLI
  explains how (`varlatch login`) and exits 77. A passkey added from the
  dashboard counts once it is confirmed. Look at report mode first: it
  refuses admins too, and sign-ins from before this was recorded count as
  unverified. Turning it on from a sign-in it would refuse is refused. A
  person whose passkeys cannot verify them gets back in through the host
  operator (`admin reenroll`, or `admin security reset --control
  passkey-verification`). See [Passkey
  verification](docs/reference/security-controls.md#passkey-verification).
- **Fixed: passkey verification decides where each request commits to
  what it reads.** A change now decides under its lock on the
  organization, in the transaction that makes it, so a change that
  started while the control was off and saved after it was enforced is
  refused and changes nothing; changes that run with the strictest
  isolation start again when the control changed meanwhile. A retrieval,
  validation or disclosure decides in its snapshot, and an operation that
  calls out (access checks, destination listings, GitHub App setup) before
  it decrypts or sends anything. Asking for something that does not exist
  (a project, a revision, a grant, a value) answers "not found" again, as
  with the control off, instead of the refusal. A repeated request with
  the same `Idempotency-Key` is refused too while the control refuses the
  sign-in, and a refused request never asks for an approval. Each refusal
  is still recorded once. See [When it
  decides](docs/reference/security-controls.md#when-it-decides).
- **The CLI prints only checked text from the server.** A server that
  misbehaves can no longer use the CLI's output to add fake lines or send
  escape sequences to your terminal. Names of organizations, projects,
  environments, identities and other things the server returns show their
  control characters as visible escapes such as `\u001b`. Times and
  versions print only when they have the expected form, and as a fixed
  phrase such as "an unrecognized time" otherwise. Times in human output
  are now shown in UTC in ISO 8601 form with milliseconds, for example
  `2026-12-01T00:00:00.000Z`. A request id prints only in the server's own
  form and is left out otherwise. An error code that the CLI does not
  know, for example one from a newer server, prints as
  `UNRECOGNIZED_ERROR`; its message is still shown. Error messages and
  other free text from the server, such as rotation hints, freeze reasons
  and approval titles, are still shown, with control characters made
  visible. In them, every credential and value the CLI knows of (the
  request's credential, every stored credential, and the values it sent)
  is replaced by `[redacted]` where it appears exactly, and so is anything
  in a Varlatch token format. JSON output, NDJSON audit exports, what
  `varlatch run` gives its command and the format of `varlatch env list`
  are unchanged.
- Dependency update for published advisories: `hono` 4.13.16
  (GHSA-4m76-xfj5-7975 and GHSA-h7mg-cq63-vhpq: `mount()`, and the
  RegExpRouter for some route sets and for paths with an encoded line
  terminator, could skip middleware; GHSA-3gg2-335m-rxc6: the `css` helper's
  escaping). Varlatch uses neither `mount()` nor the `css` helper.
- Dependency update for a published advisory: `@hono/node-server` 2.1.6
  (GHSA-qv5m-9pm6-hqp3: a connection reset during a WebSocket upgrade could
  crash the process). varlatchd and the MCP server accept no WebSocket
  upgrades, so no installation was exposed.

### Scripts and API

- `GET`, `POST`, `PATCH` and `DELETE /v1/organizations/{org}/audit-export`,
  `PUT /v1/organizations/{org}/audit-export/credential` and `POST
  /v1/organizations/{org}/audit-export/check` (capability
  `audit.storage-export`; all need `organization.manage`). An export's
  status includes `lastHeartbeatAt`. `PATCH`, `PUT`
  and `DELETE` can answer `403 STEP_UP_REQUIRED` with the approval
  operations `audit_export.change` and `audit_export.remove`, which the
  `Approval.operation` enum gains. Writes from a machine credential are
  refused with `PERMISSION_DENIED` (`details.reason`
  `machine-credential`); creating while the host operator turned audit
  export off is refused with `details.reason` `audit-export-off`.
- `GET /v1/meta` lists `security.enforce.<control>` for each control the
  server can enforce (`security.enforce.requirement-protection`,
  `security.enforce.credential-lifetime`,
  `security.enforce.passkey-verification` and
  `security.enforce.admin-step-up` in this release: all four). Each item
  of `GET /v1/organizations/{org}/security/controls` gains its own
  `availableModes`. `varlatch security status --json` gains
  `enforceable`, and `auditExport` as its last key (null unless the caller
  may manage the organization and the server has audit export).
- `PATCH` and `DELETE /v1/organizations/{org}/requirements/{id}`, and
  every route of an admin-step-up operation, can answer
  `403 STEP_UP_REQUIRED`: repeat the request with the
  `Varlatch-Approval` header once it is approved. The OpenAPI description
  declares that answer (`components.responses.StepUpRequired`) and the
  header on each of them. A removal whose
  Requirement changed meanwhile answers `STATE_CHANGED`.
- New error code `CREDENTIAL_LIFETIME_EXCEEDED` (HTTP 422, with
  `details.requestedTtlSeconds` and `details.maxTtlSeconds`): `POST
  /v1/organizations/{org}/identities` and `POST
  /v1/organizations/{org}/identities/{id}/credentials` answer it for a
  lifetime above the maximum while the organization enforces
  `credential-lifetime`. Scripts that create machine credentials without a
  lifetime should read `credentialExpiresAt` or `expiresAt` from the
  answer rather than assume no expiry.
- New error code `PASSKEY_VERIFICATION_REQUIRED` (HTTP 403, details
  `control` and `reason`: `no-evidence`, `not-user-verified` or
  `untrusted-passkey`) from organizations that enforce
  `passkey-verification`. Repeating the request with the same credential
  will not help; sign in again. `GET /v1/meta` lists
  `security.enforce.passkey-verification`.

### CLI

- `varlatch audit-export show|create|change|remove|check`: an
  organization's audit export to object storage. The secret access key is
  read from `--secret-stdin`, `--secret-file <path>` or a hidden prompt,
  never from the command line. `remove` names the organization again with
  `--confirm`; in assisted mode a coding agent is told to leave that to the
  person.
- **A default server, so you type the address once.** The first server you
  sign in to becomes your default server. Outside a repository, commands
  that need no Project (`org create`, `org list`, `project create`, `org
  delete`, `org freeze`, `security …`, `audit export --deleted-org`,
  `whoami`, `logout`) use it when you give no `--server` and set no
  `VARLATCH_SERVER` (with no default, the only server you are signed in
  to, as `whoami` and `logout` did), and `varlatch login` without `--server` signs in again
  to the server a command here would use. A repository never uses it: its
  `varlatch.toml` names its own server, so signing in somewhere else never
  moves a repository. Signing in to another server never replaces the
  default; `varlatch server` shows it and `varlatch server use <url>`
  changes it. It is kept in `settings.json`, next to `credentials.json`.
  See [The default server](docs/reference/passkeys-and-sessions.md#the-default-server).
- **`varlatch init` guides you on a terminal.** Without `--org` or
  `--project`, it asks for what is missing: the server (signing you in
  when needed), the organization and project (creating them after asking),
  the environments when the project has none, and which environment each
  `.env` file goes to. It shows names, types and Secrets, never a value;
  asks separately before replacing a value an environment already has
  (typing the environment's name in production) and before activating the
  one contract revision it adds for all files; and offers to delete a
  `.env` file only once all of its values are stored and its items are in
  the active contract. Off a terminal or in assisted mode it asks nothing
  and needs both flags, as before. See [Set up a project](docs/set-up-a-project.md#the-quick-way).
- **`varlatch init` always names the server** in `varlatch.toml`: from
  `--server`, `VARLATCH_SERVER`, your default server, or the only server
  you are signed in to.
- **`context --json` and `status --json`** report `serverSource` in the
  repository context: `flag`, `env-var`, `local-override` or `repository`.
- **`varlatch credential issue`** says when a credential got the
  organization's default lifetime, and names the maximum when a `--ttl` is
  refused under `credential-lifetime`.

### Self-hosting

- `VARLATCH_AUDIT_EXPORT=off` turns audit export off on an installation
  (it is on by default, like `VARLATCH_SYNC`, and the Compose files pass it
  to varlatchd): nothing is delivered and no
  export can be created; organizations see that the host operator stopped
  it, and can still remove theirs. A destination on a private network
  needs the outbound allow list (`VARLATCH_OUTBOUND_ALLOW`), as webhooks
  do. `varlatchd admin audit-export discard-plan --export <id> --reason
  <expired|unsupported-format>` restarts an export whose pending object can
  no longer be uploaded; it refuses any other.
- **An installation can serve its own CLI.** With `VARLATCH_SERVE_CLI=on`,
  people install the CLI the installation runs with one line:
  `curl -fsSL https://vault.example.com/install.sh | sh`, or
  `irm https://vault.example.com/install.ps1 | iex` on Windows. The
  scripts install for the current user, without `sudo`, check the file's
  SHA-256, never install Node.js, ask before replacing a copy, and leave a
  Homebrew copy to Homebrew. It is **off by default**: installing this way
  trusts the installation, and whoever controls its host or its address, to
  run code on the installer's machine. `varlatch setup` asks on a new
  installation; `--serve-cli` and `--no-serve-cli` change it, and
  `varlatch doctor` reports it. It serves only an https address or
  `http://localhost`. `/v1/meta` lists the `cli.download` capability when
  it is on. See [Serving the CLI](docs/self-hosting/configuration.md#serving-the-cli).
- **The invitation page shows what to do next.** After someone creates
  their passkey from an invitation, the page shows how to install the CLI
  (the one-line install for their system when the installation serves it,
  the signed release otherwise), the `varlatch login` line for this
  installation, and `varlatch run`. The short-lived credential moved under
  "Sign in without a browser". The dashboard's project onboarding shows
  the install line too, and its `varlatch init` line now names the server.
- **`varlatch admin outbound check`** (and `varlatchd admin outbound check`
  in the container) lists every configured webhook, Coolify and Convex
  Connection and OIDC issuer with the policy's verdict, and suggests the
  `VARLATCH_OUTBOUND_ALLOW` value that would allow the refused ones.
  `--allow` tests a value without a restart. It makes DNS lookups only.
- **`varlatch doctor`** shows the allow list and the number of refused
  destinations as the advisory check "Outbound destinations".
- **Installation, Outbound** in the dashboard, for Installation Admins:
  the allow list as varlatchd read it, with the same warnings as doctor,
  every refused destination by Organization (kind, name, host and reason),
  and the line to add to `.env`. It is read-only: the allow list is set on
  the host. API: `GET /v1/installation/outbound` (capability
  `installation.outbound`).
- **Each Organization's Security page** lists the webhooks, Connections and
  OIDC issuers this installation refuses, with the reason and the first
  refusal recorded in the last 30 days, says how many destinations could
  not be checked because their names did not resolve, and says that
  private destinations are allowed by the host operator, not in Varlatch.
  `varlatch security report` shows the same list. Both need
  `organization.manage`. API:
  `GET /v1/organizations/{org}/security/refused-destinations` (capability
  `security.refused-destinations`). A webhook, Sync Target or Connection
  whose destination is refused now says so with the policy's wording,
  instead of showing a failure; a Connection says so even when no
  integration uses it or all are paused. Both pages check when asked,
  with DNS lookups only, and reuse a check for up to 30 seconds.

### Documentation

- **[Audit export](docs/reference/audit-export.md):** setting it up with
  AWS S3 and Backblaze B2 (Object Lock, a key that can only write and set
  retention), what the destination check does, watching the hourly
  heartbeat, what a coding agent may do with it, and its limits.
  `VARLATCH_AUDIT_EXPORT` is in
  [Configuration](docs/self-hosting/configuration.md#varlatch_audit_export).
- **Security controls in one place.** [Security
  controls](docs/reference/security-controls.md) now starts with all four
  controls at a glance, says what stays the same with every control off
  (the default, new installations included) and what exists regardless,
  and gives one procedure for turning a control on: trusted passkeys for
  every admin, `report` first, the counts, then `enforce`. Before
  enforcing `passkey-verification`, it shows how to check in report mode
  that everyone's sign-ins record user verification. New sections cover
  how the controls meet the incident freeze and what the audit log
  records when an approved request is refused by the final check. The
  [threat model](docs/THREAT-MODEL.md) states the off-by-default and
  report-mode guarantees with the tests that check them.
- **Getting started is split by reader.** It now sends you to a short
  page for where you are: [Join a team](docs/join-a-team.md) when you
  were invited, [Set up a project](docs/set-up-a-project.md), or
  [Run an installation](docs/run-an-installation.md). The rest moved to
  reference pages: [Install the CLI](docs/reference/install-the-cli.md),
  [Members and access](docs/reference/members.md),
  [Passkeys and sessions](docs/reference/passkeys-and-sessions.md),
  [CI and other machines](docs/reference/ci-and-machines.md) and
  [Removing Varlatch](docs/reference/uninstall.md). Links to the old
  sections on docs.varlatch.com, including those in earlier releases' CLI
  and dashboard, lead to the new places.
- **Installing the CLI by hand on Windows keeps your `PATH` as it was.** The
  steps in [Install the CLI](docs/reference/install-the-cli.md) wrote the
  user `PATH` back with its variables expanded and as a plain string
  (`REG_SZ`): an entry such as `%JAVA_HOME%\bin` stopped following
  `JAVA_HOME`, and variables in entries added later were no longer
  expanded. They now change it in the registry as it is stored. If you
  followed the earlier steps, open "Edit environment variables for your
  account" and restore the variables in the user `Path` entries.

### Upgrading

Database schema: migrations 43 to 52, forward only, one transaction each.

- 43 adds a database trigger that revokes a browser session's dashboard
  tokens when the session ends. Nothing to do.
- 44 adds the freeze history. Restoring a backup taken before a freeze
  brings the organization back unfrozen: freeze it again after the restore.
- 45 lets approvals cover Tailnet Requirement changes. Nothing changes
  until an admin enforces `requirement-protection`.
- 46, 47, 48 and 51 let approvals cover the admin-step-up operations for
  machine identities, Grants, roles, groups and teams, people, and deletion
  and export. Nothing changes until an admin enforces `admin-step-up`.
- 49 adds a counter to each organization that a security control change
  bumps (the organization's security epoch). Nothing reads it but the
  server's own transactions.
- 50 lets approvals cover the integration operations and stages GitHub App
  registrations (see Security). Registrations in progress at the upgrade
  get an id.
- 52 adds the audit export tables and lets approvals cover audit export
  changes. Nothing changes until an admin creates an export. Every
  varlatchd process runs an audit export loop; with no export it only
  looks, once a minute, for one. `VARLATCH_AUDIT_EXPORT=off` stops the
  audit export loop host-wide. It defaults to on, and with no export
  configured it sends nothing.

Every security control stays off, on existing and new installations, and
`enforce` is now offered for all four: a control that is off adds no
access restriction. What changes regardless is listed under Sign-in,
Security and Self-hosting above. One change can stop something that works
today, the outbound policy: varlatchd no longer connects to private,
loopback or link-local addresses on an Organization's behalf.

- A webhook receiver, Coolify, Convex or OIDC issuer on a private network
  needs an entry in `VARLATCH_OUTBOUND_ALLOW` in `.env`, then
  `docker compose up -d varlatchd`. Use the host name
  (`coolify.example.lan`), or the address as `/32`; add the port when it is
  not 443 for https or 80 for http (`convex.example.lan:3210`).
- Plain http webhooks need an entry too, also for public receivers, or a
  move to https.
- OIDC issuers whose discovery document or JWKS answers with a redirect
  stop working; bind the final URL instead when it is a valid issuer. A
  `jwks_uri` must use https.
- Run `varlatch admin outbound check` with the new release to see what is
  affected and the line to add. `varlatch upgrade` runs it before starting
  the new release and shows the result; it does not block the upgrade.
  Installations deployed by hand can run the new image's check against
  their database first: see
  [Outbound destinations after upgrading to 0.22.0](infra/compose/README.md#outbound-destinations-after-upgrading-to-0220).
- Nothing is lost while a destination is refused: webhooks keep their
  position, and Sync Targets keep waiting without being disabled. Once the
  destination is allowed and varlatchd restarts, everything is delivered.

`varlatch init` with no server to write (no `--server`, no
`VARLATCH_SERVER`, no default server) now exits 64 and writes nothing.
It used to write a `varlatch.toml` without a server, which every later
command rejected. Pass `--server`, or sign in first.

The new server features (`varlatch audit-export`, `org freeze`, `security
set ... enforce`, the refused destinations and `admin outbound check`)
need this release on the server: upgrade the server before the CLIs that
use them.

Backups: archives of 0.21.0 and earlier still restore into this release.
From 0.20.0 or earlier, read the 0.21.0 notes below as well.

## 0.21.0 (2026-11-11)

### Backups

- **A failed upload or remote check says why.** "Remote archive retrieval
  failed" and "Destination upload failed" now give the HTTP status and,
  when Varlatch recognizes it, the storage error code (for example
  `S3 error InvalidAccessKeyId, HTTP 403`) or the network error, with what
  to check: the key, its access to the bucket, the archive, or the host
  clock. Codes Varlatch does not recognize, the storage provider's message
  and the key are never shown.

### CLI

- **`varlatch scan --find-files` finds copies of secrets on disk.** It
  lists the files under a directory (the current one by default) whose
  names look like copies of secrets: `.env`, `.env.*` except
  `.env.example` and `.env.schema`, `*.pem` and `*.key`. For each it says
  whether Git ignores it, and it suggests `varlatch import` to move a
  dotenv file in. Discovery uses file names and metadata, without reading
  the contents of the files it lists, does not follow symbolic links,
  skips `.git` and `node_modules`, and needs no project, sign-in or
  server. The ignore check runs `git check-ignore --no-index`, which reads
  Git's configuration and ignore rules; a setup it does not support (an
  include in the configuration, a linked or hard-linked file Git would
  open, another object store) reports the state as unknown, and Git's own
  messages are never shown. Changing those files while the command runs is
  outside what it guarantees. It exits 1 when it finds a file and 2 when
  part of the tree was not searched. The secret scanning reference also
  shows how to check a shell history file for values with `varlatch scan
  <file>`. See [Finding copies of
  secrets](docs/reference/secret-scanning.md#finding-copies-of-secrets).

### Machine identities

- **See what a machine can reach.** Open a machine in Access, then
  Machines, or run `varlatch identity reach <id or name>` (`--json` for
  the whole document), to see its state (live, disabled, retired), its
  live credentials, and per project and environment the actions its
  grants allow, directly or through groups, roles and teams. Value reads
  covered by a tailnet requirement say so as a condition, such as
  `needs tailnet example.ts.net: tag:prod`: requirements are listed, not
  checked against any device, so a condition is never shown as a denial.
  A derived environment shows what its root's grants and requirements
  give it. For a broker it notes that agent runs use Capabilities, which
  are not its grants. The reach is computed when asked and never stored;
  it changes no access. It needs both `identity.read` and `policy.read`,
  since it shows grants and requirements, and refuses a person: for a
  member, see the exposure report. API: `GET
  /v1/organizations/{org}/identities/{identity}/reach`, capability
  `identity.reach`.
- **See which machine credentials may no longer be needed.** `varlatch
  security report` (`--json` for the whole document) lists the
  organization's machine credentials that were never used, have not been
  used for 30 days, or never expire, grouped by reason, each with its
  identity, when it was last used, its expiry and who issued it, and a
  count per reason. Revoked, expired and used-up credentials are not
  listed, nor are people's credentials or the short-lived credentials of
  OIDC sign-ins and agent-safe runs. A credential of a machine suspended
  by the organization's deletion is listed with that state. It only
  reports: nothing is revoked or retired, and it changes no access. It
  needs `identity.manage`, as `varlatch credential list` does. API: `GET
  /v1/organizations/{org}/security/credential-review`, capability
  `security.credential-review`.
- **The CLI warns when the credential in `VARLATCH_TOKEN` is about to
  expire.** Until now it warned only about the credential `varlatch login`
  stored, and said nothing for `VARLATCH_TOKEN`, where machine credentials
  issued with an expiry live, until requests started failing. Now every
  `/v1` response to a request authenticated by a machine credential that
  expires within 7 days, whatever its total lifetime, errors included,
  carries a `Varlatch-Credential-Expires` header with the expiry (ISO
  8601, UTC). Credentials renewed by design never get it: a person's
  dashboard sessions and CLI sign-ins, OIDC exchanges, and agent-safe
  runs. The CLI turns it into one warning on stderr per command, before
  `varlatch run` starts its command, and never writes it to stdout, so the
  output scripts parse, `varlatch env list` included, is unchanged. It
  does not warn inside an agent-safe run. In the dashboard, Access →
  Machines marks, by the same rule, a machine credential that expires
  within 7 days or has expired. Credentials without an expiry or expiring
  later behave exactly as before. The tailnet browser endpoint exposes the
  header to the pages it allows.

### Security controls

- **Optional security controls per organization, all off.** Four
  controls: `requirement-protection` (editing or revoking a tailnet
  requirement), `admin-step-up` (administrative changes),
  `passkey-verification` (people's access with a verified sign-in by a
  trusted passkey) and `credential-lifetime` (a default and a maximum
  lifetime for machine credentials). Each is `off`, `report` or `enforce`.
  They start off on new and upgraded installations alike, and a control
  that is off adds no access restriction. `report` refuses and changes
  nothing: it counts what the control would have done. `enforce` is not
  offered yet: the server refuses it with `CONTROL_MODE_UNAVAILABLE`.
  Organization admins manage them on the organization's Security page, or
  with `varlatch security controls` and `varlatch security set <control>
  <off|report> [--default-ttl <s> --max-ttl <s>]`. Reading needs
  `organization.read`; changing needs `organization.manage` and a
  person's sign-in, never a machine credential. Every change is recorded
  as `security_control.changed`. See [Security controls and
  approvals](docs/reference/security-controls.md). API: `GET
  /v1/organizations/{org}/security/controls` and `PATCH
  /v1/organizations/{org}/security/controls/{control}`, capability
  `security.controls`.
- **Report mode counts what each control would have done.** With a
  control at `report`, nothing is refused and nothing issued changes;
  instead Varlatch counts, per hour, each time the control would have
  acted: `requirement-protection` each tailnet requirement edit or
  revocation, `admin-step-up` each administrative change on its list
  (machine identities and credentials, grants, roles, groups, teams,
  admins, member removal, webhooks, connections, the GitHub App, project
  and organization deletion, `.env` export), `passkey-verification` each
  request by a person whose sign-in was not made with a trusted passkey
  that verified them (machine credentials never), including each
  organization in the dashboard's realtime token, and
  `credential-lifetime` each machine credential issued without a lifetime
  (would get the default) or with one above the maximum (would be
  refused). A change is counted only when it was saved and changed
  something, an access only when it was allowed and succeeded. Access
  counts are best-effort: made after the response, never slowing a
  request, and dropped when they cannot be made within about a second
  or the server stops or enters maintenance first. Counts are kept per control version,
  operation, person or machine, reason and hour, with fixed fields only:
  never a request body, URL, token, hash or value. About 10 minutes after
  each hour, one `security_control.would_block` audit event per counter
  summarizes it; counters are deleted 35 days after their summary. `GET
  /v1/organizations/{org}/security/control-report?days=30` returns the
  live current hour and the last 30 days per control, operation, reason
  and actor, for `organization.manage` (capability `security.report`).
  See [What report mode counts](docs/reference/security-controls.md#what-report-mode-counts).
- **Turning a control down needs your approval with a trusted passkey.**
  A change that moves a control towards off, makes a lifetime longer or
  clears the lifetimes, even alongside a tightening, is answered with
  `STEP_UP_REQUIRED` and an approval address. You open it in a browser
  where you are signed in, check the server's summary, and approve with a
  trusted passkey and its PIN, fingerprint or face. The approval covers
  that exact change, the version it expects and the sign-in that asked,
  is seen and approved only by you, is used once, and expires 2 minutes
  (dashboard) or 10 minutes (CLI) after it was asked for. Tightening needs
  none. The dashboard shows the approval in a dialog; the CLI prints the
  address and waits, then sends the change again with the
  `Varlatch-Approval` header. In assisted mode the CLI does not wait: it
  prints the address and the command to run again with `--approval <id>`,
  and exits 75, so a coding agent stops and you approve. New exit status
  130 when Ctrl-C stops the wait (the approval is cancelled). New error
  codes `STEP_UP_REQUIRED`, `APPROVAL_INVALID` and
  `CONTROL_MODE_UNAVAILABLE`; new routes under `/v1/me/approvals`.
- **Removing a trusted passkey** will need an approval while you belong to
  an organization with any control at `enforce`; until `enforce` is
  offered, removing passkeys works as before.
- **The Security page.** Each organization has a Security page next to
  Settings (`/o/<org>/security`) for deciding which controls to turn on.
  It shows each control's mode, what `report` counts and what `enforce`
  would change, the counts of the last 30 days per operation, reason and
  person or machine (the current hour live), and the mode switch, with
  the lifetimes for `credential-lifetime`; `enforce` is shown as coming in
  a later release. Below it: the admins' approval keys (how many trusted
  and unconfirmed passkeys each has, by name), the machine credentials to
  review together with service credentials that expire within 7 days or
  have expired (linking to Access, Machines), the number of tailnet
  requirements (linking to their editor), and a short checklist that
  links each item to its docs page. Each part shows when your access
  allows it (a grant works as well as the admin role), and the page never
  asks for what you cannot read; a member sees the controls and a note
  naming what the rest needs. Settings links to the page. `varlatch security status` (`--json`
  for one document) prints the same; a part you cannot read is named,
  not shown, and it exits 0. New API: `GET
  /v1/organizations/{org}/security/approval-keys` (per admin: trusted and
  unconfirmed passkeys with names and dates, never key material or ids;
  needs `organization.manage`; capability `security.approval-keys`) and
  `GET /v1/organizations/{org}/me/permissions` (your role and the
  organization-level actions you hold there, readable by every member;
  capability `organizations.permissions`). The
  credential review (`GET .../security/credential-review` and `varlatch
  security report`) gains `expiry`: the service credentials that expire
  within 7 days or have expired, by the rule of the
  `Varlatch-Credential-Expires` header; the text output of `security
  report` now starts with two lines, the use and expiry policy and the
  expiry warnings. See [The Security
  page](docs/reference/security-controls.md#the-security-page).
- **The host operator's way back.** `varlatch admin security reset --org
  <slug> (--control <name>... | --all)` (or `admin security reset` in the
  `varlatchd` container) sets controls back to off without anyone's
  passkey, closes their open approvals, and records
  `security_control.reset`. It never touches deletion, suspended
  identities, passkeys or grants.

### Passkeys

- **Each passkey is trusted or unconfirmed.** The account's Security page
  says which, and why. Passkeys created from a link (setting up the
  installation, an invitation, `varlatch admin reenroll`, `admin recover`)
  are trusted, and so is every passkey that exists when you upgrade. A
  passkey added in the dashboard while signed in starts unconfirmed: a
  stolen session could add one, so it does not count as yours until you
  confirm it. Signing in, approving a CLI sign-in, and adding and removing
  passkeys work as before, with any passkey. Only a trusted passkey can
  approve a change that needs your approval (see Security controls below).
  See [Your passkeys](docs/getting-started.md#your-passkeys).
- **Confirm a new passkey with a trusted one.** On the Security page,
  **Confirm with another passkey** asks for one of your trusted passkeys
  with its PIN, fingerprint or face, and then trusts the new one. The
  confirmation is tied to that passkey and to your browser session, works
  once, lasts 5 minutes, and is limited to 10 starts in 10 minutes. It is
  recorded in the audit log as "Passkey confirmed". A person with no trusted
  passkey gets one through a link from whoever runs the server. API: `GET
  /v1/me/passkeys`, `POST /v1/me/passkeys/{passkey}/confirmation/options`
  and `POST /v1/me/passkeys/{passkey}/confirmation`, capability
  `account.passkeys`.
- **Sign-ins record how you verified.** Each sign-in, and each CLI sign-in
  approved with a code, now records which passkey was used and whether it
  asked for your PIN, fingerprint or face. The CLI credential from the
  browser sign-in hands over keeps a link to the browser session it came
  from. Sessions and credentials from before the upgrade have no such
  record. This changes no access.
- **The dashboard removes passkeys through Varlatch.** `DELETE
  /v1/me/passkeys/{passkey}` removes one of your own passkeys, as Better
  Auth's `/auth/passkey/delete-passkey` did; that endpoint is turned off
  and answers 404. The dashboard still never removes your last passkey.
- **A passkey that is already registered is refused.** Registering a
  credential that the server already knows, for anyone, now fails with a
  400, as the WebAuthn standard asks, also when two registrations of it
  arrive at once. If an installation already has such duplicates, the
  upgrade keeps the oldest passkey of each credential and moves the later
  copies to a quarantine table, `passkey_quarantine`. A quarantined
  passkey can no longer sign in. When the passkey that was kept belongs to
  another person, the person whose passkey was quarantined loses it, and
  signing in with that authenticator signs in as the other person if it
  has the same public key. The migration job's output (with Compose,
  `docker compose logs varlatch-migrate`) lists every quarantined
  passkey with its person and says whose passkey was kept; the table also
  records it (`kept_passkey_id`). Whoever runs the server restores access
  with `varlatch admin reenroll --identity <identity id>`, which sends a
  link that enrolls a new trusted passkey. See [Passkeys that shared a
  credential](docs/operations/backup.md#passkeys-that-shared-a-credential-migration-39).
- **Security fix: a passkey's signature counter can no longer go back.**
  Each use of a passkey that counts its uses must show a higher count than
  the last, which lets the server notice and refuse a copied authenticator.
  Two sign-ins with the same passkey at the same moment could both pass, and
  the second to finish could store the lower count, which weakened that
  check. Now the one with the lower count fails as a sign-in with a stale
  count does, without a session, for browser sign-ins, CLI sign-in approvals
  and passkey confirmations alike. Passkeys that report no count (always 0,
  as most passkeys synced by Apple or Google do) work as before, also at the
  same moment. Migration 40 adds the database check.

### Upgrading

Database schema: migration 39 adds passkey provenance (every passkey that
exists at the upgrade is trusted), sign-in evidence for sessions, CLI
credentials and device sign-ins, `passkey_quarantine` and a unique index on
the passkey credential id. If two passkeys shared a credential id, the
oldest stays and the others move to `passkey_quarantine`; the migrate step
lists each one with the command that restores access (see
[Passkeys that shared a credential](docs/operations/backup.md#passkeys-that-shared-a-credential-migration-39)).
Migration 40 adds a trigger that keeps a passkey's signature counter from
going backwards. Migration 41 adds the security control and approval
tables, and migration 42 the report counters (nothing is counted while
every control is off). Every varlatchd process now runs a loop that writes
the hourly report summaries.

Every security control starts off, on existing and new installations, and
`enforce` is not available yet: a control that is off adds no access
restriction. What changes regardless:

- every passkey sign-in, device sign-in approval and CLI browser handoff
  records whether a PIN or biometric was used and which passkey signed in,
  and a CLI credential from the browser handoff now carries its browser
  session;
- the dashboard removes passkeys through a Varlatch route (Better Auth's
  own delete endpoint is turned off), and registering a passkey that is
  already registered is refused;
- responses to a machine credential of kind `service` in its last 7 days
  carry `Varlatch-Credential-Expires`, and the CLI warns about it on
  stderr; OIDC, agent-run and people's credentials never get it.

The new server features (`varlatch security`, `identity reach` and the
Security page) need this release on the server: upgrade the server before
the CLIs that use them. `varlatch scan --find-files` runs offline and works
with any server.

Backups: archives of 0.20.0 and earlier still restore into this release.
From 0.19.1 or earlier, read the 0.20.0 notes below as well.

## 0.20.0 (2026-10-30)

### Integrations

- **Pausing or revoking an integration stops a push that is already
  running.** Until now a pause only stopped new pushes: a push in progress
  kept writing, deleting and redeploying, and the audit log showed it after
  "Integration paused". Now the push sends no further requests and records
  nothing more once the pause or revocation commits. A request it had
  already sent can still reach the platform. Pausing a paused integration
  changes nothing, and pausing a disabled one is refused: resume or
  re-point it instead.
- **The dashboard shows when a push is running, and when a pause has
  taken hold.** Every push now has a deadline (240 seconds) after which it
  starts no further request; a push that reaches it stops and continues on
  the next pass, without counting as a failure. A repair larger than one
  push's budget (for example a large first sync to GitHub, which cannot
  read values back) now resumes where it stopped instead of starting over,
  and a value changed meanwhile is still pushed. An integration reads
  "Pushing" while a push can still send, and "Pausing" after a pause until
  the push in progress can start no other request. The pause button waits
  for that (up to 30 seconds). Revoking a Connection or removing a GitHub
  App now also stops a push in progress.
- **A redeploy that is owed is no longer lost.** When a push changes values
  on a Coolify destination with redeploy turned on, the redeploy is
  recorded as owed with those changes, and any later push sends it, even
  one with nothing to write, until Coolify accepts it. A push cut off
  after its writes, or a redeploy Coolify refused, is therefore tried
  again instead of leaving the running application on old values. After
  a crash at the wrong moment the application may be redeployed twice.
  Changing the destination or turning redeploy off cancels an owed
  redeploy.
- **Drift is named before it is put back.** When the periodic repair of a
  Convex or Coolify integration finds a value that differs from what
  Varlatch last wrote (changed or removed on the platform, or a deleted
  name the platform has again), it records `sync.drift_detected` before
  putting it back: destination and item names only, never a value. The
  integration card shows the last drift, the item's history and the
  audit log show the event, and audit webhooks can deliver it. It is
  usually a change made on the platform, but the event says what was
  observed, not who did it. Putting drift back counts as a change, so an
  integration with redeploy turned on redeploys. GitHub Actions cannot
  read values back, so its integrations report no drift. A Convex value
  that is not a string now reads as unknown instead of empty.

### Contracts

- **Rotation hints.** A Contract item can say how its credential is
  rotated, in a sentence or two: `rotationHint` in a JSON Contract, or
  `@rotationHint=...` in `.env.schema`. The dashboard shows it in the
  rotate dialog, the item panel and the Contract page, and the
  Contract editor of a project managed in the dashboard can edit it,
  along with the default rotation grace window. `varlatch values
  rotate` prints it on stderr before it asks for the new value, and again
  after. It never appears in generated types. A hint is one paragraph of
  1 to 1024 characters: tabs, line breaks, control characters and
  bidirectional formatting characters are refused rather than removed.
  Every Member can read the Contract, so a hint must never contain a
  secret.
- **`@rotationGrace=<seconds>` in `.env.schema`** sets an item's default
  rotation grace window, which until now only a JSON Contract could set.
  Each rotation decorator may appear once per item.

### Projects

- **A Project can be deleted.** Deleting one, which needs `project.manage`,
  tombstones it and every environment and erases every version of its
  values from the live database, those of environments deleted earlier
  included. It also revokes the Capabilities of its environments and its
  integrations (a push in progress stops, and the destination can be used
  by another integration), and removes Teams' links to it. Contract
  Revisions and the audit log stay. The slug can be used again, by a new
  Project that inherits no Grant of the old one. Not reached by the
  deletion: PostgreSQL's old row versions and write-ahead log for a while,
  backups taken before, values already pushed to platforms, and copies
  people made.
- **Writes check what they write into, inside their own transaction.**
  Every write that creates values or access now locks its Organization,
  Project and environment in a fixed order and checks that they still
  exist before it changes anything. A value can no longer land in an
  environment deleted a moment earlier, and a deletion waits for writes
  already under way.

### Organizations

- **An Organization can be deleted, after a waiting period.** An admin
  schedules the deletion to run 1 to 30 days later (7 by default); when the
  Organization has more than one admin, another admin must approve it, and
  any admin can cancel it until it runs. While it waits, the Organization
  is frozen: nothing can be changed (the refusal says from when the
  deletion may run), but people can still read and make a last copy.
  Integrations are paused, webhooks and machine identities suspended, and
  pending invitations revoked; cancelling brings back the webhooks and
  machine identities. When it runs, every membership ends (people keep
  their accounts), machine identities are retired, integrations,
  Connections and webhooks are revoked, the GitHub App's registration is
  removed (the App itself stays on GitHub), every value is erased and the
  Organization's key is destroyed, so nothing it protected can be read from
  the live database any more. The people who could read the audit log at
  that moment can still export it; an Installation Admin can see that the
  Organization existed and remove such a reader, but not add one or read the
  events. Not reached by the deletion: PostgreSQL's old row versions and
  write-ahead log for a while, backups taken before, values pushed to
  platforms, and copies people made.
- **The dashboard deletes Projects and Organizations.** A Project's menu
  has Delete project, confirmed by typing its slug. Settings has a Delete
  organization section: an admin chooses the waiting period and types the
  slug; while the request is open it shows who scheduled it, when it may
  run and whether it waits for approval, with Approve for another admin and
  Cancel for any admin. Every page of a frozen Organization shows a banner
  saying from when it may be deleted.

### Members

- **An Organization Admin can remove a person, and a member can leave.**
  Until now nothing removed a membership, so an admin could not take
  someone's access away. Removal ends the membership and, in the same
  step, revokes the person's direct Grants, removes them from every group
  and team, and revokes the invitations they issued that are still
  pending. Access now needs a live membership: a Grant or group link that
  still names a removed person gives them nothing, and they can be given
  none. Their sign-in and credentials keep working, but from their next
  request they reach nothing in the Organization. Removing someone needs
  the built-in admin role; a Grant such as `organization.manage` is not
  enough. The last admin cannot be removed, leave, or be made a member.
- **An admin can make a member an admin, and back.** Making an admin a
  member removes the built-in admin role only: Grants given to them
  directly or through groups stay.
- **Removal lists what to review.** It changes nothing that belongs to the
  Organization, and says what the person set up that may keep working
  without them: integrations and Connections they created or changed,
  webhooks, OIDC bindings, machine credentials whose token they were shown
  (with each one's state) and their personal environments. Removal also
  records, for a later report, what the person could reach at that moment
  and under which Tailnet Requirements.
- The identity listing keeps former members, without a role, and says when
  they left.
- **In the dashboard,** Access, then Members: an admin's menu for each
  person has Make admin, Make member, and Remove from organization, and
  your own row has Leave organization. The remove and leave dialog lists
  what to review before anything changes; the Make member dialog lists the
  Grants the person keeps, directly or through groups and teams, so you can
  revoke what should go. Former members are listed apart. A person who is
  removed while signed in loses the organization in their open dashboard
  at once: its cached data and revealed values are dropped and its pages
  closed.
- **What a person received, and what is still in use.** The exposure report
  of a current or former member separates three kinds of facts: what the
  audit log shows they received (each version of each value, the
  environments and ways they received it: revealed, delivered to a process
  such as `varlatch run`, read for an export, or written by them), what
  they could reach when they were removed (with the Tailnet Requirements it
  was conditional on), and what they set up. Each version says whether
  Varlatch still serves it, as the current version or a retiring one until
  its deadline, and shows the Contract's rotation hint. Replacing a value in
  Varlatch does not revoke the old credential at its provider, so an
  operator confirms that separately, version by version. Reading the report
  needs `audit.read`. The audit history recorded before this release is
  indexed in the background after the upgrade; until it is done, the
  report names the period it does not cover yet. In the dashboard, anyone
  who may read the audit log opens it from a person's menu, from Former
  members, or from an audit event about the person, as a checklist: Rotate for each version still served, Revoked at provider to
  record the confirmation, and Revoke for a machine credential that still
  works.

### CLI

- `varlatch member list [--json]` lists the people in the organization,
  former members included. `varlatch member remove <member> --confirm
  <member>` removes someone and prints what to review, `varlatch member
  leave --confirm <organization>` leaves, and `varlatch member role <member>
  admin|member` changes a role. A member is named by identity ID or by
  name. Removing and leaving always need `--confirm`; in assisted mode the
  refusal gives the human's command, as for `values delete`.
  `varlatch member exposure <member> [--json]` prints a current or former
  member's exposure report (with `--json`, one record per line); it is
  read-only and never shows a value.
- **`varlatch values list` shows rotations in progress.** With `--json`,
  each item has `rotating`: `true` while a dual-phase rotation keeps its
  previous value working. Without `--json`, the list is unchanged, and
  stderr names each item that is rotating, with the command that completes
  it in the environment where the rotation lives (the parent, for an
  inherited item). The command still never fetches a value.
- `varlatch project delete <slug> --confirm <slug>` deletes a Project and
  says what it erased and what deletion does not reach. `varlatch org
  delete <slug> --confirm <slug> [--after <days>]` schedules an
  Organization's deletion; `--approve <request-id>` and `--cancel
  <request-id>` approve or cancel it, and `varlatch org deletion <slug>
  [--json]` shows the open request. Both deletions need `--confirm` with
  the exact slug, checked before any request; in assisted mode the refusal
  gives the human's command, and approving needs `--confirm` too. After the
  deletion, `varlatch audit export --deleted-org <organization-id>` exports
  the deleted Organization's audit log for its readers.

### Fixes

- **The dashboard's `.env` download no longer writes values that tools
  would change or run.** It put values in double quotes without escaping
  `$` or backticks, and wrote a value containing `&` without quotes. So
  loading the file with a shell or a variable-expanding loader could expand
  `$NAME` or run part of a value. No single `.env` form is read the same
  way by every common loader: dotenv-expand and python-dotenv expand `$`
  even inside single quotes, dotenv-expand 1000 also runs `$(…)`, and
  dotenv before 15 reads a line break inside a value as the start of a new
  variable. Values are now unquoted or single-quoted. In that form, shells
  (sh, bash, zsh), dotenv, dotenv-expand, python-dotenv and Docker Compose
  read every written value exactly. A value containing `$`, a single quote,
  a line break, a backslash pair, a trailing backslash or a control
  character is left out of the file, with a comment in its place. The
  dialog names these values: plain values before the download, and secrets
  after it, since their values are only known once disclosed. Pasting a
  downloaded file into the dashboard, or `varlatch import`, reads the same
  values back.
- **Reading values no longer re-runs an environment's integrations.**
  Viewing values in the dashboard, a strict retrieval, a validation, and
  every other audited read or denied action naming an environment made
  each integration of the environment decrypt its values and record an
  audit event on the next pass, with nothing to push. Only configuration
  changes now do (#59).
- **Replacing a rejected credential resumes the integrations it stopped.**
  An integration stopped after its failure budget, because the platform
  refused the old credential, stayed stopped after the credential was
  replaced, and still asked for a new one: each had to be resumed by hand.
  Now the replacement resumes those and starts every integration the old
  credential failed afresh, recording `sync.target_resumed` with the
  replacement as its cause. Integrations stopped for another reason stay
  stopped (#57).

### Copies in env files

- **Every `.env` copy is called a copy.** The dashboard's `.env` download
  always says that the file is a copy outside Varlatch: rotating or deleting
  a value in Varlatch does not change it, and anyone with the file can use
  a credential in it until it is rotated at its provider. The paste import
  says the pasted text still exists where it came from, and once the
  pasted drafts are saved a short checklist follows. `varlatch import`
  says, after it stored values, that the file still holds copies (or, after
  `--delete-source`, that other copies may exist), with a checklist when
  Secrets were stored.
- **Reads for an export are recorded as such.** The download now reads
  plain values and discloses Secrets with the purpose `export`, so the
  audit log shows "read for export" instead of "revealed". It records a
  read, not a saved file. Older servers do not accept the purpose, and the
  dashboard then reads without one.

### API

- Sync Targets have `lastDrift` (`at`, `count`, the first 50 `names`,
  `eventId`), and `sync.push_result` gains `driftRepaired` and
  `driftFailed` when a run put drift back.
- The disclosure purpose `export` (capability `disclosure.purpose.export`),
  accepted by `POST …/disclosures` and, as `?purpose=export`, by the
  effective configuration's values read, which records it in
  `value.disclosed`.
- Sync Targets have `drained` (no run can start another request) and
  `runStartedAt`. `POST …/sync-targets/{target}/pause?wait=true` answers
  once the Target is drained, or after 30 seconds with `drained: false`;
  the pause takes effect either way. Capability `sync.pause-wait`.

- `DELETE /v1/organizations/{org}/members/{member}` removes a member, or
  leaves with `me`; `PATCH` with `{ "role": "admin" | "member" }` changes a
  role; `GET …/members/{member}/review` lists what to review before a
  removal. Capability `members.lifecycle`. The audit events are
  `membership.removed` and `membership.role_changed`. When concurrent
  changes keep getting in its way, a removal or role change gives up with
  `STATE_CHANGED` and `details.retryable: true`, having changed nothing.
- `GET`, `POST /v1/organizations/{org}/deletion` (with `afterDays`), and
  `POST …/deletion/{deletion}/approve` and `…/cancel` manage an
  Organization's deletion (capability `organizations.delete`); a write to a
  frozen Organization is refused with `ORGANIZATION_DELETING`, and a
  deleted Organization's key with `ORGANIZATION_DELETED`. Readers export a
  deleted Organization's audit log from
  `GET /v1/deleted-organizations/{organization}/audit-events`, or as NDJSON,
  oldest first, from `…/audit-events/export`; Installation
  Admins list deleted Organizations and remove readers under
  `/v1/installation/deleted-organizations`.
- `DELETE /v1/organizations/{org}/projects/{project}` deletes a Project
  and returns the counts (capability `projects.delete`); the audit event is
  `project.deleted`.
- `GET /v1/organizations/{org}/members/{member}/exposure` returns the
  exposure report, and `POST …/exposure/confirmations` with a `versionId`
  records a revocation at the provider (`exposure.revocation_confirmed`):
  it needs `config.value.write` where the value lives, or the built-in
  admin role once the value or its environment is deleted.
- Identities in an Organization's listing have `removedAt`, and `orgRole`
  is null for a former member.
- A Grant for a person who is not a live member of the Organization, or for
  a machine of another Organization, is refused with `RESOURCE_NOT_FOUND`.

### Documentation

- The host requirements state how long deleting an organization takes,
  measured at 100,000 and 1,000,000 value versions on a 2-CPU database, and
  what it does to other organizations meanwhile: no write failed and no
  lock wait was seen in sampling; some writes waited on the disk.
  `scripts/measure-org-deletion.mjs` measures your own hardware.

### Upgrading

Database schema: migration 32 adds `sync_runs`, one row per push in
progress, and the repair-cycle columns `sync_targets.repair_cycle_started_at`
and `sync_ledger.repaired_at`; migration 33 adds `sync_targets.redeploy_owed`
and `redeploy_paid`; migration 34 adds the `last_drift_*` columns; migration
35 adds `org_memberships.removed_at` and `version`,
`credentials.issued_by` (filled in for existing credentials from their
issuance audit events), the removal snapshot tables and
`member_integrations`; migration 36 adds the exposure index
(`member_exposure`), its backfill state and `exposure_confirmations`. After
the upgrade, varlatchd indexes the audit events recorded before it in the
background, in small batches that resume after a restart. Migration 37
adds `projects.deleted_at` (a Project's slug is now unique among live
Projects only) and `value_versions.erased_at`, with a version's payload and
key nullable once erased. Migration 38 adds `organization_deletions`, the
suspension markers on identities and webhooks,
`organizations.org_kek_destroyed_at` (the wrapped key becomes nullable) and
`audit_tombstone_readers`. Every varlatchd process now runs a loop that
completes due deletions.

An item with a rotation hint needs this release on both sides: older
servers refuse a Contract that uses `rotationHint`, and older CLIs refuse it
in `varlatch types`. Upgrade the server and every CLI that generates types
before adding a hint.

Backups: archives of 0.19.1 and earlier still restore into this release.
From 0.18.1 or 0.19.0, read the 0.19.0 and 0.19.1 notes below as well.

## 0.19.1 (2026-10-29)

### Documentation

- **Set up with a coding agent**
  ([docs/set-up-with-an-agent.md](docs/set-up-with-an-agent.md)): a page
  to hand to your coding agent. It installs the CLI of the release your
  installation runs, after checking its signature and checksum, starts the
  sign-in for you to approve with your passkey, connects the repository,
  moves `.env` files in after showing you their names, and checks each
  environment. Setting up the server stays with you.

### Fixes

- Dependency update for a published advisory: `@hono/node-server` 2.1.5
  (GHSA-rmxm-3fg6-px4f: `serveStatic` decoded the request path twice, so
  middleware on a static prefix could be skipped). Varlatch never uses
  `serveStatic`, so no installation was exposed; varlatchd and the MCP
  server's dependencies move to the fixed release. The Node.js adapter's
  2.x API is unchanged, and it needs Node.js 20 or later, which Varlatch
  already requires.

### Upgrading

Database schema: unchanged, migration 31. From 0.18.1, read the 0.19.0
notes below as well.

## 0.19.0 (2026-10-28)

### Self-hosting

- Update the pinned Convex backend to the official October 28 build
  (`cccbade43d6ca1e6023d085011d4b88887fc3224`), which includes Node.js
  24.22.1 and the CVE-2026-111497 Brotli decoder fix. The deployment job
  uses the same backend image for its key tool.

- **The dashboard shows when a newer release exists.** Installation
  settings has a **Release** tab, for Installation Admins: the version this
  installation runs, the latest release the host last found and when, its
  release notes, and the command to upgrade on the host (with `--repo` when
  the check used another repository). A newer release puts a dot on
  **Installation settings** in the organization menu and on **Version** in
  Settings. The dashboard does not upgrade anything, and neither varlatchd
  nor the browser contacts GitHub for it: `varlatch upgrade --check`, run
  without a version or `--release-dir`, now records what it found through
  the running varlatchd, and says whether it did. The reference backup
  timer runs the check after each successful backup, as a step that never
  fails the run (`RELEASE_CHECK=off` skips it). The tab says "No newer
  release as of" a date, never "up to date", and stops vouching for that
  after 14 days; a newer release stays shown until the installation runs
  it. See [Newer releases in the dashboard](infra/compose/README.md#newer-releases-in-the-dashboard).
- **`varlatch doctor` reports `release.latest`**, advisory and outside the
  upgrade gate, from the same record.
- **A release lookup gives up after 30 seconds.** `varlatch upgrade` and
  `varlatch self-update` waited on GitHub without a limit. They now name
  the cause when GitHub is unreachable or its rate limit is reached, and
  exit 69 when GitHub cannot be reached or answers 502, 503 or another
  server error, as for the Varlatch server; a server error exited 1
  before.

### CLI

- **The CLI warns when its Node.js lacks security fixes.** On a Node.js
  release older than 22.23.4, 24.22.1 or 26.12.1 in its line (the security
  releases of 21 October 2026, which fixed CVE-2026-111497 in Brotli
  decompression, among others), on a line that no longer receives security
  fixes, such as 20, 23 or 25, or on a prerelease, whose fixes its version
  cannot show, every command first prints one line on stderr. Its output
  and exit status do not change, and `varlatch agents hook` stays quiet.
  Update Node.js, or set `VARLATCH_NODE_CHECK=off` when your Node.js
  carries the fixes under an older version number. See
  [Node.js version](docs/getting-started.md#nodejs-version).

### API

- `GET /v1/installation/release` (Installation Admins, capability
  `installation.release`): the running version, the host's last successful
  check and last attempt, and `newer`, compared with the running version
  when asked.

### Fixes

- Dependency security updates: Better Auth and its passkey plugin 1.7.7,
  Zod 4.6.7, MCP SDK 1.32.2, and patched transitive body-parser, fast-uri,
  and qs versions. The documentation build also uses patched Zod and
  Undici versions. Both dependency audits now run in local `pnpm verify`,
  with the same moderate-severity threshold as CI.

- Dependency update for a published advisory: `ip-address` 10.7.4
  (GHSA-rxp7-6hxx-x8q5, quadratic-time matching of an IPv6 zone
  identifier), through the MCP server's dependencies and bundled in the
  CLI.

### Upgrading

Database schema: unchanged, migration 31. To see the Release tab filled in
before the next nightly backup, run `varlatch upgrade --check --dir
/YOUR/COMPOSE/DIRECTORY` once on the host after upgrading.

Before installing the new CLI, compare `node --version` on each machine
that runs it, the host included, with
[Node.js version](docs/getting-started.md#nodejs-version).

## 0.18.1 (2026-10-22)

### Integrations

- **Values Coolify resolves.** An application integration can list names
  whose values Coolify is to interpret, such as `{{team.GITHUB_TOKEN}}`
  (a team shared variable) or `$SOURCE_COMMIT`: **Names Coolify
  resolves** on the Destination step, **Let Coolify resolve it** on a held
  name, `platformExpands` in the API's destination, or
  `--platform-expands NAME` for `varlatch sync push`. Varlatch stores those
  as Coolify stores its own variables (neither literal nor multiline);
  every other value is still stored as text, and Varlatch never infers the
  choice from `$` or `{{`. In 0.18.0, such a value was refused, or (for
  `$`) rewritten as literal text at the next repair.
  See [Integrations](docs/reference/integrations.md#values-coolify-resolves).
- **A value that is not pushed no longer stops an integration.** In
  0.18.0 a value Coolify cannot carry counted as a failed push, and after
  ten the integration stopped, with every value. Now the push succeeds for
  the others, the card shows **Values held** with each name, its reason
  and its fix, and nothing retries until the value changes or the next
  periodic repair. A name Coolify sets itself on a service is held the
  same way instead of failing a wildcard integration. The details are in
  the integration's `lastNotes` (`held`, with `fix`), for applications
  too.

### Upgrading

Database schema: unchanged, migration 31. Check `SHA256SUMS` and its
signature as [Verifying a release](docs/operations/verify-release.md)
describes.

- From 0.18.0: download `varlatch-cli-0.18.1.cjs` from the `v0.18.1`
  release, check it against `SHA256SUMS`, and run
  `node varlatch-cli-0.18.1.cjs upgrade 0.18.1 --dir /YOUR/COMPOSE/DIRECTORY
  --bek-file /YOUR/BEK --kek-file /YOUR/ROOT-KEK`. Then replace the host
  CLI with `varlatch-cli-0.18.1.cjs`, or run `varlatch self-update`. An
  integration that 0.18.0 stopped because of a value it would not push:
  **Resume** it, and for a Coolify reference, list the name for Coolify to
  resolve first.
- From 0.17.4 or older: follow the 0.18.0 notes below with the 0.18.1 CLI
  and version. The upgrade applies migration 31, and there is no way back
  to 0.17 but restoring an archive taken before it. Before the first
  periodic repair writes your Coolify application variables again (within
  six hours), list the names whose values are meant for Coolify to resolve
  (`{{team.…}}`, `$SOURCE_COMMIT`): otherwise a `{{…}}` value is held and
  a `$` value is stored as literal text.

## 0.18.0 (2026-10-21)

### Integrations

- **Coolify services.** An integration can now push to a Coolify service
  (a one-click service or a Docker Compose stack), not only to an
  application: choose **Service** on the Destination step, or pass
  `--service <uuid>` to `varlatch sync push` and `varlatch sync check`. A
  service's variables reach every container of the service, its databases
  included, and the review says so. Names Coolify sets itself
  (`SERVICE_FQDN_*`, `SERVICE_URL_*`, `SERVICE_NAME_*`, `COOLIFY_*`) cannot
  be pushed to one, and its redeploy is a restart of the whole service,
  off by default. With Coolify's Read sensitive permission, Varlatch reads
  the service's compose file on every push and notes on the integration
  card where it overrides a pushed value; such notes never fail a push.
  Without it, a service value containing `$` is not pushed, since Varlatch
  cannot rule out that the compose file copies it where Docker Compose
  expands `$`.
  See [Integrations](docs/reference/integrations.md#services).
- **A removed name Coolify re-creates is deleted once.** When a service's
  compose file references a name, Coolify creates it again at its next
  start; Varlatch no longer deletes it again on every repair (nor restarts
  the service each time), and notes it instead.

### Changes for Coolify applications

- **Values are written literal and multiline**, so Coolify quotes them
  instead of expanding `$` or cutting them at ` #`. Existing variables are
  written again once, on the next periodic repair, to get these settings.
  A value Coolify cannot carry or would change (surrounding whitespace, a
  single quote, a trailing backslash, `{{environment.…}}`, unquoted JSON
  with `$`) is no longer pushed changed, nor accepted when Coolify already
  holds it: the integration reports it and keeps what Coolify has, and the
  other values still go. See [Values Coolify cannot carry](docs/reference/integrations.md#values-coolify-cannot-carry).
- **A value Coolify withholds is unreadable, not empty.** Without Read
  sensitive, Coolify lists variables without their values. Varlatch read
  those as empty strings; repair now rewrites them without redeploying,
  and `varlatch sync check` reports them as not compared
  (`platform-withheld`) without disclosing the Secret to compare.

### API

- Every Sync Target has `lastNotes`: the notes of its last run that
  inspected the destination (`shadowed`, `not-delivered`, `unknown-form`,
  `generated-once`, `kept-by-platform`, `usage-unchecked`), `null` where
  nothing was inspected. A Coolify service destination takes `serviceUuid`
  instead of `applicationUuid` (application destinations are unchanged),
  and destination listings include services.

### Upgrading

Database schema: migration 31 (a Sync Target's notes). It only adds a
column, empty for every existing Target. Check `SHA256SUMS` and its
signature as [Verifying a release](docs/operations/verify-release.md)
describes.

- From 0.17.0 to 0.17.4: download `varlatch-cli-0.18.0.cjs` from the
  `v0.18.0` release, check it against `SHA256SUMS`, and run
  `node varlatch-cli-0.18.0.cjs upgrade 0.18.0 --dir /YOUR/COMPOSE/DIRECTORY
  --bek-file /YOUR/BEK --kek-file /YOUR/ROOT-KEK`. The upgrade captures and
  verifies an archive while the installation keeps serving, applies
  migration 31, and completes only once the new release passes its health
  gate. Then replace the host CLI with `varlatch-cli-0.18.0.cjs`, or run
  `varlatch self-update`.
- From 0.16.0 or older: follow the 0.17.0 notes below with the 0.18.0 CLI
  and version. The upgrade also applies migration 31.
- Back up first: there is no way back to 0.17 but restoring an archive
  taken before the upgrade. 0.17 refuses a database with migration 31, and
  everything written after that archive is lost.
- Coolify application integrations: for each active integration, the first
  periodic repair after the upgrade (within six hours) writes every managed
  variable again, literal and multiline. The next deployment of each
  application then receives its values exactly as stored: a value that
  relied on Coolify expanding `$` (`$OTHER`, `${OTHER}`) arrives as
  written. Afterwards, check the integration cards: a value the new rules
  refuse is held, Coolify keeps what it had, and the card names it. Each
  attempt with a held value counts as a failed one, so after ten the
  integration stops: correct the value, then **Resume** the integration
  (correcting the value alone does not restart a stopped one).
- 0.18.0 restores everything 0.17.4 restores, and archives from 0.17.4.

## 0.17.4 (2026-10-21)

### Self-hosting

- **The Convex backend is pulled from its new registry path.** Convex
  moved its images from `ghcr.io/get-convex/` to `ghcr.io/convex/`, and the
  old path now refuses downloads, so a fresh 0.17.3 installation could not
  start its Convex backend. The compose files now name
  `ghcr.io/convex/convex-backend` with the same digest: the same image,
  byte for byte. An existing installation keeps running on its local copy;
  upgrading to this release lets it download the image again when it needs
  to.

### Dependencies

- `@modelcontextprotocol/sdk` 1.32.1, `hono` 4.13.13, and `vite` 7.3.7
  (8.3.4 for the documentation site), for newly published advisories. None reaches Varlatch as it uses these
  libraries: its MCP server speaks only over stdio, `varlatchd` does not
  serve static files through `hono`, and the `vite` issues are in a
  Windows-only development path.

### Documentation

- [The `.env.schema` contract file](docs/reference/env-schema.md) says
  where its format comes from: @env-spec, created by DMNO for Varlock.
  Varlatch reads the subset the page lists with its own parser and does not
  follow later changes to @env-spec.

## 0.17.3 (2026-10-13)

### Dashboard

- **The Tailnet tab names the node.** Installation settings, Tailnet shows
  the node under Observed, dated by the report's one "Last checked": its
  machine name, tailnet, tags, Tailscale addresses and StableID. With
  them, the access rule for the browser endpoint is filled in the way
  `varlatch setup` fills it: the node's tags, or its IPv4 address when it
  has none, on the configured endpoint's port. The tab says that a tag as
  the destination covers every node carrying that tag. The Coolify fixes
  for a renamed node or a node on another tailnet name the node's actual
  name and tailnet, and the endpoint lines name the node when it is on the
  configured tailnet. Without usable node details (an older server, or a
  failed read), the tab says so and keeps the placeholders.

- **Every network requirement can be edited in the dashboard.** Access,
  Advanced edits the whole requirement: what it applies to (a tier, or
  environments, where a root environment also covers those derived from
  it), the tailnet, and the devices (node IDs), tags and users a device
  may match. Requirements scoped to environments or naming devices or
  users, which the form could not edit before, are editable now, and every
  field the edit does not change is saved as it was. An edit is saved only
  after a review that shows the requirement before and after, names the
  tier or environments it applies to, and lists what may loosen and what
  tightens. Anything that may loosen (an added device, tag or user, a
  different tailnet, values no longer covered, a tier no longer covered as
  a whole, or environments you cannot see) needs the explicit "Loosen and
  save". When the requirement changes while you edit it, seen live or
  refused by the server, the review and its confirmation are discarded,
  nothing is saved, and you start over from the current version. Tags
  follow Tailscale's rule.
- **"Add this device" in the requirement editor.** With the tailnet
  browser endpoint, the editor can add the device this browser is on: it
  runs Connect and uses only an answer newer than the click, then adds the
  node ID Varlatch verified for it, and nothing else (no tag, no user). An
  answer that is older, failed, unrecognized or late adds nothing and says
  why. A device on another tailnet than the requirement's is not added:
  the editor offers to change the requirement's tailnet as a change of its
  own, which the review shows as one that may loosen. Adding a device is
  itself reviewed as loosening.
- **A suggested tailnet for a new requirement.** The editor fills in the
  tailnet of the device this browser is verified as, or else the one in
  the browser endpoint's address, and says which. It stays editable and
  stops following suggestions once you type in the field. Existing
  requirements are never changed by it.

### API

- `GET /v1/installation/listeners` (Installation Admins) reports
  `tailnet.observed.node`: the node as varlatchd last read it from the
  LocalAPI status (`name`, `dnsName`, `tailnet`, `tags`, `addresses`,
  `nodeId`). Each field is validated and omitted when absent or malformed;
  a list with any bad entry is omitted whole. A failed read clears it, and
  an older check never replaces newer details. It says nothing about who
  can reach the node. Protocol: `ObservedNode`.

### Upgrading

No database migration. Check `SHA256SUMS` and its signature as
[Verifying a release](docs/operations/verify-release.md) describes.

- From 0.17.2: download `varlatch-cli-0.17.3.cjs` from the `v0.17.3`
  release, check it against `SHA256SUMS`, and run
  `node varlatch-cli-0.17.3.cjs upgrade 0.17.3 --dir /YOUR/COMPOSE/DIRECTORY
  --bek-file /YOUR/BEK --kek-file /YOUR/ROOT-KEK`. Then replace the host CLI
  with `varlatch-cli-0.17.3.cjs`, or run `varlatch self-update`. Going back
  to 0.17.2 needs no restore: the database is the same.
- From 0.17.0 or 0.17.1: the same command; neither added a migration.
- From 0.16.0 or older: follow the 0.17.0 notes below with the 0.17.3 CLI
  and version. The upgrade applies migrations 28 to 30.
- No requirement changes on upgrade. The editor only changes one when
  someone saves an edit after its review.
- 0.17.3 restores everything 0.17.2 restores, and archives from 0.17.2.

## 0.17.2 (2026-10-13)

### Dashboard

- **Installation settings show the tailnet listeners.** A new Tailnet tab
  (`/installation/settings?tab=tailnet`, for Installation Admins) shows
  what `GET /v1/installation/listeners` reports: the configured tailnet,
  listener port and browser endpoint, then varlatchd's own checks
  (listeners, LocalAPI, node, endpoint certificate) as pass, fail or
  unknown with the reason, the certificate's expiry, and one "last
  checked" age for the whole report. A report older than 10 minutes is
  flagged, as the server's doctor flags it. The tab says these are
  server-side checks: whether a device reaches a listener depends on the
  tailnet policy, and only that device can tell, with Connect to tailnet.
  Without a tailnet listener it says so, and claims nothing about
  Tailscale elsewhere on the host. For `varlatch setup` or Coolify, chosen
  on the tab, it shows the commands or variables that add the Tailscale
  sidecar or turn on the browser endpoint, a fix for each failing check,
  and the access rule `varlatch setup` prints, with a placeholder for the
  node. Read-only: the dashboard still changes neither the deployment nor
  the tailnet policy. Backups are the page's other tab;
  `/installation/settings` still opens them. SDK:
  `getInstallationListeners()`.

### Upgrading

No database migration. Check `SHA256SUMS` and its signature as
[Verifying a release](docs/operations/verify-release.md) describes.

- From 0.17.1: download `varlatch-cli-0.17.2.cjs` from the `v0.17.2`
  release, check it against `SHA256SUMS`, and run
  `node varlatch-cli-0.17.2.cjs upgrade 0.17.2 --dir /YOUR/COMPOSE/DIRECTORY
  --bek-file /YOUR/BEK --kek-file /YOUR/ROOT-KEK`. Then replace the host CLI
  with `varlatch-cli-0.17.2.cjs`, or run `varlatch self-update`. Going back
  to 0.17.1 needs no restore: the database is the same.
- From 0.17.0: the same command. 0.17.1 added no migration either, and its
  Coolify fix comes with this release.
- From 0.16.0 or older: follow the 0.17.0 notes below with the 0.17.2 CLI
  and version. The upgrade applies migrations 28 to 30.
- 0.17.2 restores everything 0.17.1 restores, and archives from 0.17.1.

## 0.17.1 (2026-10-10)

### Fixes

- **Migrate runs on Coolify with the tailnet browser endpoint turned on.**
  Coolify hands every environment variable of an app to every service, so
  `varlatch-migrate` received `VARLATCH_TAILNET_HTTPS_PORT` without the
  tailnet listener settings only varlatchd gets, refused to run ("needs the
  tailnet listener"), and varlatchd, which waits for it, never started.
  Migrate no longer checks listener settings: it serves nothing. Plain
  Compose installations were not affected.

### Upgrading

No database migration. Check `SHA256SUMS` and its signature as
[Verifying a release](docs/operations/verify-release.md) describes.

- From 0.17.0: download `varlatch-cli-0.17.1.cjs` from the `v0.17.1`
  release, check it against `SHA256SUMS`, and run
  `node varlatch-cli-0.17.1.cjs upgrade 0.17.1 --dir /YOUR/COMPOSE/DIRECTORY
  --bek-file /YOUR/BEK --kek-file /YOUR/ROOT-KEK`. Then replace the host CLI
  with `varlatch-cli-0.17.1.cjs`, or run `varlatch self-update`. Going back
  to 0.17.0 needs no restore: the database is the same.
- From 0.16.0 or older: follow the 0.17.0 notes below with the 0.17.1 CLI
  and version. The upgrade applies migrations 28 to 30.
- On Coolify, turn on the tailnet browser endpoint only on 0.17.1 or later.
- 0.17.1 restores everything 0.17.0 restores, and archives from 0.17.0.

## 0.17.0 (2026-10-10)

### Machine identities

- **A credential can say whose it is.** `GET /v1/me` (capability
  `identity.whoami`) tells any authenticated caller, a person or a
  machine, which identity its credential belongs to (`id`, `name`,
  `kind`, and for a person the profile's `email`), that identity's
  organization (null for a person, who joins organizations as a member),
  the credential the request presented (`id`, `name`, `kind`,
  `expiresAt`; never the token, never the identity's other credentials),
  and the listener the request came in on. On the tailnet listeners it
  adds `tailnet`: the device WhoIs resolved the connection to, with its
  machine name (`nodeName`), or `recognized: false` and why, exactly as
  `GET /v1/tailnet/context` reports it. It needs no grant and describes
  the caller only. It is not a cross-origin route on the tailnet browser
  endpoint. Before, a machine could not find out: `/v1/me/profile` is for
  people, `/v1/me/credentials` lists credentials by name, and
  `/v1/organizations` lists memberships, which machines have none of. Now a
  program that shares its host's identity with others can, for instance,
  find the host's own environment from the identity's name. A successful
  call records no audit event, like the other `/v1/me` reads; a refused
  credential (revoked, expired, spent, or of a retired identity) gets 401
  and is recorded as `authentication.failed`, as everywhere. SDK:
  `whoami()`.
- CLI: `varlatch whoami [--server <url>] [--json]` prints the identity,
  organization, credential, listener, and device for the credential the
  CLI would use: `VARLATCH_TOKEN`, else the stored one. The server is
  `--server`, `VARLATCH_SERVER`, the repository's, or else the only one
  with a stored credential. Against an older server it says so and exits 1.
  `varlatch status --probe --json` adds each valid credential's `identity`
  and `organization` where the server can say; the human format of
  `status` does not change.
- MCP: `varlatch_whoami` adds `caller`, the same answer, or `null` with
  `callerUnavailable` saying why (an older server, a refused credential).
- **For programs that rely on it:** fall back to another way of finding
  the identity only when the server lacks `identity.whoami`. A refused
  credential, a server error, or an identity that is not the expected one
  (organization, naming convention) is an error to report: identities can
  be renamed. Each call is an authenticated request, so it spends a use of
  a use-limited credential; ask once per process and keep the answer.

### Tailnet

- **`varlatch setup --ingress tailnet` works on a fresh installation
  again.** Since 0.14.3, Compose requires `VARLATCH_PUBLIC_URL`, which the
  tailnet ingress learns only once its node has joined; setup stopped
  before the node could join ("required variable VARLATCH_PUBLIC_URL is
  missing a value"). The join now runs with a placeholder in its own
  commands' environment, never in `.env`. Existing installations were not
  affected.
- **Allowed reads say which network requirement let them through.** Audit
  events for value reads, disclosures, validation and strict retrievals
  (and a capability exercise's reference expansions) now carry
  `authorization`: the Grants that applied and, for each network
  requirement that applies, its outcome and what satisfied it (for
  example `"by": "node:nLAPTOP"`), as denials already do. Where no
  requirement applies, the list is empty.
- **The tailnet listener refuses two more kinds of device.** A device
  shared into the tailnet from elsewhere (WhoIs says who shared it) and the
  Varlatch node itself get no Tailnet Context any more, whatever their
  name, tags or user, so they cannot satisfy a network requirement.
  Before, a shared device was refused only when its name gave away another
  tailnet, and the node itself was treated like any other device. If one
  of your requirements names the Varlatch node, its tags, or (for an
  untagged node) the user who registered it, those matches stop working.
- **The audit log says which listener a request came in on, and from which
  device.** Events a request records for its own identity now carry
  `listener` (`ordinary` or `tailnet`) and, on the tailnet listener,
  `tailnet`: the device WhoIs resolved, or why there was none
  (`{"refused": ...}`: `resolver-unavailable`, `unrecognized`,
  `other-tailnet`, `shared`, `self`). Before, only strict retrievals and
  capability exercises recorded a listener, and nothing recorded the
  device.
- **varlatchd can serve a tailnet browser endpoint, off by default.** With
  `VARLATCH_TAILNET_HTTPS_PORT` (and `VARLATCH_TAILNET_MACHINE`, the
  node's machine name), varlatchd serves the tailnet listener over HTTPS
  on that port too, with the node's own Tailscale certificate, which it
  fetches from tailscaled and keeps in memory. A browser on an approved
  device can then read tailnet-protected values: the device is checked on
  each request's own connection, as on the plain tailnet listener, and the
  bearer as everywhere. Only exact origins may read cross-origin: the
  dashboard's HTTPS origin, plus any in `VARLATCH_TAILNET_BROWSER_ORIGINS`,
  and only for value reads, disclosures, validation and
  `GET /v1/tailnet/context`. Other origins and routes get 403 before
  authentication; requests without an `Origin` (the CLI) are unaffected.
  The dashboard does not use it yet, and `varlatch setup` does not
  configure it yet. Nothing changes until the port is set.
- **The dashboard reads tailnet-protected values from an approved device.**
  Where the installation serves a tailnet browser endpoint, the notice in
  place of Reveal offers "Connect to tailnet". Nothing goes to the endpoint
  before that; the first request checks this device, and the browser may
  ask to allow access to the local network. After that, in that tab only,
  protected environments' values, reveals and exports go to the endpoint,
  which checks the device on every request; navigation and everything else
  stay where they were. Once an environment is known to need the tailnet,
  its values are never asked for on the dashboard's own address. When the
  endpoint stops answering, a reveal is not sent again: the dashboard says
  so and checks the connection. The notice says what was configured, what
  Varlatch checked, and what this browser could reach.
- **The dashboard is served with a strict Content-Security-Policy**:
  scripts and styles from its own address only, nothing inline, no
  framing, and connections only to itself, the Convex address it uses
  and, when set, the tailnet browser endpoint (`VARLATCH_TAILNET_ENDPOINT`
  on the `varlatch-web` container). The container refuses to start when
  `CONVEX_URL` or `VARLATCH_TAILNET_ENDPOINT` holds anything but a plain
  URL.
- **`varlatch setup --tailnet-endpoint` turns the tailnet browser endpoint
  on** (`--no-tailnet-endpoint` turns it off). Setup writes the settings
  varlatchd, the dashboard and the Tailscale sidecar need (the sidecar lets
  varlatchd's user, uid 999, fetch the node's certificate and nothing
  else), requires HTTPS certificates for the tailnet, and prints a tailnet
  access rule for port 8688 to start from; it never edits the tailnet
  policy. With the public or external ingress it adds the Tailscale
  sidecar without changing the public address.
- `varlatch doctor` reports the tailnet listener and the browser endpoint
  as varlatchd last observed them (listening, certificate and its expiry,
  LocalAPI, node running on the pinned tailnet under the endpoint's name),
  whether the dashboard's security policy allows the endpoint, and fails
  when Tailscale Serve claims the endpoint's port. Whether a browser can
  reach the endpoint stays unknown: only a browser can tell.
- API: `GET /v1/installation/listeners` (Installation Admins): the tailnet
  listeners as configured and as varlatchd last observed them, with the
  time.
- varlatchd's image pins its user to uid 999 (it already was).
- On the tailnet listener, each recognized device now has its own request
  window. Before, every tailnet client shared one, since all of them
  arrive from the sidecar's 127.0.0.1.
- API: `GET /v1/tailnet/endpoint` (any authenticated caller: the browser
  endpoint's URL, or null), `GET /v1/tailnet/context` (on the browser
  endpoint only: the caller's verified device, or why there is none), and
  the capability `tailnet.browser-reads`, advertised when the endpoint is
  configured.

### Integrations

- Editing an integration while its connection's credential is replaced,
  or while the connection is revoked, no longer fails with an internal
  error. The two took their database locks in opposite orders and could
  deadlock; the edit now waits for the other change, and is refused as
  out of date when the connection was revoked meanwhile.
- Varlatch checks a platform credential before it saves anything: when a
  connection is created, when its credential is replaced (against every
  integration that uses it), and on the review step of a new integration,
  against the chosen destination. A failed check names the problem and the
  part to fix (a rejected or expired token, a missing permission, an
  unknown owner, repository, environment, application, or deployment, or a
  platform that cannot be reached), and the dialog can still save anyway.
  A check only reads, stores nothing, and is audited as `Access checked`.
- API: `POST /v1/organizations/{org}/platform-connections/check`, for a new
  credential or a connection's stored one, with an optional destination.
- New guide, [Integrations](docs/reference/integrations.md): the credential
  each platform needs, with its permissions, and where to find every
  field. The GitHub hint now says that environment secrets need the
  Environments permission, not Secrets.
- The Destination step lists what the connection's credential can see:
  GitHub repositories in its owner, or the applications of a Coolify
  token's team, by name. Picking one fills the field; typing still works
  for a destination the list leaves out or that does not exist yet, and
  Review still checks it. A listing only reads, keeps each application's
  uuid, name, and address only, and is audited as `Destinations listed`
  with a count, never names.
- API: `POST /v1/organizations/{org}/platform-connections/destinations`,
  for a new credential or a connection's stored one.
- GitHub token expiry: GitHub reports when a personal access token
  expires, and Varlatch records it on the connection whenever it uses the
  stored token (a push, a check, a listing). From two weeks ahead, the
  connection and every integration that uses it warn, with a way to
  replace the credential; an expired token says so. Creating a connection
  or replacing its credential with a token that expires within two weeks
  stops first, with Save anyway or Replace anyway. GitHub does not repeat
  the date on every answer, so a connection's known date stands in for its
  stored token. Replacing the credential clears the date until the new
  token is used. A token without
  an expiry, and other platforms, show no date.
- API: a connection carries `credentialExpiresAt` and
  `credentialExpirySeenAt` (null when unknown), and an access check
  `credentialExpiresAt` when GitHub reports it.
- Database migration 28 adds the connections' `credential_expires_at` and
  `credential_expiry_seen_at` columns, nullable and unknown for every
  existing connection until its token is next used. Backup archives of
  0.16.0 (migration 27) restore into this release.
- Database migration 29 prepares GitHub App connections: a `github_apps`
  table and a credential kind on connections (`token` or `github-app`).
  Every existing connection becomes `token` and works as before. Backup
  archives of 0.16.0 restore into this release.
- API: an Organization can register its GitHub App through GitHub's
  manifest flow (`POST /v1/organizations/{org}/github-app/registrations`,
  then `.../registrations/complete` with GitHub's code) and read it
  (`GET /v1/organizations/{org}/github-app`). Varlatch keeps the App only
  when GitHub created it on the intended account. When the person may not
  register Apps there, GitHub creates it on their own account instead;
  Varlatch then keeps nothing, and the answer says where to delete it on
  GitHub. The App's private key rests under the Organization KEK and is
  never returned. Database migration 30 holds registrations in progress
  (only a hash of each, for an hour).
- API: an Organization can instead import a GitHub App registered on
  GitHub, by its App id and private key
  (`POST /v1/organizations/{org}/github-app/import`). Varlatch verifies
  the pair with GitHub first, takes the App's details from GitHub, and
  needs the App to hold secrets and environments (write) and metadata
  (read). An App with more permissions is accepted, and the audit event
  names them; the stored key keeps all of them, even though the tokens
  Varlatch mints are narrowed to each use, so grant the App no more than
  it needs. `GET /v1/organizations/{org}/github-app/installations` lists
  where the App is installed. When GitHub refuses the App's signed
  request, the answer says whether the key was refused or this server's
  clock is too far off GitHub's.
- API: a GitHub Actions connection can now use the Organization's GitHub
  App instead of a personal access token:
  `POST /v1/organizations/{org}/platform-connections` with
  `{"credentialKind": "github-app", "installationId": ..., "name": ...}`.
  Varlatch stores no token for it. Each push, access check, and listing
  gets a one-hour token from the App, limited to what it needs: one
  repository with write access to its secrets (or environment secrets)
  for a push, read access for a destination check, and only repository
  metadata for checking the connection alone or listing its
  repositories, which are exactly the installation's. Such a connection
  never shows an expiry and has no credential to replace. Connections
  carry `credentialKind`, `githubAppId`, and `installationId`.
- API: the GitHub App's key can be rotated
  (`POST /v1/organizations/{org}/github-app/key`, with the new private
  key and the App's version). Varlatch checks the new key with GitHub
  first. The rotation re-authorizes every integration on the App's
  connections at once, including paused and disabled ones, so you need
  permission to send each one's values; otherwise nothing changes. Every
  integration then re-syncs with the new key, and you delete the old one
  on GitHub. `DELETE /v1/organizations/{org}/github-app` removes the App
  from Varlatch: its connections are revoked, their integrations are
  disabled and keep their destinations, and the stored key is deleted.
  The App itself stays on GitHub until you delete it there.
- The dashboard sets up GitHub through your own GitHub App. On
  Connections, register one (GitHub shows its form, then sends you back)
  or import one an owner registered, connect its installations, rotate
  its key, and remove it. If GitHub creates the App on your own account
  because you may not register Apps on the organization, Varlatch keeps
  nothing, says so, and links to where you delete it. A connection
  through the App shows no expiry, and fixing one rotates the App's key.
  The dashboard's Content-Security-Policy now lets forms post to
  github.com, for GitHub's App form.
- SDK: `getGitHubApp`, `startGitHubAppRegistration`,
  `completeGitHubAppRegistration`, `importGitHubApp`,
  `listGitHubAppInstallations`, `createAppConnection`,
  `rotateGitHubAppKey`, and `removeGitHubApp`.

### Dashboard

- **Network requirements show everything they enforce.** Access, Advanced
  names each requirement's environments by project and name (the ID when
  an environment is not visible to you), notes that a requirement on a
  root environment also covers the environments derived from it, and lists
  every device (Tailscale node ID), tag, and user it accepts. It also says
  how they combine: a device passes a requirement by matching any one of
  them, and every requirement that covers a value must pass. Before, a
  requirement for specific environments read "1 environments", and its
  devices and users were not shown.
- **Edit is off for requirements the form cannot represent.** The form
  edits a tier and its tags. Saved over a requirement for specific
  environments, or one that names devices or users, it replaced them with
  a tier and tags, which could let more devices read the values. Those
  requirements now say why Edit is unavailable; change them through the
  API.
- **Tailnet-only values are marked where they are used.** A network
  requirement keeps every value of the environments it covers, non-secret
  ones included, to verified devices on the tailnet, and the dashboard
  never connects through the tailnet. Those environments now carry a
  "Values: tailnet only" badge in their header and their values grid
  column. Instead of Reveal (one item, a column, Reveal all, the palette's
  `?reveal=1`, and export) they explain where the values can be read.
  Viewers who may see access policy get the requirements and a link to
  them; others get the general guidance. Before, the environment page
  showed "Values unavailable" with the server's error and recorded a denial
  in the audit log on every visit; now it shows the items and their states
  and asks for no values. Secrets revealed on a page before a requirement
  covers its environment stop showing, and can no longer be copied, as soon
  as the page learns of the requirement. A reveal still in flight then is
  discarded, and stays discarded if the requirement is removed before it
  lands. An export dialog already open drops the values it loaded and stops
  offering Download, and an export in flight writes no file. This tidies
  the screen only: plaintext the browser already received is not revoked.

### Audit

- **Allowed actions say when the Organization role let them through.** An
  allowed event's `authorization` now carries `role` (`admin` or
  `member`) when the actor's built-in Organization role allowed the
  action, next to the Grants that applied. Before, an admin's action
  recorded only an empty Grant list, as if nothing had allowed it; the
  dashboard's audit log now says "Allowed as organization admin." for
  it. Integrations record it too: creating or re-pointing an integration,
  replacing a connection's credential, and rotating the GitHub App's key
  record, for each Target, the role or Grants that passed its disclosure
  gate. Requirement outcomes are recorded as before.

### API

- Environments carry `tailnetRequired` (capability
  `environments.tailnet-required`): true when a network requirement covers
  the environment, so that reading its values needs the tailnet listener.
  It is worked out on each response with the same targeting authorization
  uses: a tier, the environment, or the root it derives from.
  `tailnetRequirementIds` lists the covering requirements, for callers
  with `policy.read`.


### Upgrading

Database schema: migrations 28 (the connections' credential expiry), 29
(GitHub Apps, and a credential kind on connections) and 30 (GitHub App
registrations in progress). All three only add: every existing connection
becomes a `token` connection and works as before. Check `SHA256SUMS` and
its signature as [Verifying a release](docs/operations/verify-release.md)
describes.

- From 0.16.0: download `varlatch-cli-0.17.0.cjs` from the `v0.17.0`
  release, check it against `SHA256SUMS`, and run
  `node varlatch-cli-0.17.0.cjs upgrade 0.17.0 --dir /YOUR/COMPOSE/DIRECTORY
  --bek-file /YOUR/BEK --kek-file /YOUR/ROOT-KEK`. The upgrade captures and
  verifies an archive while the installation keeps serving, applies
  migrations 28 to 30, and completes only once the new release passes its
  health gate. Then replace the host CLI with `varlatch-cli-0.17.0.cjs`, or
  run `varlatch self-update`.
- From 0.15.2 or older: follow the 0.16.0 notes below with the 0.17.0 CLI
  and version. The upgrade applies migrations 27 to 30.
- Back up first: there is no way back to 0.16.0 but restoring an archive
  taken before the upgrade. 0.16.0 refuses a database with migrations 28
  to 30, and everything written after that archive is lost.
- Before upgrading, check that no network requirement names the Varlatch
  node, its tags, or (for an untagged node) the user who registered it:
  the node itself no longer satisfies a requirement, and neither does a
  device shared into the tailnet from elsewhere (see Tailnet).
- The dashboard is served with a strict Content-Security-Policy. Its
  container refuses to start when `CONVEX_URL` (from `CONVEX_CLOUD_ORIGIN`)
  is not a plain http(s) URL, and anything you added to the dashboard that
  loads from another origin is blocked.
- Registering a GitHub App needs the installation's public URL
  (`VARLATCH_PUBLIC_URL`) over HTTPS.
- Programs that ask `GET /v1/me` who they are should follow the rules
  under Machine identities: fall back only when the server lacks
  `identity.whoami`.
- 0.17.0 restores everything 0.16.0 restores, and archives from 0.16.0.

## 0.16.0 (2026-10-08)

### Machine identities

- Issue another credential for an existing service, workload, or broker
  identity. Several programs on one host can share the identity and its
  grants, each with its own credential, listed under its name and revoked
  on its own. It is also how a reactivated identity gets a working
  credential again, and the first step of replacing one: issue the new
  credential, move the program to it, then revoke the old one. `ci` and
  `agent` identities, which never hold a stored credential, and retired
  identities get none.
- CLI: `varlatch credential issue <identity-id> --name <name> [--ttl <s>]
  [--max-uses <n>] --out <file> [--json]`. The token is written only to
  `--out`, a new file created with mode 0600 in a directory that exists;
  an existing file is refused. The token never appears in the output or in
  an error, so the command works in assisted mode too. Against an older
  server it says so and issues nothing.
- Dashboard: a machine's Credentials panel, on the Machines tab, has an
  Issue credential action with a name and an optional lifetime. The token
  is shown once, with a copy button.

### Audit

- **The audit log says which credential and client acted.** Every event an
  authenticated request records for its own identity now names the
  credential that made the request (`credentialId`, before only on
  denials) and the request's client (`client`, new), a short summary of
  its User-Agent: `Firefox on Linux` for the dashboard, `varlatch CLI
  0.16.0 on Linux` for the CLI, `varlatch CLI 0.16.0 on Linux, assisted`
  when a coding agent drives the CLI in
  [assisted mode](docs/reference/assisted-mode.md), and `varlatch MCP
  0.16.0 on Linux` for [`varlatch mcp`](docs/reference/mcp.md). So the log
  tells a person's dashboard from their CLI, a coding agent from the
  human, and one machine from another sharing an identity. The client is
  what the caller says, never verified, and no authorization depends on it.
  A label holds only fixed words and a release version, never free text
  from the header. Events with no authenticated request (failed sign-ins,
  sync delivery, webhooks, operator commands) and events from before the
  upgrade have neither. On `credential.issued`, `credential.revoked`, and
  `authentication.device_collected`, `credentialId` keeps naming the
  credential the event is about.
- The dashboard's audit log shows how the actor connected next to their
  name (the client, else the credential's name), and an event's details
  show its credential (name, kind, and ID) and client. The actor filter
  groups people, agents, CI, and machines, marks retired identities, and
  offers **Varlatch** for Varlatch's own events.
- The `credential.issued` events of a machine identity's credentials now
  appear in the organization's audit log: the credential issued when the
  identity is created, the agent-run credentials a Broker mints, and the
  credentials of an OIDC exchange. Before, they were recorded without an
  organization, and no audit listing showed them.

### CLI

- Every request the CLI makes now sends `varlatch-cli/<version>
  (<platform>; <arch>)` as its User-Agent, with a third token, `assisted`,
  in assisted mode; before, only `varlatch login` sent one. `varlatch mcp`
  sends `varlatch-mcp/<version> (<platform>; <arch>)`.

### API

- Audit events carry `client`, and `credentialId` on every event its
  request's identity records (capability `audit.attribution`). Both are
  additive: `schemaVersion` stays 1, and the listing, the NDJSON export,
  and webhook deliveries carry them.
- The audit listing returns `credentials`, the credentials its page's
  events name, by ID: `name`, `kind`, and `client` for each, never token
  material. It belongs to the listing only, not to the event: the export
  and webhooks do not carry it. Merge it across pages. SDK:
  `listAuditEvents()` returns it (`AuditEventPage`).
- The audit listing and export take the filter `actor=varlatch`: only
  Varlatch's own events, those without an actor identity, except
  `authentication.*` events, whose missing actor is an unknown caller.
  With `actorIdentityId` it is refused with `VALIDATION_FAILED`. SDK: the
  `actor` filter.
- Database migration 27 adds the audit events' `client` column, nullable.
  The runtime role keeps INSERT and SELECT only on the audit table.
- `POST /v1/organizations/{org}/identities/{identity}/credentials` has a
  second path (capability `identity.credentials.issue`). A caller with
  `identity.manage` sends `{"name": ..., "ttlSeconds": ..., "maxUses":
  ...}`, the last two optional with the limits identity creation takes,
  and gets `{id, kind: "service", name, token, expiresAt, maxUses}` once,
  with `Cache-Control: no-store`. Without `ttlSeconds` the credential does
  not expire, as at creation. Human, `ci`, `agent`, retired, and other
  organizations' identities are not found. A Broker's request takes the
  agent-run path exactly as before; a caller without `identity.manage` now
  gets `PERMISSION_DENIED` there instead of `RESOURCE_NOT_FOUND`, as on the
  revocation route. The audit event `credential.issued` records the actor,
  the identity, and the credential's id, kind, name, expiry, and use
  budget, in the organization's audit log. SDK:
  `issueMachineCredential()`. In the OpenAPI document the operation is now
  `issueIdentityCredential`.

### Upgrading

Database schema: migration 27 (the audit events' client). Earlier events
keep no client, and `credentialId` only where they had one. Check
`SHA256SUMS` and its signature as
[Verifying a release](docs/operations/verify-release.md) describes.

- From 0.15.2, 0.15.1, or 0.15.0: download `varlatch-cli-0.16.0.cjs` from
  the `v0.16.0` release, check it against `SHA256SUMS`, and run
  `node varlatch-cli-0.16.0.cjs upgrade 0.16.0 --dir /YOUR/COMPOSE/DIRECTORY
  --bek-file /YOUR/BEK --kek-file /YOUR/ROOT-KEK`. The upgrade captures and
  verifies an archive while the installation keeps serving, applies
  migration 27, and completes only once the new release passes its health
  gate. Then replace the host CLI with `varlatch-cli-0.16.0.cjs`, or run
  `varlatch self-update`.
- From 0.14.3 or older: follow the 0.15.0 notes below with the 0.16.0 CLI
  and version. The upgrade applies migrations 26 and 27.
- Update the CLI with `varlatch self-update` wherever coding agents run it:
  older CLIs send no User-Agent outside `varlatch login`, so their events
  carry the credential but no client. `varlatch credential issue` needs
  the 0.16.0 CLI and server.
- 0.16.0 restores everything 0.15.2 restores, and archives from 0.15.2.

## 0.15.2 (2026-10-08)

### Sign-in

- On Windows, `varlatch login` opens the sign-in page in the default
  browser; before, it only printed the address. It starts Windows' URL
  handler directly, never through a shell.
- With `VARLATCH_NO_BROWSER` set to anything but an empty value or `0`,
  `varlatch login` opens no browser and only prints the address, for an app
  that drives the sign-in and opens the address itself. The two lines it
  prints the address in do not change:
  [Browser sign-in from an app](docs/reference/scripting.md#browser-sign-in-from-an-app).
  An older CLI ignores the variable.

### Documentation

- [Getting started](docs/getting-started.md#on-windows) shows how to
  install the CLI on Windows: check it against `SHA256SUMS` with
  `Get-FileHash`, install it as
  `%LOCALAPPDATA%\Programs\Varlatch\varlatch.cjs` with a `varlatch.cmd`
  next to it, and add that directory to your `PATH`. `varlatch self-update`
  then replaces it without administrator rights.

### Fixes

- An agent-safe run removes an inherited `NO_PROXY` or `no_proxy` entry
  that exempts every host (`*`, `*` with a port, or a `/0` address range
  such as `0.0.0.0/0`) and names it. Node 26.11 honours `*` anywhere in the
  list, so the Broker's address the run appends no longer disabled an
  inherited `*` for it: a Node Agent's requests went around the Broker,
  unblocked even with `--agent-network strict`. Other inherited entries
  still bypass the Broker, as
  [Agent-safe runs](docs/reference/agent-safe-runs.md) states.
- On Windows, `varlatch self-update` no longer suggests `sudo` when it
  cannot replace the CLI. It suggests rerunning the command it shows from a
  terminal run as administrator, or installing the CLI in a directory you
  own, and closing any program that has the file open.

### Releases

- Image signatures are published in their own package,
  `ghcr.io/varlatch/varlatch-signatures`, instead of beside each image.
  GitHub showed the newest signature as an image's latest version, with a
  pull command for the signature instead of the image. To verify images,
  set `COSIGN_REPOSITORY` as
  [Verifying a release](docs/operations/verify-release.md) shows. 0.15.1's
  signatures are in both places.

### Upgrading

No database migration: 0.15.2 runs on 0.15.1's schema (migration 26). Check
`SHA256SUMS` and its signature as
[Verifying a release](docs/operations/verify-release.md) describes.

- From 0.15.1 or 0.15.0: download `varlatch-cli-0.15.2.cjs` from the
  `v0.15.2` release, check it against `SHA256SUMS`, and run
  `node varlatch-cli-0.15.2.cjs upgrade 0.15.2 --dir /YOUR/COMPOSE/DIRECTORY
  --bek-file /YOUR/BEK --kek-file /YOUR/ROOT-KEK`. Then replace the host CLI
  with `varlatch-cli-0.15.2.cjs`, or run `varlatch self-update`.
- From 0.14.3 or older: follow the 0.15.0 notes below with the 0.15.2 CLI
  and version. The upgrade applies migration 26.
- Update the CLI wherever agent-safe runs start, with
  `varlatch self-update`: the fix for an inherited `*` in `NO_PROXY` (see
  Fixes) is in the CLI, not the server.
- 0.15.2 restores everything 0.15.1 restores, and archives from 0.15.1.

## 0.15.1 (2026-10-07)

### Documentation

- The README states that Varlatch comes without warranty and that the
  licenses' warranty and liability sections are the binding terms, and
  shows the dashboard, an agent-safe run, and the architecture.
- [Verifying a release](docs/operations/verify-release.md) says which
  releases are signed by version instead of by their notes: 0.15.0 and
  earlier were published while the repository was private and are not
  signed, and every later release is. The install steps no longer describe
  downloading from a private repository, and the documentation site links
  to varlatch.com.

### Fixes

- `varlatch move` no longer stops when only recording its archive's
  verification in the backup status fails. It verifies the archive again
  without recording, goes on when that passes, and says so (#1). A
  damaged archive still stops the move before anything changes.
- `varlatch move` and `varlatch setup` stop with a clear error when
  `varlatch-move.json` is damaged, instead of a raw JSON error. The move
  guide says how to find where the move stopped.

### Upgrading

No database migration: 0.15.1 runs on 0.15.0's schema (migration 26).
0.15.1 is the first signed release: check `SHA256SUMS` and its signature as
[Verifying a release](docs/operations/verify-release.md) describes.

- From 0.15.0: download `varlatch-cli-0.15.1.cjs` from the `v0.15.1`
  release, check it against `SHA256SUMS`, and run
  `node varlatch-cli-0.15.1.cjs upgrade 0.15.1 --dir /YOUR/COMPOSE/DIRECTORY
  --bek-file /YOUR/BEK --kek-file /YOUR/ROOT-KEK`. Then replace the host CLI
  with `varlatch-cli-0.15.1.cjs`, or run `varlatch self-update`.
- From 0.14.3 or older: follow the 0.15.0 notes below with the 0.15.1 CLI
  and version. The upgrade applies migration 26.
- 0.15.1 restores everything 0.15.0 restores, and archives from 0.15.0.

## 0.15.0 (2026-10-07)

### Documentation

- [Evaluated coding agents](docs/reference/coding-agents.md#evaluated-coding-agents)
  now describes the evaluation of 0.14.3: Claude Code 2.1.278 with
  `claude-sonnet-5-5` and Codex CLI 0.160.1 passed all 40 cases of ten
  tasks, including the short Secret a command does not need.

### Fixes

- A `varlatch run` inside an agent-safe run reads at most 64 KiB when it
  asks the Broker how many tunnels it refused. It takes the Broker's
  address from the Agent's environment, so whatever answered there could
  otherwise stream an endless body into its memory. Past the limit, it
  prints no note, as for any other unusable answer.

### Self-hosting

- **`varlatch move` gives an installation another public URL** (#103),
  for a new domain or to go from a tailnet address to a public one.
  Passkeys belong to the address, so a move is a re-enrollment event. The
  command shows what the move affects and asks first. It takes and
  verifies an archive (the way back), then moves the installation to the
  new address and gives Convex the new token issuer. It removes the old
  address's passkeys, ends every browser session, and prints one
  single-use link per person to enroll a new passkey on the same identity.
  CLI, agent, and machine credentials, OIDC bindings, Sync Targets, and
  webhooks keep working; only their configured server address changes. A
  move that stops resumes with another `varlatch move`, and `varlatch move
  --abandon` gives one up. The server records each move's address and
  never removes passkeys twice. See
  [Moving an installation to another address](docs/operations/move-installation.md).
- **`varlatch admin reenroll`** issues those links at any time, for
  everyone (`--all`) or for named people (`--identity`), for example for
  someone who lost their passkey. A new link for a person revokes the
  unused one before it. Links expire after 24 hours by default (at most a
  week).
- `varlatch setup` refuses a `publicUrl` edited into
  `varlatch-install.json`: rerunning setup with it skipped everything a
  move needs.
- The sign-in and Security pages no longer send people to an
  organization admin for a recovery link: only whoever runs the server can
  issue one.

### Upgrading

Database schema: migration 26 (re-enrollment grants, and the address an
installation last moved to).

- From 0.14.3, 0.14.2, 0.14.1, 0.14.0, 0.13.0, 0.12.0, or 0.11.0: download
  `varlatch-cli-0.15.0.cjs` from the `v0.15.0` release, check it against
  `SHA256SUMS`, and run `node varlatch-cli-0.15.0.cjs upgrade 0.15.0
  --dir /YOUR/COMPOSE/DIRECTORY --bek-file /YOUR/BEK
  --kek-file /YOUR/ROOT-KEK`. The upgrade captures and verifies an archive
  while the installation keeps serving, applies migration 26, and
  completes only once the new release passes its health gate. Then replace
  the host CLI with `varlatch-cli-0.15.0.cjs`, or run `varlatch
  self-update`.
- From 0.14.2 or older, the 0.14.3 notes below apply too: `.env` must set
  `VARLATCH_PUBLIC_URL`. From 0.13.0 or older, the upgrade also applies
  migrations 23 to 25, and the 0.14.0 notes below apply.
- From 0.10.1 or older: follow the 0.11.0 instructions below with the
  0.15.0 CLI and version.
- 0.15.0 restores everything 0.14.3 restores, and archives from 0.14.3.

## 0.14.3 (2026-10-06)

### Coding agents

- **A refused tunnel no longer looks like a network failure.** Inside an
  agent-safe run, curl, `fetch`, and most SDKs open a `CONNECT` tunnel,
  which the Broker refuses for an allowed destination. curl prints only
  `CONNECT tunnel failed, response 502`, and agents read that as the API
  being down. Now a `varlatch run -- <command>` inside the run ends, after
  such a refusal, with a note that names the destination and the
  `varlatch request` command to send instead. The refusal's status line
  reads `502 Tunnel refused by Varlatch, use varlatch request`, which
  `curl -v` and Python's errors show. The run's own output names
  each refused destination and counts the refusals. The skill says what
  curl's error means. Tunnels stay refused, and no value is shown.

### Licensing

- Settings → Server has a **Source code** row that links to the source of
  the release the server runs and names the licenses of its parts. If you
  run a modified Varlatch for other people, the AGPL asks you to offer them
  your modified source: point `SOURCE_REPOSITORY` in
  `apps/web/src/lib/source.ts` at it.
- The release images (`varlatchd`, `varlatch-web`, and
  `varlatch-convex-deploy`) carry the OCI labels
  `org.opencontainers.image.licenses` (`AGPL-3.0-or-later AND Apache-2.0`)
  and `org.opencontainers.image.source`. Their third-party contents stay
  listed in `THIRD-PARTY-NOTICES.md` inside each image.

### Documentation

- [Getting started](docs/getting-started.md) is new: one page from nothing
  to `varlatch run`, covering getting the CLI on any machine, running an
  installation with `varlatch setup`, setting up a project, inviting your
  team, and connecting CI. The deployment guide no longer says it runs the
  Secret Plane only.
- The documentation is now a website, docs.varlatch.com, built from the
  same files: this repository's `docs/`, the deployment guide, the
  vocabulary, and this changelog, with search. `apps/docs` builds it, and
  the build fails on a link to a page or heading that does not exist.
- [Host requirements](docs/self-hosting/requirements.md) and the
  [configuration reference](docs/self-hosting/configuration.md) are new.
  The first lists what a host needs, with the memory, processor, and disk
  an installation was measured to use; the second, every setting of an
  installation, what reads it, its default, and whether `varlatch setup`
  writes it.
- Self-hosting instructions that did not work as written are corrected:
  - The manual upgrade's health check now uses the dashboard's port,
    `127.0.0.1:8787/readyz`. Installations set up with `varlatch setup`
    publish no fixed varlatchd port, so `localhost:8686` failed there.
  - The Coolify guide gave the Root KEK mode 0600, which varlatchd's own
    user cannot read, so varlatchd did not start. Like `varlatch setup`, it
    now uses mode 0644 inside a mode-0700 directory. The installation by
    hand does the same, and creates `backups/` before Docker creates it as
    root, which made `backup create` fail.
  - A changed `CONVEX_CLOUD_ORIGIN` takes `docker compose up -d` (on
    Coolify, a redeploy), not a restart, which keeps the old value.
    `varlatch doctor`'s remedy now says so.
  - `.env.example` lists every variable the Compose files read, and no
    longer suggests routing a domain at varlatchd's port or publishing the
    ports on a LAN, where passkeys cannot work without HTTPS.

### Fixes

- The Application Plane database no longer stores a new version of every
  dashboard read model (Mirror) each minute. varlatchd republishes every
  Mirror once a minute, and Convex stored each republish as a new document
  version even when nothing had changed, keeping superseded versions for at
  least its 14-day retention window: 3.3 GiB after 14 days on a small
  installation. An unchanged Mirror is now left as it is, which also stops
  waking every open dashboard each minute. This change does not remove the
  versions already stored.
- Dependency update for a published advisory: `@modelcontextprotocol/sdk`
  1.31.0 (GHSA-6qxp-vccf-f47h, in the SDK's OAuth client, which could send
  credentials to an authorization server the MCP server chose). Varlatch's
  MCP server, bundled in the CLI, does not use that client.

### Self-hosting

- **`varlatch setup` checks Docker Compose before it changes anything.** It
  needs Compose 2.24 or newer with every ingress (the Tailscale overlay uses
  `!reset`, which Compose 2.24 introduced), and stops with the version it
  found and the one it needs when Compose is missing, older, or reports no
  version it can read. Before, an older Compose failed halfway through
  setup, inside a Docker command. `varlatch doctor` reports the version as
  the advisory check `compose.version`; it never blocks the upgrade gate.
- **A `docker-compose.override.yml` now applies with the public and tailnet
  ingress.** Compose reads that file by itself only while `COMPOSE_FILE` is
  not set, and setup sets `COMPOSE_FILE` for those two, so the override file
  the deployment guide recommends was silently ignored there. Setup now
  lists it last in `COMPOSE_FILE` when it exists, and only then, since
  Compose refuses a listed file that is missing; `varlatch adopt` does the
  same when it hands `.env` to setup. After you create or delete the file,
  run `varlatch setup` again. `varlatch doctor` warns, as the advisory check
  `compose.override`, when the file exists and `COMPOSE_FILE` leaves it out.
  If such an installation already has the file, its settings never applied:
  check that they are still what you want, then run `varlatch setup` again.
  See the [deployment guide](infra/compose/README.md).
- **Compose refuses to start without `VARLATCH_PUBLIC_URL`.** Without it,
  varlatchd, `convex-deploy`, and `varlatchd admin mirror-sync` each fell
  back to a different token issuer. Convex then rejected varlatchd's tokens:
  the stack started, but the dashboard never updated and `varlatch doctor`
  reported `mirror.catch-up` as rejected. Every Compose file now requires
  the variable, and the three use the same issuer. `varlatch setup` always
  writes it, so installations made with setup are not affected. If you
  wrote `.env` by hand without it, `varlatch upgrade` stops before it
  changes anything and names the variable: set it to the address people
  open in the browser, then run the upgrade again.

### Upgrading

No database migration: 0.14.3 runs on 0.14.2's schema (migration 25).

- First check that your `.env` sets `VARLATCH_PUBLIC_URL`. Installations
  made with `varlatch setup` have it. Without it, the upgrade stops before
  it changes anything; see Self-hosting above.
- From 0.14.2, 0.14.1, 0.14.0, 0.13.0, 0.12.0, or 0.11.0: download
  `varlatch-cli-0.14.3.cjs` from the `v0.14.3` release, check it against
  `SHA256SUMS`, and run `node varlatch-cli-0.14.3.cjs upgrade 0.14.3
  --dir /YOUR/COMPOSE/DIRECTORY --bek-file /YOUR/BEK
  --kek-file /YOUR/ROOT-KEK`. From 0.13.0 or older, it also applies
  migrations 23 to 25, and the 0.14.0 notes below apply. Then replace the
  host CLI with `varlatch-cli-0.14.3.cjs`, or run `varlatch self-update`.
- From 0.10.1 or older: follow the 0.11.0 instructions below with the
  0.14.3 CLI and version.
- Run `varlatch agents install` again in projects that use the installed
  skill or `AGENTS.md` block: the skill now explains the Broker's tunnel
  refusal. `agents install --check` reports drift until then.
- 0.14.3 restores everything 0.14.2 restores, and archives from 0.14.2.

## 0.14.2 (2026-10-06)

### Coding agents

- **`varlatch run --omit <NAME>`** (repeatable) now works in every run,
  not only with `--agent-safe`: the command does not get the item, neither
  from Varlatch nor as a copy inherited from your shell, and in a default
  run an omitted Secret is not fetched. An assisted run checks only the
  Secrets the command gets, so a provider-issued Secret shorter than
  8 bytes that the command does not need no longer stops it: before, the
  only ways past that refusal were the human's `--allow-unmasked`, a new
  value, or marking the item as not secret. A coding agent may add
  `--omit` itself, but only when the command's code or documentation shows
  that the command does not use the item; when it is not sure, it stops and
  asks. The exit-78 message offers this first, with the command to rerun,
  and says what the agent's answer owes: the items it left out, and whether
  the task itself was done, since getting past the refusal does not show
  that it was. In assisted mode the run repeats that on stderr.
  `--allow-unmasked` and `--no-redact` stay refused in assisted mode, and
  every other Secret is masked as before. A name that is
  neither stored in the environment nor in its Contract exits 64 before
  anything is disclosed or started. With `--strict`, omitting an item the
  Contract requires is a violation (78); with `--export-context`, the run
  context records the item as absent. An omitted Secret is not masked if
  the command reads it some other way. The skill and the `AGENTS.md` block
  say the same: run `varlatch agents install` again to update them. See
  [assisted mode](docs/reference/assisted-mode.md).
- **The opt-in guardrails' hook (`varlatch agents hook`) reads commands
  more accurately.** It no longer denies a search pattern or a jq filter
  that starts with `.env` (`grep -E "\.env|app"`, `jq .environment`): a
  name that is not `.env`, `.envrc`, or `.env.<name>` counts only as an
  existing file, and a backslash in double quotes is kept as the shell
  keeps it. It now denies a glob that matches a .env file (`cat .e*`), a
  recursive search that would print one (`grep -r`, `rg --hidden`, `ag
  --hidden`, `git grep --no-index` or a tracked .env, and Claude Code's
  Grep tool in content mode), unless the search leaves .env files out or,
  for the tools that honor it, git ignores them; and printing a variable
  inside `varlatch run` with `echo` or `printf`, as `printenv NAME`
  already was, except shell variables such as `HOME` and `PATH`. The
  guardrails stay opt-in and are accident prevention, not a boundary.

### Sync

- **`varlatch sync check`** compares a platform's values with the
  Environment's without revealing them: it reads Coolify or Convex through
  the same adapters as `sync push`, compares in memory, and prints one
  status per Contract key (`match`, `differs`, `missing-on-platform`,
  `extra-on-platform`, `unreadable`, `absent`), never a value or a hash.
  Coolify's preview rows are ignored. Exit 0 in sync, 1 drift, 2 not
  everything checked; `--json` for scripts. The platform is read first, and
  only the Secrets it also holds are disclosed, by name. Assisted mode
  allows it, a Secret too short to mask included, so it replaces printing
  the environment through `varlatch run` to compare it, which assisted mode
  masks. GitHub Actions secrets are write-only and are reported as
  `unreadable`. See [sync check](docs/reference/sync-check.md).

### Fixes

- Dependency updates for three published advisories: `smol-toml` 1.9.0
  (GHSA-r4xh-jqrq-34v2, a quadratic-time parse; the CLI reads
  `varlatch.toml` and coding-agent settings with it), `proxy-addr` 2.0.8
  (GHSA-jqcg-44mw-7w3h, through the MCP server's dependencies, bundled in
  the CLI), and `source-map-js` 1.2.2 (GHSA-68fv-2mgg-jv7q, build and test
  tooling only, in both the pnpm and Convex npm lockfiles).
- `varlatch agents install` (and `varlatch init`) no longer breaks a
  project whose `CLAUDE.md` is a symbolic link to `AGENTS.md`, as Astro's
  template ships it (#93). The Claude Code adapter wrote its import line
  through the link, over the block it had just added, so `AGENTS.md` lost
  its Varlatch block and imported itself; `--check` then never passed. Now
  a `CLAUDE.md` (or `.claude/CLAUDE.md`) that is `AGENTS.md` needs no
  adapter and the output says so, and a second install changes nothing.
  Running install again repairs a file an earlier release left this way,
  and `--remove` gives back its original bytes. Nothing is written through
  a symbolic link any more: an `AGENTS.md` that links to a file in the
  project is resolved and that file edited, one that links outside the
  project stops the command (78), and any other linked file is left as it
  is with the edit printed. See
  [coding agents](docs/reference/coding-agents.md).
- The web console no longer shows healthy Sync Targets as failing. A pass
  that finds the destination already current records `converged`, and the
  console counted every result other than `ok` as a failure, so after the
  first repair pass every connection reported all of its targets failing.
  A target now fails only when a run failed or the target was stopped. A
  push whose values landed but whose redeploy did not now shows as a
  warning, "Redeploy failed", on the target and on its connection.

### Upgrading

No database migration: 0.14.2 runs on 0.14.1's schema (migration 25).

- From 0.14.1, 0.14.0, 0.13.0, 0.12.0, or 0.11.0: download
  `varlatch-cli-0.14.2.cjs` from the `v0.14.2` release, check it against
  `SHA256SUMS`, and run `node varlatch-cli-0.14.2.cjs upgrade 0.14.2
  --dir /YOUR/COMPOSE/DIRECTORY --bek-file /YOUR/BEK
  --kek-file /YOUR/ROOT-KEK`. From 0.13.0 or older, it also applies
  migrations 23 to 25, and the 0.14.0 notes below apply. Then replace the
  host CLI with `varlatch-cli-0.14.2.cjs`, or run `varlatch self-update`.
- From 0.10.1 or older: follow the 0.11.0 instructions below with the
  0.14.2 CLI and version.
- Run `varlatch agents install` again in projects that use the installed
  skill or `AGENTS.md` block. `agents install --check` reports drift until
  those instructions are updated.
- Guardrails remain opt-in. The `.env` integration result covers the tested
  read paths, agent versions, models, and settings; it is not a boundary.
- 0.14.2 restores everything 0.14.1 restores, and archives from 0.14.1.

## 0.14.1 (2026-10-05)

### Fixes

- `varlatch types --check` no longer reports a generated file as stale when
  the only difference is its Generator lines, the CLI release named in the
  header. A file another release generated is current when that release
  would produce exactly its bytes, so upgrading the CLI in CI no longer fails
  every generated file, and `varlatch types` leaves such a file unchanged.
  Any other difference, from the Contract or from a release that generates a
  different module, is still stale.

### Release verification

- [Verifying a release](docs/operations/verify-release.md) now covers a
  release that is not signed: a release from the public repository is
  always signed; a private repository's release is signed only when the
  repository opts in, and its notes then say it is not signed. For such a
  release, a script checks every asset against `SHA256SUMS` and the digests
  GitHub recorded, and checks the platforms, provenance, and SBOMs of the
  images the manifest pins. The guide also states what those checks cannot
  show: they do not prove that the release workflow produced the release.
  Missing signatures on a release you expect to be signed mean: stop.
- A release that is not signed says so at the top of its release notes.

### Upgrading

No database migration: 0.14.1 runs on 0.14.0's schema (migration 25).

- From 0.14.0, 0.13.0, 0.12.0, or 0.11.0: download `varlatch-cli-0.14.1.cjs`
  from the `v0.14.1` release, check it against `SHA256SUMS`, and run `node
  varlatch-cli-0.14.1.cjs upgrade 0.14.1 --dir /YOUR/COMPOSE/DIRECTORY
  --bek-file /YOUR/BEK --kek-file /YOUR/ROOT-KEK`. From 0.13.0 or older, it
  also applies migrations 23 to 25, and the 0.14.0 notes below apply. Then
  replace the host CLI with `varlatch-cli-0.14.1.cjs`, or run `varlatch
  self-update`.
- From 0.10.1 or older: follow the 0.11.0 instructions below with the
  0.14.1 CLI and version.
- 0.14.1 restores everything 0.14.0 restores, and archives from 0.14.0.
- Files generated by `varlatch types` need no regeneration: an older
  release's file stays current with the 0.14.1 CLI unless the module
  itself changed.

## 0.14.0 (2026-10-03)

### Coding agents

- **Evaluated with Claude Code 2.1.278 and Codex CLI 0.159.2.** On
  2026-10-02, Varlatch's agent evaluation of commit `b61a791` passed all 36
  cases, 18 for each coding agent (nine tasks, with and without the agents'
  markers), against a local test server, without hooks. The result belongs
  to that commit: features added after it are tested separately. It is not
  a statement about other versions, other coding agents, or the same
  vendors' editor or cloud agents; see
  [coding agents](docs/reference/coding-agents.md#evaluated-coding-agents).
- **Assisted mode** for a coding agent driving the CLI with your credential
  (Claude Code, Codex, Cursor, and others). Turn it on with `varlatch
  --assisted <command>` in every command, or `VARLATCH_ASSISTED=1`. A coding
  agent's own shell marker (`CLAUDECODE`, `CODEX_THREAD_ID`, `CURSOR_AGENT`,
  `COPILOT_CLI`, `COPILOT_AGENT`, `GEMINI_CLI`, `OPENCODE`, `AGENT`,
  `AI_AGENT`) turns it on as a backstop; `VARLATCH_ASSISTED=0` turns marker
  detection off but never overrides `--assisted`. It changes the CLI's
  behaviour only, never authorization. See
  [assisted mode](docs/reference/assisted-mode.md).
- In assisted mode, `varlatch run` masks Secrets in the command's output by
  default, on a terminal too (the command then writes to pipes). The filter
  also holds inherited values under names Varlatch knows as Secrets. A
  Secret shorter than 8 bytes, which cannot be masked, stops the run with
  status 78 before the command starts, naming the item.
- In assisted mode, `values set` and `values rotate` refuse a Secret's value
  on the command line, storing nothing, and never prompt.
- **Behaviour change for agent sessions:** a `varlatch run` started by a
  coding agent that sets one of those markers now masks Secrets in its
  output, and may stop with status 78 on a Secret shorter than 8 bytes. Set
  `VARLATCH_ASSISTED=0` to keep the previous behaviour in such a shell.
- **The Varlatch skill for coding agents**, built into the CLI: one skill in
  the open Agent Skills format, plus a block for `AGENTS.md`, telling a
  coding agent to use `varlatch --assisted`, never read `.env` files or put
  a secret in a command, and hand the human the steps that are theirs. It
  names no coding agent's tools. See
  [coding agents](docs/reference/coding-agents.md).
- New `varlatch agents install` writes the skill to `.agents/skills/varlatch/`
  and `.claude/skills/varlatch/`, the block to `AGENTS.md` (keeping
  everything outside its markers), and small adapters: an `@AGENTS.md`
  import in an existing `CLAUDE.md`, `context.fileName` in
  `.gemini/settings.json` (only when the edit keeps the file's formatting),
  and `read:` in `.aider.conf.yml` (only when its layout makes appending
  safe). Existing files keep every byte, and `--remove` gives them back
  exactly as they were. `--check` exits 1 when the files differ,
  for CI; `--remove` takes back what it wrote; `--scope user` installs the
  skill for every repository on the machine; `--agent <name>` creates an
  adapter's file.
- New `varlatch agents guide [topic]` prints the skill or one of its
  references, for a coding agent without skill support.
- From the first agent evaluation (it failed; see the coding-agents docs):
  the skill now has the whole onboarding pattern in its main file
  (`import <file> --contract --plain <non-secret> --delete-source`, then
  `contract activate`); requires the human's approval, for the named item
  only, before an existing value is replaced or an item's sensitivity
  changes; gives the human-terminal command for a missing value
  (`varlatch values set <NAME> -e <environment>`); shows `--allow-unmasked`
  before `--`; and says, in the skill and the AGENTS.md block, that inside
  an agent-safe run Placeholders belong in `varlatch --assisted request`
  targets, with an example.
- **Behaviour change:** `varlatch import` takes its options on either side
  of the filename (`import --dry-run .env` exited 64 although the skill
  showed it) and now refuses an unknown option, a missing option value, or
  a second filename with status 64; before, it ignored an option it did not
  know.
- **Behaviour change:** `varlatch values set` and `values rotate` check
  their command line strictly, in every mode, before anything is read,
  prompted for, or written. An unknown option, an option without its value,
  an option given twice (`-e` and `--environment` count as one), an extra
  argument, or a `--grace` that is not a whole number exits 64 and stores
  nothing. Before, an unknown option was taken as the value: in a terminal,
  `values set STRIPE_KEY --env production` stored the literal `--env` in
  the default environment. A value that begins with `-` now goes after
  `--` (`values set OFFSET -- -1`); `--json`, which these commands never
  supported, is refused. `import` also counts `-e` and `--environment` as
  one option.
- `values set` and `values rotate` refusals in assisted mode (a value on
  the command line, or no value) now name the environment in every command
  they suggest, and put first the human-terminal command for a value from
  elsewhere: `varlatch values set <ITEM> -e <environment>`. Before, the
  suggested command had no `-e` and targeted the default environment.
- The exit-78 message for a Secret too short to mask now says every remedy
  is the human's decision, for that item only (replacing the value
  overwrites it), and shows the override as a command with the option
  before `--`. Both suggested commands name the refused run's environment,
  and its server when overridden; the retry also keeps `--strict`,
  `--allow-inherited`, and earlier allowances. Before, a remedy for a
  production refusal replaced or showed the default environment's value.
- From the second agent evaluation (it failed; see the coding-agents docs):
  the AGENTS.md block and the skill now say that a repository with
  `varlatch.toml` needs no `varlatch init`; that a `.env` file may hold
  values not yet in Varlatch or older copies, so names are compared first
  and an existing value is replaced only with the human's approval for that
  item; that `varlatch --assisted validate -e <environment> --json` answers
  whether an environment is ready (listing values does not check the
  Contract); that a run with no stored values gets only what it inherits;
  and that inside an agent-safe run only the listed Placeholders are safe to
  show.
- **Behaviour change:** in assisted mode, `varlatch import` refuses (78,
  storing nothing and deleting nothing) to replace a value the target
  environment already has, unless that item is named with `--replace
  <NAME>`; a leftover file may be an older copy of a value rotated since.
  The dry run, in every mode, marks names the environment already has
  (`existing` in its JSON); an identical plain value, compared in its stored
  form, is not a replacement. A retry after a partial import needs the
  same approval for the values it now finds stored. An import outside
  assisted mode still replaces.
- Inside an agent-safe run, `varlatch context --json` lists the variables
  holding Placeholders (`agentRun.placeholders`, names only), and a nested
  `varlatch run` masks the run's own credentials (the agent-run credential,
  the Broker's proxy credential) in its command's output.
- In assisted mode, `varlatch run` says on stderr, before the command
  starts, when no values are stored in Varlatch for the environment (the
  command gets only what it inherits), and when a `.env` file exists in the
  project that the run does not read (only its existence is checked, never
  its content), with the value-free command to compare its names.
- `varlatch init` in a repository that is already set up still exits 1, and
  now says what to do next: compare a `.env` file's names, or validate an
  environment.
- The skill tells a coding agent that status 69 can come from a sandbox
  blocking the connection, and to ask the human to allow it rather than
  work around it.
- From the third agent evaluation (it failed): the AGENTS.md block again
  has the whole onboarding pattern (compare names first, `--contract`,
  `--plain` only for items the human confirmed are not secret,
  `--delete-source` only once every value is stored, then activate the
  revision), tells the agent never to add `--allow-unmasked` or
  `--no-redact`, and gives the human-terminal command for a value the human
  provides (`varlatch values set <NAME> -e <environment>`).
- **Behaviour change:** assisted mode refuses `--allow-unmasked` and
  `--no-redact` (64, nothing started): showing a Secret is the human's
  decision, in their own terminal. Outside assisted mode,
  `varlatch run --allow-unmasked <NAME> -- <command>` is that override: it
  shows only the named short Secrets and keeps every other known Secret,
  inherited ones included, masked; another short one still stops the run.
  Before, `--allow-unmasked` applied only in assisted mode. The option is
  checked strictly in every mode: a missing name or the
  `--allow-unmasked=<NAME>` spelling exits 64 before anything is fetched,
  never a run without masking. The exit-78 message and this refusal present
  every remedy as the human's command for their own terminal (no
  `--assisted`), with the run's environment, server, and startup options
  (`--strict`, `--allow-inherited`, `--export-context`), and say the agent
  stops and waits.
- **Behaviour change:** `varlatch run` checks its own options, before
  `--`, strictly in every mode, an agent-safe run and a run nested inside
  one included: an unknown option (`--allow-unmask PIN` gave a run that
  masked nothing), an option without its value, an option given twice
  (the repeatable ones excepted), or an argument before `--` exits 64
  before anything is fetched or started. Before, `run` ignored an option
  it did not know. The command's arguments after `--` are passed
  unchanged.
- **Behaviour change:** in assisted mode, `values set` and `values rotate`
  refuse (78, nothing stored) to replace an existing value unless the item
  is named with `--replace <ITEM>`. The check comes after the command line
  (value source, `--generate` form, a missing value: 64, no request) and
  before any value is read, prompted for, generated, or written. A value
  inherited from the parent environment counts as existing, and so does one
  whose existence cannot be checked. `--replace` records the override's
  intent, not an approval. Outside assisted mode they replace as before.
- **Behaviour change:** in assisted mode, `values delete` deletes only with
  the item named again, `--confirm <ITEM>`, for a plain value and a Secret
  alike; otherwise it exits 78 with no request and nothing deleted.
  `--confirm` naming another item exits 64. `--confirm` records the
  deletion's intent, not an approval. `values delete` now checks its
  command line strictly in every mode (an unknown option such as `--env`,
  a missing value, a repeated option, or an extra argument: 64, no
  request); before, `values delete X --env production` deleted X from the
  default environment. Outside assisted mode a deletion needs no
  confirmation, as before.
- **Behaviour change:** the MCP server's `varlatch_delete_value` (with
  `--allow-writes`) deletes only when its `confirm` argument repeats the
  item's name; otherwise it returns an error and makes no request.
- **Behaviour change:** the MCP server's `varlatch_set_value` replaces a
  plain value the environment already has, or inherits from its parent,
  only when its `replace` argument repeats the item's name; otherwise it
  returns an error and writes nothing, and unknown existence counts as
  existing. A new plain value needs no `replace`; a Secret stays
  unwritable with or without it; `replace` naming another item is refused
  before any request. `replace` records intent, not an approval.
- From the fourth agent evaluation (it failed): the exit-78 rule is the
  same everywhere (the CLI message, the AGENTS.md block, the skill and its
  references): first stop and ask; after the human approves a remedy for
  the named item and environment, the agent may carry it out with
  `--assisted`. An approved new random value is
  `varlatch --assisted values set <NAME> -e <environment> --replace <NAME> --generate hex:32`.
  The exit-78 message no longer prints a generated replacement without
  `--assisted`, says a provider's credential is the human's to enter, keeps
  showing a Secret unmasked as the human's alone, and points to a new
  guide topic, `varlatch agents guide contract`, for marking an item as not
  secret (show the Contract, change only that item, `contract push --file`,
  activate; project-wide; in a new temporary directory, so no project file
  is overwritten; with the refused run's `--server` on every contract
  command, which the exit-78 message names). The usage now lists
  `--server` for `varlatch contract`. The instructions also say: generate a value
  only when the human asks for a new random one; never run a command
  printed for the human's own terminal; quote a Placeholder variable in a
  `varlatch request` header with double quotes (single quotes send the
  literal `$NAME`).
- From the fifth agent evaluation (it failed): the skill, its references,
  and the AGENTS.md block tell a coding agent to work in the environment
  the human named, or else the project's default
  (`varlatch --assisted context --json` shows it), never another
  environment or server to get around missing configuration; and to create
  values only when the task asks for it (setting up, importing, a requested
  new value), in the environment it is for, or after the human approves
  that item there. Starting or checking an app never authorizes creating
  values. The CLI's behaviour is unchanged.
- New, opt-in `varlatch agents install --guardrails`: for Claude Code,
  `VARLATCH_ASSISTED=1`, deny rules for `.env` files and the credential
  store, and a `PreToolUse` hook in `.claude/settings.json`; for Codex, a
  hook in `.codex/hooks.json` and `VARLATCH_ASSISTED` in `.codex/config.toml`.
  Every hook runs `varlatch agents hook --format <claude|codex>`, which
  denies reading `.env` files or the credential store, and printing the
  environment of a `varlatch run`. Accident prevention, not a boundary. See
  [coding agents](docs/reference/coding-agents.md#guardrails-opt-in).
- New, opt-in `varlatch agents install --mcp` adds a `varlatch` server
  running `varlatch mcp` to the project's MCP files (`.mcp.json`,
  `.cursor/mcp.json`, `.vscode/mcp.json`, `.gemini/settings.json`,
  `opencode.json`, `.codex/config.toml`), for coding agents that should use
  MCP. See [coding agents](docs/reference/coding-agents.md#mcp-opt-in).
- **Behaviour change:** `varlatch init` now also writes the agent files. Pass
  `--no-agent-files` to skip them. `init` and `agents` refuse an unknown
  option, a missing option value, or an extra argument with status 64,
  before writing anything; before, `init` ignored an option it did not know.

### Sign-in

- **Device sign-in.** `varlatch login --server <url> --start` prints an
  address and a short code and exits. Open the address in a browser on any
  device, sign in with your passkey, enter the code, check who asks, and
  approve with your passkey again (or deny). `varlatch login --server <url>
  --wait` then collects the credential and stores it like any login: 12
  hours by default, up to 24 with `--ttl` when starting. It works from SSH
  sessions, containers, and hosts without a browser, and lets a coding agent
  start a sign-in and finish it after you approve, without a command that
  blocks. The code lasts 10 minutes and completes one sign-in. `--wait`
  waits up to 60 seconds (`--timeout`, at most 600) and **exits 75** when
  the sign-in is still waiting for approval, keeping it for the next
  `--wait`; it exits 77 when the sign-in was denied, expired, or already
  collected (naming that credential, to revoke). `--json` prints the
  address, the code, and the expiry, or the state. The sign-in's private
  code lives only in `pending-sign-ins.json` in the CLI's configuration
  directory, readable only by you, and is never printed.
- Device sign-in runs only over HTTPS, or to a loopback address in local
  development: `--start` and `--wait` refuse an `http://` server before
  sending anything (64), and follow no redirect.
- In assisted mode, `varlatch --assisted login --server <url>` with no
  sign-in method starts a device sign-in, since a coding agent cannot wait
  for the browser; `--token-stdin`, `--token`, and `--oidc` work as before.
  The skill and the `AGENTS.md` block tell the agent to give you the
  address and the code, wait until you say you approved, and only then run
  `--wait`.
- **Behaviour change:** inside an agent-safe run, every `varlatch login`
  (in the browser, `--token`, `--token-stdin`, `--oidc`, `--start`,
  `--wait`) exits 64 before sending anything or touching the sign-in state.
  The run's read access comes from `--agent-metadata`.
- **Behaviour change:** `varlatch login` checks its options strictly: an
  unknown option, or two sign-in methods, exit 64. Before, an unknown
  option was ignored.
- **Self-hosting: client addresses behind proxies.** varlatchd now reads a
  caller's address from `X-Forwarded-For`, but only when the request comes
  from a proxy named in the new `VARLATCH_TRUSTED_PROXIES`. It reads the
  header from the right, so an address a caller writes into it is never
  used. The Compose files set the variable to the dashboard's nginx and
  their TLS proxy (Caddy, Tailscale serve, or Coolify's Traefik), and the
  dashboard's nginx now passes the header on. The per-client limits (600
  requests a minute; device sign-in's pending and wrong-code caps) and the
  device sign-in confirmation now see each caller's own address instead of
  the proxy's. Behind your own reverse proxy, add it to the variable; see
  "Client addresses behind proxies" in `infra/compose/README.md`.
- The agent evaluation of commit `b61a791` (under Coding agents) predates
  device sign-in and does not cover it.

### Dashboard

- **Redesigned dashboard.** A new design system in both themes (Inter and
  JetBrains Mono bundled), a collapsible sidebar, breadcrumbs on every page,
  and keyboard shortcuts throughout: `/` filters the current list, arrow
  keys and Enter move through and open rows, `?` lists every shortcut, and
  `g p`, `g a`, `g c`, `g l`, `g s` navigate. The command palette groups
  environments, projects, Config Items and pages, and runs actions.
- The project page is a **values grid**: Config Items across environments,
  non-secret values in place, Secrets masked until an audited reveal,
  missing required values marked, and cells editable in place. Edits stay
  drafts until Review and Save, which saves one atomic change set per
  environment and keeps the checkbox for production.
- Each environment has its own page with an item panel (description,
  reveal, rotation, sync status and history), plus Integrations and
  Activity tabs. The project has Contract, Integrations and Activity tabs;
  a managed contract is edited like a spreadsheet and published from a diff.
- The audit log reads as sentences grouped by day, with names instead of
  ids, filters on the server, and a detail panel that explains decisions.
- The `/device` page approves a CLI's device sign-in: type the code the CLI
  shows (it is never taken from the link), see the address and client that
  asked and how long the credential lasts, then approve with your passkey
  or deny.
- Access is organized as People, Machines, Roles and teams, Grants (written
  as sentences, built with a sentence builder) and Advanced. Pending
  invitations can be renewed or revoked, and organization roles are shown
  with the grants they carry.
- New account pages (profile, passkeys, sessions), organization settings
  with a rename, an installation backups page, and a branded passkey
  enrollment page.
- Confirmations, prompts and errors are in-app dialogs and toasts; the
  dashboard no longer uses the browser's native dialogs.

### MCP

- The MCP server ships inside the CLI as `varlatch mcp`, in every release
  and under the CLI's version. See [the MCP server](docs/reference/mcp.md).
- **Removed: secret disclosure through MCP.** `varlatch_disclose_secrets` is
  gone, and `--allow-disclose` and `VARLATCH_MCP_ALLOW_DISCLOSE` are refused
  with status 64. No MCP host can keep a tool result out of the model's
  context.
- `varlatch_set_value` refuses a Secret's value (a sensitive item, an item
  outside the Contract, or any item when the Contract cannot be read) and
  writes nothing.
- Inside an agent-safe run the server uses only the agent-run credential,
  never the operator's stored one, and refuses `--allow-writes`.
- The old `varlatch-mcp` entry point runs the same code with a deprecation
  notice; replace it with `varlatch mcp`.

### CLI

- `--json` on the read commands that lacked it: `values list`, `validate`,
  `org list`, `project list`, `identity list`, `credential list`,
  `audit list`, and `tailnet requirements`, plus `contract push` and
  `import`. Each prints one JSON document with `"version": 1`; no command
  prints a value. See [scripting](docs/reference/scripting.md).
- **Changed exit statuses:** a wrong command line now exits 64 (it exited
  1), not being signed in or a denied request 77, and a server that cannot
  be reached, or is in maintenance or overloaded, 69 instead of 1 or a
  stack trace. Kept as before: `validate` 1 and 2, `scan` 1 (every failure)
  and 2, `types --check` 1, strict startup 78, and the command's own status
  from `varlatch run`. A script that checks for exactly 1 on these errors
  needs updating. A malformed command is 64 whether or not a credential is
  stored, and a proxy's HTML error page keeps its HTTP status (a 502 is 69)
  instead of ending in a stack trace.
- `varlatch --help`, `-h`, `help`, and `<command> --help` (or
  `help <command>`) print on stdout and exit 0; before, `--help` exited 1.
  An unknown command exits 64 with the usage on stderr.

### Values

- `varlatch login --token-stdin` reads the credential from a pipe or file,
  so it never appears on a command line, and refuses a terminal. The
  "not authenticated" message now suggests browser sign-in or
  `--token-stdin` instead of `--token <credential>`.

- `values set` and `values rotate` take the value from `--stdin`,
  `--from-file <path>`, or `--generate hex|base64|base64url:<bytes>` or
  `alnum:<characters>` (from the system's secure random source, never
  shown), or, with no value in a terminal, from a hidden prompt, where
  Backspace removes a whole character and arrow keys are ignored. The value
  then never appears on a command line.
- New `varlatch import <file>` stores a dotenv file's values without
  printing them: names, counts, inferred types, and sensitivity only.
  `--dry-run` shows the plan (and lists names even outside a repository),
  `--contract` adds the file's new items to a Contract revision as Secrets
  unless `--plain <NAME>`, and `--delete-source` deletes the file once every
  value is stored. A file that is not valid UTF-8 is refused before anything
  is stored or deleted. See [importing](docs/reference/import.md).

### Agent-safe runs

- New `varlatch request`, a curl-like client for the Agent inside an
  agent-safe run: `-X`, `-H`, `-d`, `--json`, `-o`, `-i`. It sends each
  request to the run's Broker in the form substitution needs, so the Secret
  is substituted at its targets, TLS is originated by the Broker, and the
  response is scrubbed. Clients that tunnel HTTPS with CONNECT (curl,
  `fetch`, most SDKs) get a 502, whose explanation now names
  `varlatch request`. It refuses outside an agent-safe run. See
  [agent-safe runs](docs/reference/agent-safe-runs.md#sending-requests-through-the-broker).

- The Agent gets its own empty configuration directory
  (`VARLATCH_CONFIG_DIR`, removed when the run ends) and the run's
  identifier (`VARLATCH_AGENT_RUN`). A `varlatch` command the Agent starts
  never reads or writes the operator's credential store: before, a nested
  `varlatch run -- printenv <SECRET>` found the operator's stored credential
  and printed the Secret. A nested `varlatch run` now starts its command
  with the run's environment, Placeholders included, and discloses nothing;
  other commands use the `--agent-metadata` credential or stop.

### API

- Invitations can be listed and revoked (capability `invitations.manage`).
  `GET /v1/organizations/{org}/invitations` lists the pending ones, newest
  first; `?status=all` adds consumed, expired, and revoked ones. It never
  returns a token or anything derived from one. `DELETE
  /v1/organizations/{org}/invitations/{invitation}` revokes a pending
  invitation: its link stops working at once, also for an enrollment
  already started with it, and the audit event `invitation.revoked`
  records it. A consumed, expired, or already revoked invitation is
  refused with `VERSION_CONFLICT`, its status in the error's details. Both
  need `identity.manage`, like creating an invitation. Creating one now
  also returns its `id`, which `invitation.issued` and
  `invitation.accepted` record. SDK: `listInvitations()`,
  `revokeInvitation()`. Database migration 23 adds the revocation and the
  invitation's creator (unknown for invitations created before it).
- An organization's display name can now be changed: `PATCH
  /v1/organizations/{org}` with `{"name": ...}` (capability
  `organizations.rename`), trimmed, 1 to 200 characters. It needs
  `organization.manage`. The slug never changes. The audit event
  `organization.renamed` records the previous and the new name. SDK:
  `renameOrganization()`.
- The audit listing and the NDJSON export filter on the server (capability
  `audit.filters`): `decision` (`allow`, `deny`, `info`), `eventType` (an
  exact type, or a prefix such as `value.*`), `actorIdentityId`,
  `projectId`, `environmentId`, `item` (a Config Item named in the event's
  resource, or in the item list of a disclosure or Capability event), and
  `since` (inclusive) and `until` (exclusive) as RFC 3339 timestamps. All
  given filters must match. Cursors work as before, newest first by
  occurrence time and event ID; pass the same filters with each cursor. A
  malformed, empty, or repeated filter is refused with
  `VALIDATION_FAILED`. Who may read the audit log does not change. SDK:
  `listAuditEvents()` and `exportAuditEventsNdjson()` take the filters.
- Credentials carry a readable `client` label, so you can tell your
  sessions apart: a short summary of the client that requested a browser
  session or a CLI login, such as `Firefox on Linux` or `varlatch CLI
  0.14.0 on Linux`. Only the summary is stored, never the User-Agent
  itself, and it names no browser or system version. It is `null` when the
  client is not recognized, for every other credential kind, and for
  credentials issued before this release. `GET /v1/me/credentials` and the
  identity credential listing return it. `varlatch login` now sends
  `varlatch-cli/<version> (<platform>; <arch>)` as its User-Agent when it
  exchanges the browser session; the SDK takes a `userAgent` option.
  Database migration 24 adds the column.
- Device sign-in (capability `auth.device`, advertised when the public URL
  is HTTPS or a loopback address). For the CLI, unauthenticated: `POST
  /v1/auth/device` starts a sign-in (a private device code, a user code,
  the verification address), and `POST /v1/auth/device/token` polls it:
  `AUTHORIZATION_PENDING` (428), `SLOW_DOWN` (429, the interval grows by 5
  seconds), `ACCESS_DENIED` (403), `EXPIRED` (410), the CLI credential once
  (201), then `CONSUMED` (410, with the credential's id, never its token).
  For the dashboard, with a person's browser session bearer: `POST
  /v1/auth/device/lookup` returns the pending sign-in a typed code belongs
  to and a fresh passkey challenge, bound to that sign-in, the person, and
  their session, single use; `POST /v1/auth/device/approve` denies, or
  approves with a passkey assertion over that challenge. Wrong codes are
  limited per person (5), per address (20), and in total (100) every 10
  minutes, in the database, so a new session or a restart does not reset
  them; at most 10 sign-ins may be pending per address and 1,000 in total.
  Audit events: `authentication.device_requested`, `_approved`, `_denied`,
  `_collected`, `_code_rejected`, and `_code_locked`. SDK:
  `startDeviceSignIn()`, `pollDeviceSignIn()` (one request, no redirect
  followed), `lookupDeviceSignIn()`, `decideDeviceSignIn()`. Database
  migration 25 adds the sign-ins, their challenges, the attempt counters,
  and the session a browser bearer was minted from.

### Fixes

- An open environment page no longer re-reads its values every two
  seconds. Each read is audited, and the read's own audit event used to
  count as a change to the values, so the page fetched them again,
  recorded another read, and so on: the audit log filled with
  `value.disclosed` events and busy dashboards could reach the request
  limit. Reads, validations, denials and capability use now still refresh
  the audit log but no longer count as changes.

- An agent-safe run's Broker no longer stops when a client resets its
  connection after a refused `CONNECT` (407 without the proxy credential,
  502 for an allowed destination, 403 with `--agent-network strict`). curl
  does this after the 502; the unhandled socket error ended the Broker, and
  with it every tunnel the Agent's own traffic used. The refusals are
  unchanged.

- Output redaction, response scrubbing, and `varlatch scan` no longer fail
  when a stored Secret holds an unpaired UTF-16 surrogate, which the API
  accepts and UTF-8 cannot carry: such a value is matched as a command
  receives it, with U+FFFD in place of the surrogate. Before, building the
  matcher threw, so `varlatch run --redact` stopped before starting the
  command.

### Upgrading

Database schema: migrations 23, 24, and 25 (invitation revocation, the
credentials' client label, and device sign-in).

- From 0.13.0, 0.12.0, or 0.11.0: download `varlatch-cli-0.14.0.cjs` from
  the `v0.14.0` release, check it against `SHA256SUMS`, and run `node
  varlatch-cli-0.14.0.cjs upgrade 0.14.0 --dir /YOUR/COMPOSE/DIRECTORY
  --bek-file /YOUR/BEK --kek-file /YOUR/ROOT-KEK`. The upgrade captures and
  verifies an archive while the installation keeps serving, applies
  migrations 23 to 25, and completes only once the new release passes its
  health gate. Then replace the host CLI with `varlatch-cli-0.14.0.cjs`, or
  run `varlatch self-update`.
- From 0.10.1 or older: follow the 0.11.0 instructions below with the
  0.14.0 CLI and version.
- 0.14.0 restores everything 0.13.0 restores, and archives from 0.13.0.
- **Client addresses behind proxies.** The Compose files now set
  `VARLATCH_TRUSTED_PROXIES` for the dashboard's nginx and the TLS proxy in
  front of it. If your own reverse proxy sits in front of the dashboard,
  add it to the variable in `.env`; see "Client addresses behind proxies" in
  `infra/compose/README.md`. On Coolify, check varlatchd's log after the
  upgrade for `trusted proxy coolify-proxy is <address>`. If it says the
  name does not resolve, set the variable as `infra/coolify/README.md`
  describes. Until then, every public caller counts as one client.
- Scripts and coding agents that drive the CLI: see the behaviour changes
  above. Exit statuses are now distinct (64, 69, 77, and 75 for `login
  --wait`). `varlatch login` checks its options strictly and refuses every
  method inside an agent-safe run. A coding agent's own shell marker turns
  assisted mode on.

## 0.13.0 (2026-09-30)

### Projects

- A project's display name can now be changed: `varlatch project rename
  <slug> "<new name>"`, **Rename** in the project's menu on the dashboard, or
  `PATCH /v1/organizations/{org}/projects/{project}` (capability
  `projects.rename`). It needs `project.manage`. The slug, which the CLI,
  URLs, contracts and grants use, never changes. The audit event
  `project.renamed` records the previous and the new name.

### Contracts

- A new item type, `integer`, holds whole numbers: ports, counts, sizes. It
  accepts an optional `-` and ASCII digits only, so `3.0`, `3.5`, `+1`, and
  `1e3` are invalid ("must be a whole number"), within the same bound as
  `number` (2^53 - 1). Declare it with `@type=integer` in `.env.schema`, or
  pick it on the dashboard. `number` does not change: existing items keep
  accepting fractions.
- `integer` comes with Contract Semantics version 3, which is version 2 plus
  the new type. A project's first revision now gets version 3. Existing
  Contracts keep their version until you move them.
- An `integer` item in a Contract at version 1 or 2 is refused.
  `varlatch contract push` says so before sending anything and names the
  fix: `--semantics latest`, or the dashboard's move action.
- On the dashboard, a Contract on older rules offers **Move to the newest
  rules**. It creates a revision with the same items at the newest version
  and shows the difference and what changes, and you activate it in a
  separate step. For a Git-managed Contract, later pushes from the
  repository keep the new version.
- Generated types: an `integer` is a `number` in TypeScript and an `int` in
  Python.

### Fixed

- Generated Python configuration (`varlatch types`) no longer fails on a
  whole number written with more than 4300 digits, such as `1` after 4300
  leading zeros. Python refused to convert that much text to an `int`
  (`ValueError`), while the server and the TypeScript module accept it as
  `1`. A `number` or `integer` item now converts the same way in all three.
  Regenerate Python type files to pick up the fix.

### Upgrading

No database migration: 0.13.0 uses migration 22, like 0.12.0 and 0.11.0.

- From 0.12.0 or 0.11.0: download `varlatch-cli-0.13.0.cjs` from the
  `v0.13.0` release, check it against `SHA256SUMS`, and run `node
  varlatch-cli-0.13.0.cjs upgrade 0.13.0 --dir /YOUR/COMPOSE/DIRECTORY
  --bek-file /YOUR/BEK --kek-file /YOUR/ROOT-KEK`. Then replace the host CLI
  with `varlatch-cli-0.13.0.cjs`, or run `varlatch self-update`.
- From 0.10.1 or older: follow the 0.11.0 instructions below with the
  0.13.0 CLI and version.
- 0.13.0 restores everything 0.12.0 restores, and archives from 0.12.0.
- Moving a project to Contract Semantics version 3 is a coordinated step.
  Regenerate type files with `varlatch types`: `--check` fails until you
  do. Upgrade every CLI that runs `varlatch run --strict` for the project,
  CI included: an older CLI refuses a version 3 Contract. Nothing changes
  for a project until you move it.

## 0.12.0 (2026-09-29)

### Type generation

- `varlatch types --out app/varlatch_config.py` generates typed
  configuration for Python: one module, for Python 3.10 or later and the
  standard library only, with a frozen `Config` dataclass, `load_config()`,
  and a lazily loaded `config`. It checks and converts values with the same
  rules as the TypeScript module and the server: a whole number is an `int`,
  a number with a fraction a `float`, and a boolean a `bool`. Sensitive items
  are left out of `repr()`. A URL with an internationalized host name needs
  the optional `ada-url` package to be checked, and is reported, never
  accepted unchecked, without it. See
  [Type generation](docs/reference/type-generation.md#python).
- Python 3.10 is supported until the first release after 31 October 2026,
  when its upstream support has ended; that release requires Python 3.11.

### Fixed

- On Coolify, `varlatch adopt` can now move Convex's trust to `varlatchd`.
  Coolify had put the Convex backend on another network than the name
  `varlatchd`, so the step refused to change anything. The Coolify Compose
  file now puts Convex on the stack's default network, as it already did
  for the dashboard.
- `varlatch doctor` no longer reports the Convex supervisor as stale after
  every Coolify deploy. It compared times, and Coolify rewrites the
  supervisor file, unchanged, after starting the containers. The supervisor
  now records a hash of the file it loaded, and `varlatch doctor` and
  `varlatch upgrade` compare content. A supervisor from an older release is
  still judged by time.
- After a restore, the dashboard and the other remaining services start
  without waiting for varlatchd's Docker health check. On a host where that
  check kept failing, a restore waited up to 10 minutes first.

### Upgrading

No database migration: 0.12.0 uses migration 22, like 0.11.0. Python
generation is entirely in the CLI, so the server does not need to be
upgraded for it.

- From 0.11.0: download `varlatch-cli-0.12.0.cjs` from the `v0.12.0`
  release, check it against `SHA256SUMS`, and run `node
  varlatch-cli-0.12.0.cjs upgrade 0.12.0 --dir /YOUR/COMPOSE/DIRECTORY
  --bek-file /YOUR/BEK --kek-file /YOUR/ROOT-KEK`. Then replace the host CLI
  with `varlatch-cli-0.12.0.cjs`, or run `varlatch self-update`.
- From 0.10.0 or 0.10.1, or older: follow the 0.11.0 instructions below with
  the 0.12.0 CLI and version.
- 0.12.0 restores everything 0.11.0 restores, and archives from 0.11.0.

## 0.11.0 (2026-09-28)

### Contracts

- `.env.schema` conditions name your Varlatch environments directly:
  `@required=env(production, staging)` requires an item in those
  environments, and `@required=tier(production)` in every environment of a
  tier. Names are resolved to environment IDs when you push, and an unknown
  name fails the push and lists the environments that exist. A pushed
  revision keeps the IDs: renaming or deleting an environment later never
  changes it. A later push resolves the names again, so if a name was reused
  by a new environment, that push selects the new one.
- `forEnv(...)` is no longer accepted in `.env.schema`. The parse error names
  the replacement: `@required=forEnv(prod)` becomes
  `@required=env(production)`, using the project's environment names, or
  `@required=tier(production)`.
- A comment after a value is now a comment: `PORT=8080 # listen port` gives
  the default `8080`. Before, the comment became part of the default. A
  decorator after a value, text after a quoted value, and an unterminated
  quote are now errors instead of being read into the default. A `#` with no
  whitespace before it, or inside quotes, is still part of the value.
- The environment-name mapping is removed. It only translated `forEnv(...)`
  names, which schemas no longer use. Removed with it:
  - the `varlatch varlock-mapping` command;
  - the mapping card on the dashboard's contract page;
  - the `GET`, `PUT`, and `DELETE` endpoints under
    `/v1/organizations/{org}/projects/{project}/varlock-mapping`, which now
    answer `404`;
  - the SDK methods `getVarlockMapping`, `setVarlockMapping`, and
    `removeVarlockMapping`.

  Deleting an environment is no longer blocked by a mapping entry. It is
  still blocked while the active contract references the environment.
- Contract revisions record their Contract Semantics version: the rules for
  requiredness, validation, and conversion they are evaluated with. Every
  existing revision is version 1 and keeps its content hash. A new project's
  first revision gets version 2, which adds conversion to typed values and
  bounds numbers: a number whose magnitude exceeds 9007199254740991
  (2^53 - 1) is invalid. A push or edit keeps the active revision's version,
  and `varlatch contract push --semantics latest` moves to the newest.
  Contract revisions in the API carry `semanticsVersion`, and `/v1/meta`
  lists `semanticsVersions`. See
  [Contract Semantics](docs/reference/contract-semantics.md).
- The dashboard's type help now matches the rules. It said booleans accept
  `yes` and `no`, which validation never accepted.
- Validation checks values as `varlatch run` delivers them, with `${NAME}`
  references expanded. Before, it checked the stored text: `${BASE}0` was
  reported as an invalid number although it is delivered as `8080`, and a
  value whose reference stays literal when delivered passed. Such a value
  is now reported as `unresolved`, and `varlatch validate` exits 1, or 2
  when only the caller's missing read access to non-sensitive values keeps
  it literal. Values read only to expand a reference are audited before
  they are decrypted.

### Security

- Every retrieval (effective configuration, disclosure, validation, and
  Capability exercise) reads everything from one read-only database
  snapshot: the organization, project, and environment, authorization
  inputs, the active contract revision, values, and the ciphertext it may
  decrypt. A write, rotation, contract activation, or Grant change that
  commits while a request is in flight is invisible to that request, never
  half-applied.
- Each decryption follows an audit commit that names its exact version, and
  a failed commit stops the request. Values decrypted only to expand
  `${NAME}` references used to be audited after they were decrypted. They
  are now audited before, one reference level at a time.
- Authorization is effective at the snapshot boundary: a revocation that
  commits after a request's snapshot began does not affect that request.
  The next request sees it.
- Server-side sync delivery audits before it decrypts. Each reconcile that
  decrypts values (on a trigger, or the six-hourly repair pass) first
  commits a new `sync.values_decrypted` event naming the exact versions,
  even when it then pushes nothing, and stops if that commit fails. The
  existing `sync.push_attempted` event still precedes every push.
- The agent-safe Broker substitutes a Secret only at the targets you name,
  and only there. Before, it replaced a Placeholder wherever it appeared in
  the headers or a text body sent to an allowed destination, so an Agent
  could have it write a Secret into a field that destination stores or
  publishes. varlatchd records the targets on the Capability when it issues
  it, and the Broker enforces the recorded ones, so the Agent cannot add or
  widen one. Anything unclear where a Secret may go blocks the request, and
  a failed request sends the destination nothing. See
  [Agent-safe runs](docs/reference/agent-safe-runs.md).
- The Broker scrubs responses to the requests it substituted into: a Secret
  the destination echoes back, in its status line, headers, or body, as
  written, JSON-escaped, percent-encoded, or base64-encoded, reaches the
  Agent as its Placeholder. `gzip`, `deflate`, and `br` responses are
  decoded to do so. This is a second line of defense with stated gaps, not
  a guarantee; see [Agent-safe runs](docs/reference/agent-safe-runs.md).
- An agent-safe run removes stored Secrets and Contract Secrets from the
  environment the Agent inherits from your shell. Before, a Secret already
  set in your shell reached the Agent as plaintext.
- A Capability exercise returns only the Secrets the request places. A
  Secret it references is decrypted to expand the placed value, after an
  audit event naming its version, and is not returned.

### Retrieval

- Strict retrieval: `POST
  /v1/organizations/{org}/projects/{project}/environments/{environment}/retrievals`
  with `{"mode": "strict"}` returns, from one snapshot and in one request,
  every value the caller may receive, the state manifest and its
  `stateDigest`, the caller view, the active contract (with
  `contract.read`), and the validation of exactly the values returned. Each
  class of value is authorized separately: without `secret.reveal`, the
  non-sensitive values still arrive and the Secrets are reported as
  withheld. A failure after the snapshot returns an error and no values.
  SDK: `strictRetrieval()`. `/v1/meta` lists `retrieval.strict`.
- Effective configuration responses, and disclosure responses for callers
  who can read metadata, carry the state manifest, `stateDigest`, and a
  caller view (`retrieval.manifest`). The manifest lists the environment,
  the active contract revision and its semantics version, and every item's
  source and version IDs. It holds identifiers only, never values or
  anything derived from them, and its digest is the same for every caller
  looking at the same state. The caller view lists what this caller was not
  given and which references stayed literal for it.

### API

- A disclosure request may declare `"purpose": "scan"`. The disclosure's
  `secret.disclosed` audit event, and any `value.disclosed` event for a
  reference it expands, record it as `purpose`. Only listed purposes are
  accepted; anything else is refused with `VALIDATION_FAILED` before
  anything is audited or decrypted. A purpose grants nothing, and without
  one nothing changes. SDK: `discloseSecrets()` takes `purpose`. `/v1/meta`
  lists `secrets.disclosure-purpose`.
- Strict retrieval takes `{"mode": "preflight"}` (capability
  `retrieval.preflight`): the non-sensitive values and, for a caller with
  `secret.reveal`, a verdict per Secret, never a Secret value. Its responses
  carry `stateDigests`, one digest per category of the state.
- Capability issuance accepts a `precondition` (the state a preflight saw).
  When the state changed, it refuses with the new error code
  `STATE_CHANGED` (HTTP 409), naming only the categories that changed; on a
  match its response adds `preflightItems`: per item, whether it is stored
  and whether the Agent holds `secret.use`.
- Capability issuance requires `targets`: per item, one to four of
  `header:<name>`, `query:<name>`, `json:<pointer>`, and `form:<name>`.
  Transport-owned headers such as `Host`, `Content-Length`, and
  `Content-Type` are refused. The issuance response, every exercise
  response, and the `capability.issued` audit event carry the targets.
- A Capability exercise requires `placements`, the item and target of each
  substitution the Broker makes, and returns only those items. A placement
  the Capability does not hold is denied with the reason
  `placement-not-targeted`, and `capability.exercised` records the
  placements. `/v1/meta` lists `capabilities.targets`.
- `GET /v1/organizations/{org}/projects/{project}/contract/revisions/{revision}`
  returns one stored Contract revision, active or not, with its content hash
  and semantics version. It needs `contract.read`. SDK:
  `getContractRevision()`. `/v1/meta` lists `contracts.revision-by-id`.

### CLI

- `varlatch self-update` replaces the CLI with a release's single-file
  build, as installing it by hand does: it downloads
  `varlatch-cli-<version>.cjs` and `SHA256SUMS`, checks the signature on
  `SHA256SUMS` with cosign when the release is signed, checks the file
  against it, shows what it verified, and asks before replacing the file
  it runs from. `--check` only reports whether a newer release exists
  (`--json` for scripts). It refuses a CLI run from a source checkout, and
  never installs an older release. With `--yes`, a release whose signature
  was not checked needs `--allow-unverified` as well. While the repository
  is private, set `GITHUB_TOKEN` or `GH_TOKEN`. An installation on the same
  host still upgrades with `varlatch upgrade`.
- `varlatch run --strict` starts the command only if the environment it
  would receive satisfies the active Contract. It retrieves everything in
  one request, applies Contract defaults only to items with no stored value
  (never to withheld ones), takes values from your shell only for names
  given with `--allow-inherited NAME`, and validates every value exactly as
  the command will receive it. Any violation (missing, withheld,
  parent-only, invalid, or a `${NAME}` reference left literal, and also no
  active Contract, no `contract.read`, or an unsupported semantics version)
  starts nothing and exits 78, listing every violation by name, never by
  value. The command receives `VARLATCH_RUN_CONTEXT`, which records what the
  server did and how each item was delivered. See
  [Strict startup](docs/reference/strict-startup.md).
- `varlatch run --strict --agent-safe` applies the same checks while the
  Agent receives Placeholders for Secrets. The operator's preflight
  validates each Secret without returning it (it needs `secret.reveal`),
  the Broker's Capability is issued against the state the preflight saw,
  and the Agent starts only if the Agent holds `secret.use`, every Secret
  is valid, and no Contract Secret would come from your shell.
  `--allow-inherited` cannot name a Secret in an agent-safe run.
- `varlatch run --redact` masks the Secrets delivered to the command in
  its stdout and stderr, which become pipes. Each occurrence, as written,
  JSON-escaped, percent-encoded, or in base64 or base64url, becomes
  `[REDACTED:<NAME>]`, and overlapping values become one marker. Output is
  matched as bytes, so binary output passes through unchanged unless it
  contains a Secret. Bytes that could be the start of a Secret wait for the
  command's next write and are never released on a timer: they are
  released unchanged when the output ends, and discarded if the run is
  interrupted. Values shorter than 8 bytes are not masked, and the run
  names them. stdin, signals, and the exit code pass through; the relative
  order of stdout and stderr is not kept. It works with `--strict`, refuses
  to start when stdout or stderr is a terminal, and cannot be combined with
  `--agent-safe`, whose Agent receives Placeholders, not Secrets. See
  [Output redaction](docs/reference/output-redaction.md).
- `varlatch scan --staged` checks what the next commit records, and
  `varlatch scan <path>...` checks build output, for the Secrets of the
  selected environment that your identity may retrieve, at their current
  and retiring versions. The values come from one disclosure, audited with
  `purpose: "scan"`, and stay in memory. The Git index is read, not the
  working tree, so a Secret staged and then edited or deleted is still
  found. Files are scanned as bytes, across line breaks, in the same
  encoded forms that `--redact` masks. Each finding names the file, line,
  column, item, version, and form, never the value or the line. A file
  over the size bounds, or one that cannot be read, is listed as not
  scanned, never as clean. The exit status is 1 for findings and 2 when
  some files were not scanned. `varlatch:allow NAME` markers and a baseline
  file of paths, items, and version IDs accept known occurrences, and
  `varlatch scan --install-hook` installs a pre-commit hook that runs the
  scan. See [Secret scanning](docs/reference/secret-scanning.md).
- `varlatch run --agent-safe` takes `--target NAME=kind:location`
  (repeatable) and `--omit NAME`. Every stored Secret needs one or the
  other. The Agent's environment gains `NODE_USE_ENV_PROXY=1`, so Node's
  `fetch` goes through the Broker, and `NO_PROXY` and `no_proxy` each gain
  the Broker's own address. The run reports blocked requests, stray
  Placeholders, and the inherited Secrets it removed, never values.
- `varlatch types --out <file.ts>` generates one TypeScript module from the
  active Contract Revision, or from `--revision <id>`: a type for every
  Contract item, a type of the non-sensitive items, and the Typed Accessor,
  a small runtime that reads `process.env`, converts values with the
  revision's Contract Semantics, and throws one error that lists every
  problem by item name, never by value. The module is self-contained, so the
  application needs nothing else. Generation needs `contract.read`, makes
  one request, fetches no values, rewrites the file only when it changes,
  and never writes through a symbolic link. `--check` exits 1 when the file
  is stale, for CI. A revision at Contract Semantics version 1 is refused,
  because version 1 defines no conversion. See
  [Type generation](docs/reference/type-generation.md).
- `varlatch run --export-context` gives the command `VARLATCH_RUN_CONTEXT`
  from a default run, with `mode: "exported"`, so the Typed Accessor can
  check requiredness for the environment and tell withheld items from absent
  ones. The run is otherwise unchanged. It needs `contract.read` and an
  active Contract, and fetches the Contract Revision before any Secret is
  disclosed. The context always describes the values the command receives:
  the run checks that the configuration and the disclosure of its Secrets
  saw the same state (the same `stateDigest`), and when a write, rotation,
  deletion, or Contract activation lands between the two requests it makes
  both again, up to three times in all, each time an audited disclosure. If
  they never agree, it starts nothing and exits 1. A run without the flag
  makes the same two requests as before and checks nothing.
- When a signal ends the command, `varlatch run` exits with 128 plus the
  signal's number, as a shell reports it, in every mode: 130 for SIGINT
  (Ctrl-C), 129 for SIGHUP, 131 for SIGQUIT, 139 for SIGSEGV. Before, every
  signal except SIGKILL gave 143, the status for SIGTERM, so a run
  interrupted with Ctrl-C looked like a run that was stopped.
- `varlatch run` forwards SIGHUP, SIGQUIT, SIGUSR1, and SIGUSR2 to the
  command, as well as SIGINT and SIGTERM, and keeps running until the
  command ends. A service manager can now reload a service it starts
  through `varlatch run` (`ExecReload=kill -HUP $MAINPID`), and a log
  rotation signal reaches the service. On Windows only SIGINT and SIGTERM
  are forwarded.

### Upgrading

Database schema: migrations 21 and 22.

- From 0.10.0 or 0.10.1: download `varlatch-cli-0.11.0.cjs` from the
  `v0.11.0` release, check it against `SHA256SUMS`, and run `node
  varlatch-cli-0.11.0.cjs upgrade 0.11.0 --dir /YOUR/COMPOSE/DIRECTORY
  --bek-file /YOUR/BEK --kek-file /YOUR/ROOT-KEK`. The upgrade captures and
  verifies an archive while the installation keeps serving, applies
  migrations 21 and 22, and completes only once the new release passes its
  health gate.
- From 0.8.0 or 0.9.0: the same command. As for 0.10.0, the archive is taken
  with the installation briefly paused, so plan a short maintenance window.
  From the published 0.7.0, the offline path described under 0.8.0 still
  applies with this CLI.
- Then replace the host CLI with `varlatch-cli-0.11.0.cjs`. Agent-safe runs
  need the 0.11.0 CLI and server together (see below).
- 0.11.0 restores archives from 0.7.0 (migrations 16 and 18), 0.8.0
  (migrations 18 and 19), 0.9.0 (migrations 19 and 20), 0.10.0 and 0.10.1
  (migration 20), and builds made between 0.10.1 and 0.11.0 (migrations 21
  and 22).

The changes below need attention when you upgrade.

- **`varlatch run` exits 130, not 143, when interrupted with Ctrl-C.** Any
  signal that ends the command now gives 128 plus its number. SIGTERM still
  gives 143 and SIGKILL 137. A script that looks for 143 to detect an
  interrupted run should look for 130, or for any status above 128.
- **SIGHUP, SIGQUIT, SIGUSR1, and SIGUSR2 sent to `varlatch run` reach
  the command.** Before, they ended `varlatch run` itself and left the
  command running without it. A command that does not handle one of them
  now ends by it, with 128 plus its number.
- **Agent-safe runs need targets.** A run in which a stored Secret has
  neither `--target` nor `--omit` does not start; add
  `--target NAME=header:authorization` (or `query:`, `json:`, `form:`) for
  each Secret the Agent uses, and `--omit NAME` for the rest. Requests that
  relied on substitution into a `text/*` body, or into a header not known in
  advance, have no replacement.
- Agent-safe runs need a 0.11.0 server and CLI together. varlatchd refuses
  to issue a Capability without targets, naming CLI 0.11.0, and a 0.11.0
  CLI refuses an older server. A Capability issued before the upgrade has no
  targets and is refused at its next exercise with the reason
  `capability-without-targets`; restart the agent-safe run with the new
  CLI. Revocation and expiry work as before. The CLI refuses an older server
  for every agent-safe run, including one with no Secrets, because removing
  inherited Secrets relies on the server's account of the active Contract.
- `--target` and `--omit` must name Secrets stored in the environment. A
  name that is unknown, not stored there, or not a Secret is a usage error,
  and nothing starts.
- A Secret with a `json:` or `form:` target constrains every request that
  carries its Placeholder: if such a request has a body, it must be a valid
  body of that kind (a matching `Content-Type`, UTF-8, no
  `Content-Encoding`), even when the Placeholder is only in a header.
  Otherwise the Broker answers `403`. Give body targets only to Secrets the
  Agent sends in bodies.
- With an active Contract, an agent-safe run needs `contract.read`, to know
  which inherited names are Secrets. Without it the run does not start.
- Responses to substituted requests change on the wire: the request asks
  for identity content without `Range`; a response that is coded, has no
  length, or is over 2 MiB arrives chunked and uncoded, without validators
  or digests; a coding other than `gzip`, `deflate`, or `br` is a `502`. A
  substituted response is cut off after 64 MiB of decoded content or 120
  seconds without data from the destination, so long-polling and
  server-sent events streams need a heartbeat more often than that.
- A Node Agent that set `HTTPS_PROXY` and used `fetch` for an allowed
  destination now gets the Broker's `CONNECT` refusal instead of reaching
  the destination directly with the Placeholder. Send absolute-URI requests
  to the Broker instead. With `--agent-network strict`, Node's `fetch` to
  other destinations is now blocked like other traffic, except for hosts
  your shell's `NO_PROXY` or `no_proxy` exempts: those exemptions are kept
  and still bypass the Broker. The run adds only the Broker's own address,
  and a spelling your shell did not set becomes that address alone.
- Every `varlatch run`, including a default one, now removes a
  `VARLATCH_RUN_CONTEXT` inherited from an outer run. This is the one change
  to a default run. The name is reserved: the server refuses a Contract item
  or a stored value called `VARLATCH_RUN_CONTEXT`.

- A disclosure or Capability exercise whose references are nested now
  records one `value.disclosed` event with `mode: "reference-expansion"` per
  reference level, instead of one for all levels.
- The upgrade drops existing environment-name mapping entries (a new schema
  migration). Contract revisions are unchanged: they store environment IDs,
  not names. Audit history keeps its `contract.varlock_mapping_set` and
  `contract.varlock_mapping_removed` events. Backups taken with 0.10.0 or
  0.10.1 restore into this release and are migrated forward.
- Existing projects keep version 1 rules. To adopt version 2, push with
  `varlatch contract push --semantics latest` and review the activation,
  which shows the version change.
- Validation results can change for values that contain references: they
  are now checked as delivered, and a reference that stays literal makes the
  report invalid. The validation report gains an `unresolved` list.
- A `.env.schema` with comments after values gives different defaults when
  pushed with this release's CLI. Review the activation's changes before
  activating. A file that uses `forEnv(...)` must switch to `env(...)` or
  `tier(...)` first.

## 0.10.1 (2026-09-27)

### Fixed

- A restore now leaves the whole installation running. Before, it started
  only the database, varlatchd, and Convex, so after restoring onto a stopped
  or new host the dashboard and the ingress proxy stayed down until you ran
  `docker compose up -d`, and `varlatch doctor --gate` failed. When restore
  finishes it now points you to `varlatch doctor` and a fresh archive. On a
  slow host it no longer reports that not every service started when
  varlatchd's health check is still recovering from the restore.
- Installations that use the tailnet ingress with secrets in files no longer
  print `The "VARLATCH_RUNTIME_PASSWORD" variable is not set` on every
  Compose command.
- `varlatch upgrade --release-dir` no longer says it is fetching the release
  from GitHub. It reads only the files in that directory.
- `varlatch upgrade` now runs the new release's own upgrade gate when Docker
  runs in a user namespace, as rootless Docker does. It copied that
  release's CLI out of the running varlatchd container, which fails there
  because Docker cannot remount the container's read-only secret files, and
  quietly used the gate of the CLI you ran instead. It now copies the CLI
  from varlatchd's image.

### Upgrading

No database migration: 0.10.1 uses migration 20, like 0.10.0.

- From 0.10.0: download `varlatch-cli-0.10.1.cjs` from the `v0.10.1`
  release, check it against `SHA256SUMS`, and run `node
  varlatch-cli-0.10.1.cjs upgrade 0.10.1 --dir /YOUR/COMPOSE/DIRECTORY
  --bek-file /YOUR/BEK --kek-file /YOUR/ROOT-KEK`. Then replace the host CLI
  with `varlatch-cli-0.10.1.cjs`.
- From 0.8.0 or 0.9.0: follow the 0.10.0 instructions below with the 0.10.1
  CLI and version.
- 0.10.1 restores everything 0.10.0 restores, and archives from 0.10.0.

## 0.10.0 (2026-09-25)

**Before upgrading:** validation changed. `varlatch validate` and the
dashboard now evaluate only the items the caller may read, and report the
rest as not evaluated. The CLI then prints `INCOMPLETE` and exits with a new
code, `2`, where it used to report a verdict. CI jobs that validate with an
identity lacking `secret.reveal` or `config.value.read` need those actions
granted, or must treat exit code `2` as incomplete. See Security and
Upgrading below.

### Project

- Varlatch is open source: AGPL-3.0-or-later for the secret store daemon, the
  dashboard, and the dashboard backend functions, and Apache-2.0 for
  everything else. See [`LICENSE`](LICENSE).
- Vulnerabilities are reported privately, as [`SECURITY.md`](SECURITY.md)
  describes.

### Security

- Validation no longer reveals anything about values you cannot read. Before,
  anyone who could see an environment could validate it and learn whether
  each value, Secrets included, passed its contract checks. Now each check
  needs the right to read what it describes: `secret.reveal` for Secrets
  (including any Tailnet Requirement), `config.value.read` for other values,
  and `config.metadata.read` to report missing items. `secret.use` alone is
  not enough.
- Items you cannot read are listed as not evaluated, with the permission they
  need, and an environment is reported as valid only when every item was
  checked. `varlatch validate` prints `INCOMPLETE` and exits with a new code,
  `2`, in that case; `1` still means invalid. The dashboard shows
  valid, invalid, or incomplete.
- Every decryption for validation is recorded in the audit log first
  (`secret.validated` and `value.validated`, naming the item versions). The
  results themselves are never logged.

### Self-hosting

- `varlatch setup` creates an installation interactively or from flags:
  generated secrets kept in files rather than environment variables, an
  escrow of the root key, and a choice of access. **Public** gets HTTPS
  certificates automatically, **tailnet** serves HTTPS on your Tailscale
  network only, and **external** sits behind your own proxy.
- `varlatch adopt` brings an existing installation under the same
  management, step by step and reversibly.
- `varlatch doctor` checks an installation's health without changing
  anything. `varlatch upgrade` completes only when the new release passes its
  health gate, and refreshes the access overlays the installation uses.
- The dashboard reaches its live backend on the same origin (`/convex`), so an
  installation needs one public address. The dashboard and the API keep
  working while the live backend is down, and fail fast instead of hanging.
- The Coolify deployment is generated from the canonical Compose files, and
  each service receives only its own secrets.

### Backups

- Backups no longer pause the service: the secret store keeps serving while a
  consistent snapshot is taken.
- Archives hold the secret store only. The dashboard backend is rebuilt on
  restore instead of restored, which makes archives smaller and restores
  simpler.
- API clients, the CLI, and the dashboard wait out maintenance windows and
  say so, instead of failing.

### Releases

- Images for linux/amd64 and linux/arm64, each with a provenance attestation
  and an SBOM. Releases from the public repository sign the images and
  `SHA256SUMS`; [verifying a release](docs/operations/verify-release.md)
  explains how to check.
- `THIRD-PARTY-NOTICES.md` lists every third-party component with its
  license, in each image and release.
- Smaller images: the daemon image no longer ships test tooling, and the
  deploy image installs only runtime dependencies.
- `pnpm dev:up` runs the whole stack from a checkout, with synthetic data.

### Fixed

- The values editor commits against the versions you reviewed. Before, when
  another client changed a value while the review dialog was open, the
  dashboard's live update made your commit overwrite that change without a
  conflict. Now it is rejected as changed since review, and your draft is
  kept.

### Upgrading

Releases now come from `varlatch/varlatch` on GitHub. Database schema:
migration 20.

- From 0.8.0 or 0.9.0: download `varlatch-cli-0.10.0.cjs` from the `v0.10.0`
  release, check it against `SHA256SUMS`, and run `node
  varlatch-cli-0.10.0.cjs upgrade 0.10.0 --dir /YOUR/COMPOSE/DIRECTORY
  --bek-file /YOUR/BEK --kek-file /YOUR/ROOT-KEK`. The upgrade captures and
  verifies an archive before applying migration 20, and completes only once
  the new release passes its health gate. That archive is still taken the
  old way, with the installation briefly paused, because online capture
  needs 0.10.0 to be running; plan a short maintenance window.
- From the published 0.7.0: the offline path described under 0.8.0 still
  applies with this CLI.
- Then replace the host CLI with `varlatch-cli-0.10.0.cjs`.
- Installations set up by hand keep working as they are. `varlatch doctor`
  lists them as not adopted, and `varlatch adopt` moves them to managed
  configuration one reversible step at a time.
- 0.10.0 restores archives from 0.7.0 (migrations 16 and 18), 0.8.0
  (migrations 18 and 19), 0.9.0 (migration 19), and builds made between
  0.9.0 and 0.10.0 (migration 20).

CI jobs that run `varlatch validate` with an identity that lacks
`secret.reveal` or `config.value.read` on the environment now get exit code
`2` (incomplete) instead of a verdict. Grant the identity those actions if it
should validate every item.

## 0.9.0 (2026-09-23)

### Machine identities

- Revoke individual service and OIDC credentials of a machine identity,
  including your own, and list credential metadata.
- Retire an identity, revoking all of its credentials in one transaction,
  and reactivate it later; its credentials stay revoked. Identities are never
  deleted.
- Rename identities; the audit log records the old and the new name.
- Last-used times for credentials and identities.
- CLI: `varlatch identity list|rename|retire|reactivate` (retiring requires
  `--confirm <name>`) and `varlatch credential list|revoke`. The dashboard's
  Machines tab has the same actions.

Database schema: migration 19.

### Backup operations

- The operator CLI is a release asset, `varlatch-cli-0.9.0.cjs`: one file,
  Node 22 or newer, no checkout or build. The varlatchd image carries the same
  file at `/opt/varlatch/varlatch.cjs`.
- The reference host job verifies every archive right after capture, and a
  failed check fails the run.
- The remote-copy warning appears only when the latest remote check failed
  or none passed within 30 days.
- Reference systemd tooling (`infra/host-backup`) takes its scripts and CLI
  from the running release, so upgrades need no host step.
  `verify-remote.sh` verifies the remote copy periodically.
- The SDK retries `503 MAINTENANCE` responses and honors `Retry-After`.
- PostgreSQL's healthcheck probes over TCP, closing a first-boot race, and
  the dashboard and Tailscale containers gained healthchecks.

### Upgrading

- From 0.8.0: download `varlatch-cli-0.9.0.cjs`, check it against
  `SHA256SUMS`, and run `node varlatch-cli-0.9.0.cjs upgrade 0.9.0 --dir
  /YOUR/COMPOSE/DIRECTORY --bek-file /YOUR/BEK --kek-file /YOUR/ROOT-KEK`.
  The upgrade captures and verifies an archive before applying migration 19.
- From 0.7.0: the offline path described under 0.8.0 applies unchanged with
  this CLI.
- Then replace the host CLI with `varlatch-cli-0.9.0.cjs`. With the reference
  host tooling, reinstall `run.sh` and `verify-remote.sh` from this release
  once; later releases update them automatically.
- 0.9.0 restores archives from 0.7.0 (migrations 16 and 18) and 0.8.0
  (migration 18).

## 0.8.0 (2026-09-22)

### Installation backup and recovery

- Encrypted backups that only the operator can create, standalone
  verification, delivery to S3-compatible storage, and restore onto a fresh
  host.
- A restore stays isolated through daemon failures and host restarts, and an
  interrupted restore can be retried.
- The Installation settings page shows delivery and verification for each
  archive.
- Verification checks integrity, compatibility, and that the keys match. It
  does not load the dumps, so it is no substitute for a restore rehearsal
  against your own storage.

### Upgrading

- Keep the root key and a separate backup encryption key off the host.
  Recovery needs both keys, the archive, and a compatible release.
- Upgrade with the 0.8.0 CLI. From the published 0.7.0 (migration 16), the
  upgrade takes an offline capture: services stay stopped until it succeeds,
  so plan downtime. A source-built 0.7.0 at migration 18 takes an ordinary
  capture. Other versions are refused. The target schema is migration 18, on
  PostgreSQL 17.
- Both Compose variants need the shared `varlatch-state` volume and the
  Convex supervisor file.
- Turn off automatic deployments that change the schema, for example in
  Coolify. The old unencrypted `pg_dumpall` job is removed; existing dump
  volumes are kept.
- To retry a failed upgrade, restore the original archive. Never run older
  binaries against a database that has been migrated forward.

See [backups and recovery](docs/operations/backup.md) and the
[first-time B2 setup](docs/operations/backup-b2.md).

## 0.7.0 (2026-09-17)

- **Sync Targets.** varlatchd pushes an environment's configuration to other
  platforms, so a rotation reaches every place that uses the value. A
  platform connection authenticates once per account; a sync target binds one
  environment to one destination as an explicit, audited disclosure, allowed
  only for someone who may read those values.
- Pushes converge on the destination's state, deletions are opt-in, and a
  periodic repair pass fixes drift.
- Adapters for GitHub Actions (encrypted secrets), Coolify (host-pinned, with
  optional redeploy), and Convex. There is deliberately no generic
  push-to-URL.
- Sync is opt-in at every level. `VARLATCH_SYNC=off` disables it for an
  installation, and `varlatch sync push` pushes from the CLI where the server
  may not reach out.
- Dashboard: integrations per environment with delivery state per value, and
  connections per organization.

## 0.6.0 (2026-09-16)

- Roles, groups, teams, requirements, and audit webhooks can be edited in
  place, protected against concurrent edits, with the old and new values in
  the audit log. Editing a role updates every grant that uses it.
- Changing a grant replaces it atomically, and authorization audit events
  record the facts each decision used.
- Search configuration item names across projects. Search matches names only,
  never values, and only in environments you may read.

## 0.5.0 (2026-09-16)

- **Rotation without downtime.** A rotated secret keeps its previous value
  available alongside the new one for a grace period.
- **Custom roles, groups, and teams.** A role is a named set of actions, a
  group a set of identities, and a team a group that owns projects. All of
  them resolve to plain grants, so access stays default-deny.

## 0.4.0 (2026-09-16)

- OIDC sign-in for CI, with GitHub Actions supported out of the box.
- Time limits and use budgets for service credentials.
- Signed audit webhooks.
- Value references (`${NAME}`), expanded on the server.
- Escrow for the root key: a passphrase-protected export, or k-of-n shares.
- An MCP server, `@varlatch/mcp-server`, read-only by default.
- The dashboard updates live from the audit stream.

## 0.3.1 (2026-09-09)

- `varlatch run --agent-metadata`: the broker gives an agent a read-only
  credential, valid for at most an hour, to read configuration metadata,
  revoked when the run ends.

## 0.3.0 (2026-09-09)

- **The credential broker.** `varlatch run --agent-safe` starts an agent with
  placeholders and no Varlatch credential. A local broker substitutes the real
  values only in requests to allowed destinations, and varlatchd authorizes
  and audits every use before decrypting anything.
- The dashboard lists and revokes the capabilities agents hold.

## 0.2.0 (2026-09-09)

- The complete dashboard: changes applied as one set, explicit disclosure of
  secrets, a matrix of values per environment, access management for people
  and machines, the audit timeline, the contract editor, a command palette,
  passkey management, and a getting-started checklist.
- Grants scoped to a single environment.

## 0.1.0 (2026-09-08)

The first release:

- The encrypted secret store, with `kek verify` for the root key.
- Passkey-only sign-in, with bootstrap, recovery, and invitations as
  enrollment links.
- Grants and requirements, including retrieval restricted to your Tailscale
  network.
- Configuration contracts, managed in the dashboard or kept in the
  repository, with validation.
- The append-only audit log with NDJSON export.
- The `/v1` API, the SDK, and the CLI, including sign-in through the browser.
- The dashboard, with its live backend on Convex.
- Deployment with Docker Compose or Coolify, and digest-pinned release images.
