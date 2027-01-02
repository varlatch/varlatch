# Integrations: pushing values to GitHub Actions, Coolify, and Convex

An integration pushes one environment's values to a platform that keeps
its own copy: the Actions secrets of a GitHub repository, the environment
variables of a Coolify application or service, or those of a Convex
deployment. After
that, every change and rotation in the environment reaches the platform
without anyone re-entering it.

You set one up in two parts:

- A **connection** holds one credential for one platform account or
  instance. Create it once, under **Connections** or while adding an
  integration. Several integrations can share it.
- An **integration** pushes one environment to one destination through a
  connection. Press **Add integration** on the environment's or the
  project's **Integrations** tab: pick the connection, the place, and the
  values, then check what will leave Varlatch.

Managing connections and integrations needs `config.sync.manage`. Adding an
integration also needs the authority to disclose what it pushes:
`secret.reveal` for Secrets and `config.value.read` for the other items
(both, on the whole environment, for "Everything, now and later"). The installation must
allow outbound sync; see [`sync`](../self-hosting/configuration.md#sync).

## Varlatch checks the credential first

Before it saves anything, Varlatch asks the platform whether the credential
works: when you create a connection, when you replace its credential (once
for every integration that uses it), and on the review step of a new
integration, against the destination you chose. When the check fails, the
dialog says what is wrong and which part to fix. You can still go ahead
(**Save anyway**, **Add it anyway**), for example for a GitHub environment
you have not created yet.

A platform cannot show whether a credential may write without a write, so
a passed check means Varlatch can reach the destination and read it; the
first push confirms the rest. If it fails, the integration says so, and
the connection shows **Credential rejected** with a **Replace credential**
button.

## GitHub Actions

A GitHub connection authenticates in one of two ways:

- **Through your organization's GitHub App** (below). Varlatch issues a
  token for each push, limited to one repository and valid for an hour.
  Nothing expires with a person, and nothing breaks when someone leaves.
- **With a personal access token**, which a person creates and which can
  expire. It is quicker to set up, and works where you may not register
  Apps.

### Through a GitHub App

Each Varlatch organization has at most one GitHub App, registered on the
GitHub account it pushes to. Varlatch keeps the App's private key,
encrypted, and stores no token: for each push, check, or listing, it asks
GitHub for a token limited to that use.

| Use | Repositories | Permissions |
| --- | --- | --- |
| Push | the destination | Secrets (or Environments) read and write, Metadata read |
| Check a destination | the destination | Secrets (or Environments) read, Metadata read |
| Check the connection, list repositories | the whole installation | Metadata read |

**Register the App.** Under **Connections**, press **Add connection**, then
**GitHub Actions**, **With a GitHub App** and **Continue**: choose the GitHub organization (or your personal account) and press
**Continue to GitHub**. GitHub shows its form to create the App, filled in
by Varlatch: secrets and environments (read and write) and metadata
(read), no webhook, private. Press **Create GitHub App**, and GitHub sends
you back to Varlatch.

- On an organization, only an owner, or a member allowed to manage its
  GitHub Apps, can register one. If GitHub says you don't have permission
  and offers to create the App for your own account, stop there: that App
  can only be installed on your account, not on the organization. If it
  happens anyway, Varlatch keeps nothing, says so, and links to where you
  delete the App on GitHub.
- Registering needs this installation's public address over HTTPS
  ([`public_url`](../self-hosting/configuration.md#public_url)), or a
  loopback address in local development: GitHub sends the browser back
  there.
- The link GitHub sends you back with works once, for an hour. Opening
  it again (a refresh, for example) says whether the registration
  finished and names the organization's App when there is one: keep
  that App. Only when the page says the registration did not finish,
  and the organization has no GitHub App in Varlatch, may GitHub still
  have created one: delete that App on GitHub under **Settings**,
  **Developer settings**, **GitHub Apps**, then start again.

**Or import one.** If an owner registered the App, **I already have an App**
on the same dialog takes
its App ID and a private key (the `.pem` file GitHub downloads under the
App's **Credentials**, **Key pairs**, **New key**). Varlatch checks the
pair with GitHub before keeping it. The App needs Secrets and
Environments (read and write) and Metadata (read). It may hold more, and
the audit log names the extra permissions, but the stored key keeps
everything the App holds: Varlatch limits each token it issues, not the
key. Give the App no more than it needs.

**Install it, then connect the installation.** On GitHub, install the App
on the account (**Install on GitHub** links there) and choose the
repositories Varlatch should push to. Back in Varlatch, **Connect an
account** creates a connection for it. The connection's owner is the
installation's account, and its integrations can push only to the
repositories the installation includes. To push to another repository,
add it to the installation on GitHub; if you are not an owner there,
GitHub sends your change to an owner to approve, and the repository is
listed once it is reachable.

**Rotate the key.** Under **GitHub App**, **Rotate key**: on GitHub, open
the App's settings, **Credentials**, **Key pairs**, **New key**, then give
Varlatch the new `.pem`. Varlatch checks it with GitHub first, then
switches every integration on the App's connections to it at once,
paused and disabled ones included. That is a new disclosure for each of
them, so you need the authority to disclose what each pushes; if you
lack it for one, nothing changes. Once Varlatch confirms, delete the old
key on GitHub. An App connection has no credential of its own: its
**Rotate the App's key** button leads here. It never shows an expiry.

**Remove the App.** **Remove App** removes the App you confirmed (if
another one replaced it meanwhile, nothing changes) and revokes every
connection on it at once: their integrations are disabled and keep their destinations, and
Varlatch deletes the key. The App stays on GitHub; delete it there,
under the App's **Advanced** settings, if you no longer need it.

The audit log records the App's registration or import (and a refused
registration, with why), each listing of its installations, each key
rotation with the integrations it re-authorized, and its removal with
the connections it revoked; never the key. A token Varlatch issues is not
logged on its own: the push, check, or listing that used it is.

### With a personal access token

| Field | What to enter |
| --- | --- |
| Owner | The user or organization in `github.com/<owner>`. |
| Access token | A fine-grained personal access token, below. |
| Repository | On the integration: pick it from the repositories the token can see in the owner, or type its name, without the owner. |
| GitHub environment | Optional. Empty writes repository secrets; a name writes the secrets of that environment, which must already exist in the repository's settings. |

Create the token on GitHub under **Settings**, **Developer settings**,
**Personal access tokens**, **Fine-grained tokens**, **Generate new token**:

1. **Resource owner**: the owner you enter in Varlatch. An organization can
   require approving the token before it works.
2. **Repository access**: **Only select repositories**, and pick the ones
   you push to.
3. **Repository permissions**: **Secrets: Read and write** for repository
   secrets, **Environments: Read and write** for environment secrets.
   GitHub adds **Metadata: Read-only** itself.
4. **Expiration**: when the token expires, pushes stop with "Credential
   rejected" until you replace it under Connections. Varlatch shows the
   date GitHub reports: in the check while you create or replace the
   credential, and on the connection once it has used the token. From two
   weeks ahead it warns on the connection and on every integration that
   uses it, and a dialog asks before saving a token that expires within
   two weeks. A token without an expiry gets no date: GitHub reports none.

To push to another repository later, add it to the token's repository
access on GitHub; the token stays the same, so use **Check again** on the
review step instead of replacing it. A classic token with the `repo` scope
works too, but it reaches every repository you can.

GitHub never returns secret values, so Varlatch cannot read them back; its
periodic repair writes them again instead.

## Coolify

| Field | What to enter |
| --- | --- |
| Instance URL | The address of your Coolify instance, with `https://` and nothing after the host: `https://coolify.example.com`. |
| API token | A Coolify API token, below. |
| Application or service | On the integration: an application, or a service (a one-click service or a Docker Compose stack), below. |
| Application UUID | For an application: pick it from those of the token's team, or paste the last part of its address in Coolify (`…/application/<uuid>`). |
| Service UUID | For a service: pick it, or paste the last part of its address in Coolify (`…/service/<uuid>`). |
| Build time | For an application: whether the variables exist during the build. Values compiled into a build (`VITE_*`, `NEXT_PUBLIC_*`) need it, and then end up in image layers. |
| Names Coolify resolves | Optional, for an application: names whose values point at Coolify itself, such as `{{team.GITHUB_TOKEN}}` or `$SOURCE_COMMIT`. See [Values Coolify resolves](#values-coolify-resolves). |

Then, in Coolify:

1. Turn on **API access** if it is off: **Settings**, **Advanced**, **API
   and MCP**. If **Allowed API IPs** is set, add the address Varlatch's
   server connects from.
2. Create the token under **Keys & Tokens**, **API Tokens**, logged in as an
   admin or owner of the team that holds the application. Coolify limits
   team members to read-only tokens.
3. Give it the **Read** and **Write** permissions, and **Deploy** when the
   integration redeploys after changes. Check the selected permissions
   before you create it: in some versions, ticking Deploy clears the
   others.
4. Add **Read sensitive** if Varlatch should read values back. Without
   it, Coolify lists variables without their values: Varlatch's periodic
   repair then writes every value again instead of fixing only what
   changed, `varlatch sync check` reports those values as not compared,
   and a service's compose file cannot be checked (below).
   [Moving an application in](../move-an-app-in.md) takes over only
   variables whose values Coolify returns, so give the token **Read
   sensitive** (or use a root token) on a team admin's or owner's
   account. Coolify then returns values, except for a variable marked to
   be shown once, which stays locked. A variable without a readable value cannot be moved in:
   the plan lists it as withheld from the token or locked. When no
   variable qualifies, the plan stops with "Nothing in this application
   can be moved in" (`VALIDATION_FAILED`, reason `nothing-to-adopt`). A
   token without **Read** stops the plan earlier, saying it lacks a
   permission (reason `platform-read-failed`, read reason
   `ability-denied`).

A Coolify token reaches every application and service of its team, so one
connection per instance is the honest unit. Create a token for Varlatch
alone, so you can revoke it on its own.

### Services

A Coolify service runs several containers from one compose file, and its
variables belong to the whole service: Coolify writes them into one `.env`
that every container loads, its bundled databases included. An integration
with a service therefore discloses each value to every container of the
service, and to any container added later; the review step lists today's.

- **Names Coolify sets itself** cannot be pushed to a service:
  `SERVICE_FQDN_*`, `SERVICE_URL_*`, `SERVICE_NAME_*`, and `COOLIFY_*`.
  An explicit list that names one is refused; with **Everything, now
  and later**, exclude them. A name the compose file binds to a Coolify value
  (`DB_PASSWORD: ${SERVICE_PASSWORD_POSTGRES}`) is Coolify's too: the
  integration reports it and never writes or deletes it.
- **Passwords Coolify generated** (`SERVICE_PASSWORD_*`, `SERVICE_USER_*`
  and the like) may be pushed. A database usually reads its password only
  when it first starts, so changing one later can cut the link between
  the database and the containers that use it.
- **Restart after changes** restarts the whole service, its databases
  included; Coolify queues it. It is off unless you turn it on.
- **Removing a name** deletes the variable once. When the compose file
  references the name, Coolify creates it again at its next start (with
  the compose file's default, or empty), and Varlatch leaves it there
  rather than delete it on every repair. It does the same when it cannot
  read the compose file. The integration card notes such names.

With **Read sensitive**, Varlatch also reads the service's compose file on
every push and notes, on the integration card, what it finds for the names
it pushes: a container whose compose file sets the name to another value,
which wins over the pushed one; a name no container uses; or a form it
does not read. These are hints from the compose file, not proof of what a
container does with a value, and they never fail a push. Only names,
container names, and these verdicts leave the compose file; Varlatch
stores nothing else from it.

### Values Coolify cannot carry

Varlatch writes every value to Coolify as literal and multiline, so
Coolify puts it in single quotes in the `.env` it deploys instead of
expanding `$` or cutting it at `#`. A variable Varlatch manages that is
stored without those settings (one written before, or by hand) is written
again on the next periodic repair, even when its value already matches.
What that format cannot carry, or what Coolify would change on the way,
is not pushed, even when Coolify already holds that value: the integration
reports the name and the reason, keeps what Coolify has, and the other
values still go.

- leading or trailing whitespace, a trailing line break included (Coolify
  removes it);
- a single quote, or a trailing backslash (they break the single-quoted
  `.env`);
- `{{team.…}}`, `{{project.…}}`, `{{environment.…}}`, `{{server.…}}`, or
  `{{vault.…}}` (Coolify replaces them with its shared variables; for an
  application, list the name for Coolify to resolve, below);
- a JSON object or array containing `$`, ` #`, or a line break (Coolify
  writes JSON unquoted);
- for a service, a `$`, unless Varlatch read the service's compose file
  (with **Read sensitive**) and found that it does not copy the value into
  a container's settings, where Docker Compose expands it: a default
  (`${NAME:-default}`), another name's value (`OTHER: ${NAME}`), an empty
  value, or a bare `- NAME` in a list.

A name that is not pushed is no failure: the integration shows **Some
values not sent**, with each name, its reason and its fix, and keeps pushing the
others. It does not stop, and does not retry on its own; a changed value,
or the next periodic repair, checks it again.

### Values Coolify resolves

Some values are meant for Coolify to interpret: `{{team.GITHUB_TOKEN}}`
points at a team shared variable, and `$SOURCE_COMMIT` at the commit
Coolify builds. Varlatch cannot tell those from a password that happens to
contain `$` or `{{`, so it never guesses. For an application, list the
names under **Names Coolify resolves** (or **Let Coolify resolve it** on a
held name): Varlatch then stores them the way Coolify stores a variable
created in its own interface, neither literal nor multiline, and Coolify
resolves them as it does its own. Every other value is still stored as
text.

What Varlatch promises for such a name is Coolify's own interpretation of
the stored text, nothing about the value Coolify puts in its place. It
still refuses what would change on the way besides that interpretation:

- leading or trailing whitespace;
- a line break (the value is written unquoted, where it ends the line);
- a carriage return, a tab, a backslash, or a single or double quote
  (Coolify escapes them);
- ` #` (it starts a comment);
- a JSON object or array (Coolify writes JSON as it is);
- `{{vault.…}}` (a linked secret manager, which Varlatch does not cover).

Varlatch's own references are expanded first, so to hand Coolify
`${NAME}`, write `$${NAME}`. A variable already stored that way is left as
it is; one stored as literal text is changed to Coolify's form at the next
periodic repair (within six hours). Services do not take this option.

### Letting a member move an application in

[Moving an existing Coolify application](../move-an-app-in.md) into a new
environment reads its variables with the connection's credential and
makes the people who can read that environment able to read them. An
admin can plan a move directly. A member can plan one only through an
**import allowance**: an admin's approval of one exact move, used once.
The guide shows the steps in the dashboard; this section has the rules
and the API.

An import allowance names the connection, the application, the project,
and the new environment's name and tier. Only an organization admin can
create one (a member is refused whatever their grants), with an admin's
move authority, from a dashboard session, approved with a passkey every
time; it cannot be created from the CLI or with a machine credential.
When it is created, Varlatch records who would be able to read the new
environment's values: each person and machine identity that could reveal
them, use them, or manage the environment's integrations, and whether a
Tailnet requirement conditions that. The approval covers that list, and
says that the move leaves an integration that keeps pushing the
environment's values to the application, writing over its variables,
until someone stops it.

A member who holds `config.sync.import` on the project then plans the
move with only the allowance's id
(`POST /v1/organizations/{org}/projects/{project}/moves` with
`{"allowanceId": "..."}`); everything else comes from the allowance.
Before the application is read, and again before the plan is staged,
Varlatch checks that the allowance exists in this project, is not
revoked, expired or used, and that the list of who could read the values
is not wider than the one approved. A grant, a role or a member added
since, a new kind of access for someone already on the list, a
Tailnet requirement the approval counted on removed or changed, or a
security control set to a looser mode makes it wider: the plan is
refused with `ALLOWANCE_AUDIENCE_CHANGED`, and an admin creates a new
allowance. A narrower list is accepted, including access that a further
Tailnet requirement now conditions. Planning does not use the allowance.

The handover (`POST .../moves/{move}/handover`) checks the allowance and
the list again: before it reads the application, where a change refuses
it with the same errors and leaves the move planned, and in the write
after the read, where a change invalidates the move (`MOVE_CHANGED`,
reason `allowance-ended` or `audience-changed`). A handover that goes
through uses the allowance up, first, before it creates anything.

An allowance expires 30 days after it is created and is never extended.
Admins list a project's allowances (with each identity on the list) and
a connection's, and revoke one that is not used yet; a member holding
`config.sync.import` lists the project's, with counts only. A member
lists and reads back the moves they planned through an allowance, hands
them over, discards them, and undoes them while the move's integration
is still the one the move created.

`config.sync.import` is in the admin role and implies nothing else: it
does not let anyone manage connections or integrations, read values, or
create environments outside such a move. It is granted on an
organization or a project, never on environments or a team (such a
grant is refused, and a role that a team-scoped grant names never
carries it there), since the move creates the environment.

## Convex

| Field | What to enter |
| --- | --- |
| Deployment URL | `https://<name>.convex.cloud` for Convex Cloud, as shown in the deployment's settings, or the origin of a self-hosted backend. |
| Deploy or admin key | Convex Cloud: a deploy key for that deployment, generated in its settings in the Convex dashboard. Self-hosted: the backend's admin key. |

A key works for one deployment only, so each deployment is its own
connection, and the deployment is the destination: the integration has
nothing more to fill in. A production and a development deployment have
different keys. The key must be allowed to change environment variables; a
read-only key fails the check. A self-hosted backend from before March 2025
has no key check at all: the check then reports the deployment as not
found, so update the backend, or save anyway.

If the environment also holds the deployment's own key or URL
(`CONVEX_DEPLOY_KEY`, `CONVEX_URL`), keep them out: pick the values
to send, or send **Everything, now and later** except `CONVEX_*`. Convex functions read new values at once; there
is no redeploy.

## From the terminal: `varlatch integrations`

Once an integration exists, you can list it, stop it, and choose what it
leaves out without the dashboard. Each command works on the project of the
current repository and needs `config.sync.manage`. Without `-e
<environment>`, it looks in every environment of the project.

```sh
varlatch integrations list
varlatch integrations list -e production --json
varlatch integrations revoke <id>
varlatch integrations exclude <id> OLD_TOKEN 'LEGACY_*'
varlatch integrations include <id> OLD_TOKEN
```

**There is no command to create an integration, or to change its
repository, application, deployment, or connection.** Create one in the
dashboard; to point one elsewhere, revoke it and create a new one. Whoever points an integration at a repository or application
they control receives every Secret of the environment, and a confirmation
option would not stop a coding agent from doing it. The CLI leaves it out so
that no agent does it by following the CLI's help.

That alone does not stop a program that calls the API with your sign-in: by
default the server accepts it from any credential that holds
`config.sync.manage` and may read the values, including the CLI's own. To
close that, enforce
[admin step-up](security-controls.md#admin-step-up): creating an
integration, or moving one to another repository, application or connection,
then needs your approval with a passkey, wherever the request comes from, and
a machine credential is refused. The control covers other administrative
changes too, so look at its report first. Without it, give
`config.sync.manage` only to people and machines you trust with every value.

### `list`

Shows, for each integration: its id, environment, platform and destination,
its status in the dashboard's words, its last push, the names it pushes, and
its exclusions. Never a value.

- A name marked **no longer pushed, may still be on the platform** is one
  the integration wrote earlier and no longer sends: the item was deleted
  from the environment, or excluded. The dashboard shows it among the pushed
  names. Varlatch neither updates nor deletes it.
- **removed from the platform** is a name Varlatch deleted there. It
  remembers it, to delete it again if a late write brings it back.
- An environment whose integrations you may not read is named on stderr (and
  under `notReadable` in `--json`), not left out silently.

`--json` prints `project`, `notReadable`, and `integrations`, each with `id`,
`project`, `environment`, `platform`, `base` (the account, instance, or
deployment), `connection`, `destination`, `target` (one line), `status` and
`statusDetail`, `state` (`active`, `paused`, `disabled`), `lastPushAt`,
`items` (`all` or `listed`), `exclusions`, `removesNamesThatLeave`,
`redeploysAfterChanges`, and `names` (each with `name`, `state`, `pushed`,
and `updatedAt`). `pushed` is null when you may not list the environment's
items; `base` and `connection` are null when you may not read the
organization's connections.

### `revoke`

Stops the integration for good and frees its destination. What it pushed
stays on the platform. To push there again, add the integration again.

### `exclude` and `include`

An integration that sends **Everything, now and later** can leave some out, by exact name
or by a prefix ending in `*`. Quote a prefix, so that the shell leaves it
alone. An integration with a chosen list of items has no exclusions.

An integration pushes every stored value, in the Contract or not, so taking
an item out of the Contract does not stop the push. An exclusion does.

- **The platform keeps its copy of an excluded item**, unless the
  integration removes there what is removed here (chosen when it is added).
  Then its next push deletes what it wrote under that name. Otherwise
  Varlatch leaves the name alone: it does not update it, and does not write
  it back once you delete it on the platform. The command says which of the
  two applies.
- A push that was already under way may still write the item once. The
  command says so when there is one: let it end before you delete anything
  on the platform.
- Do not exclude an item that another item refers to as `${NAME}`: a
  reference may only use what the integration pushes, so the other item then
  fails to push.
- `include` takes the exclusion away and sends the items again. It needs
  what adding the integration needed: `secret.reveal` and
  `config.value.read` on the environment. An item covered by a wider prefix
  cannot be included alone: include the prefix, then exclude the rest.
- `varlatch sync check` reports an excluded item as `excluded`, which is not
  drift. See [sync check](sync-check.md).

Each change is in the audit log, with the exclusions it left and whether it
widened what is pushed. In [assisted mode](assisted-mode.md#varlatch-integrations),
each needs `--confirm`.

## When the check fails

| The dialog says | What to do |
| --- | --- |
| The credential was rejected | It is mistyped, expired, or revoked, or a Convex key belongs to another deployment. Paste it again or make a new one. |
| The credential is missing a permission | Give it the permissions listed above for its platform. On GitHub, also check that the organization approved the token; on Coolify, that API access is on and the allowed IPs include Varlatch's server. |
| Account or instance not found | Check the owner, instance URL, or deployment URL. |
| Destination not found | Check the repository, GitHub environment, or application UUID, and that the token can see it. |
| Could not check right now | Varlatch's server got no answer: the dialog says whether the address does not resolve, refuses the connection, redirects (a sign-in page in front of the API, for example), or has a certificate the server does not trust. A timeout, a rate limit, or a platform error clears with **Check again**. |
| The platform refused the check | Most often the address answers but is not the platform's API: check the instance or deployment URL. |
| GitHub refused the App's key | The key was deleted on GitHub, or belongs to another App: rotate the App's key. |
| This server's clock is ahead of, or behind, GitHub's | GitHub refuses the App's signed requests when the server's clock is minutes off. Set it right (NTP), then check again. |
| The App's installation cannot see the repository | Add the repository to the App's installation on GitHub, or check its name. |

## Choosing the values

An integration starts with nothing picked. On the Values step, either pick
the values it sends (**Only the ones I pick**, each under another name there
if you like), or send **Everything, now and later**, except the names you
leave out. The second also sends what you add to the environment later.

Change the choice at any time with **Edit** on the integration's card. A
value you leave out stays at the destination, unless the integration removes
there what is removed here. A value that became a secret since you picked it is
no longer sent, and Edit asks before it sends it again. Sending more asks for the same authority as a new
integration.

## Picking the destination

On the Place step, Varlatch lists what the connection can reach:
for GitHub, the repositories in its owner that the token can see, or that
the App's installation includes, archived ones left out in both cases;
for Coolify, the applications or the services of the token's team. Pick one, or type it
(for Coolify, its UUID, under **My app isn't listed**)
when it is not listed: a repository you have not created yet, or one a
partial list leaves out (Varlatch stops reading at 1,000, or after 30
pages of GitHub repositories, and says so). If the list cannot load, the
step says why, as a failed check does, and **Try again** reloads it;
typing works meanwhile. After creating a repository or application on
the platform, reload the list from the same step. Choosing another
connection, or changing a new connection's owner or address, clears the
destination and loads the new list.

Seeing a destination is not permission to push to it: the Check step still checks
the one you picked or typed, and the first push confirms it.

## What a check sends

A check only reads. It sends the credential to the platform and nothing
else; a stored credential goes only to its connection's own address. It
reads nothing from the environment, and stores nothing but
[an application's or service's name](#names-from-coolify). An answer counts
only when it has the platform's own shape, so a sign-in page in front of
an instance, which answers too, does not pass.

| Platform | Requests |
| --- | --- |
| GitHub Actions | `GET /users/<owner>`; with a destination, the Actions secrets public key of the repository or environment (and the repository itself, to tell a missing environment from a repository the token cannot see) |
| GitHub Actions, through the App | First a token for this check, from `POST /app/installations/<id>/access_tokens` (signed with the App's key); then, for the connection alone, `GET /installation/repositories?per_page=1`, and with a destination, the same requests as with a token |
| Coolify | `GET /api/v1/version`; with an application, `GET /api/v1/applications/<uuid>`; with a service, `GET /api/v1/services/<uuid>` and `GET /api/v1/services/<uuid>/envs` (the request every push starts with: Coolify lets only team admins and owners manage a service's variables). Values in the answer are discarded; the review names the service's containers. |
| Convex | `GET /api/check_admin_key` |

Each check appears in the audit log as **Access checked**, with the
platform, the address or destination, and the outcome; never the
credential. Through the API, it is
`POST /v1/organizations/{org}/platform-connections/check`.

Listing destinations reads in the same way, with the same credential:

| Platform | Requests |
| --- | --- |
| GitHub Actions | `GET /users/<owner>`, then `GET /orgs/<owner>/repos` for an organization or `GET /user/repos` (filtered to the owner) for a user, 100 per page |
| GitHub Actions, through the App | A token for the listing, then `GET /installation/repositories`, 100 per page: exactly the installation's repositories |
| Coolify | `GET /api/v1/applications`, then `GET /api/v1/services`; only each application's uuid, name, and first address, and each service's uuid and name, are kept |

A listing appears in the audit log as **Destinations listed**, with how
many it found and never their names. Through the API, it is
`POST /v1/organizations/{org}/platform-connections/destinations`.

### Names from Coolify

Coolify identifies an application or a service by a UUID. When a check, a
listing, or the plan of a move reads its name through one of the
organization's connections, Varlatch keeps that name for the organization
and gives it beside the UUID: `destinationName` on an integration,
`applicationName` on a move and an import allowance. An approval to move an
app in, or to create or repoint an integration, shows both. No request is made only for a name, so one changed in
Coolify shows after the next of those reads. The name is for reading only:
the UUID decides where values go and what an approval covers. Characters
that cannot be seen are left out of it. Names are kept until the
organization is deleted, also after a connection is revoked.
