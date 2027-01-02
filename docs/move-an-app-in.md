# Move a Coolify app into Varlatch

An application already running on Coolify keeps its variables in Coolify.
Moving it in takes those values over as Secrets of a new environment of a
Varlatch project, and leaves an [integration](reference/integrations.md)
that keeps the application in step with that environment from then on.

The move only reads Coolify. It never writes, deletes or deploys anything
there, and the running application needs no redeploy. You do it in the
dashboard, in three steps:

| Step | Who | In Varlatch | In Coolify |
| --- | --- | --- | --- |
| 1. Plan | an admin, or a member with an [import allowance](#let-a-member-move-an-app-in) | a move record, nothing else | reads the version, the application and its variables |
| 2. Review and approve | the person who planned it, with their passkey | nothing | nothing |
| 3. Hand over | Varlatch, right after the approval | the new environment, its Secrets and the integration | reads the version and the variables again |

## Before you start

- **Coolify 4.7.** Any 4.7 release works. Another version stops the plan
  with "This Coolify version is not supported yet", before the
  application is read.
- **An application, not a service.** A Coolify service (a one-click
  service or a Docker Compose stack) cannot be moved in.
- **A Coolify connection** in the organization whose token has the
  **Read** and **Read sensitive** permissions (or is a root token) and
  belongs to an admin or owner of the Coolify team. A token with
  **Read** but without **Read sensitive** (and not a root token) makes
  Coolify send the variables without their values, and a variable without
  a readable value cannot be taken over; a token without **Read** stops
  the plan before that. The
  integration the move leaves also needs **Write** for its later pushes.
  See [Coolify](reference/integrations.md#coolify) for the token steps.
- **Outbound sync with Coolify** turned on for the installation
  ([`sync`](self-hosting/configuration.md#sync)). Planning, handing over,
  Undo, removing the environment and creating an import allowance wait
  until it is on.
- **Your trusted passkey, in the dashboard.** The handover is approved
  with a passkey from a dashboard session, every time, whatever the
  organization's [security controls](reference/security-controls.md) say.
  The CLI and machine credentials cannot hand a move over.

### Who may move an app

| Path | What it needs |
| --- | --- |
| An organization admin | `config.sync.manage` on the organization, `project.manage` on the project, and `config.value.write`, `secret.reveal` and `config.value.read` on an environment of the chosen tier. The admin role has all of them; anyone granted all of them can take this path too. |
| A member | `config.sync.import` ("Move apps in") on the project or the organization, and an open [import allowance](#let-a-member-move-an-app-in) an admin created for this exact move. |

`config.sync.import` implies nothing else: it does not let anyone read
values, manage connections or integrations, or create environments
outside such a move. It is in the admin role, and the dashboard's
"Move apps in" preset grants it with `project.read`, `environment.read`
and `config.metadata.read`.

## What is taken over, and what stays in Coolify

Only production variables can become Secrets. Coolify's
preview-deployment variables stay as they are, and the plan counts them.

Planning reads both kinds, though, and keeps an encrypted copy of every
variable Coolify returned, with its value wherever Coolify returned one,
with the move's record for as long as the record lives (see
[How long records live](#how-long-records-live)). Nobody can view that
copy.

A variable is taken over only when the integration the move creates
would never have a reason to rewrite it:

- its name is one Varlatch can hold as an item, and not one Coolify sets
  itself (`SERVICE_*`, `COOLIFY_*`). Other names Coolify adds on its own,
  such as `NIXPACKS_NODE_VERSION` on a Nixpacks application, are taken
  over like any other variable when they meet the rules below, and the
  integration manages them from then on;
- Coolify gave a value for it, and that value is not empty;
- the project's active contract does not mark it non-sensitive (a move
  takes over Secrets only, and never changes the contract);
- it is stored in a form the integration keeps: literal and multiline
  (the form Varlatch writes), or Coolify's default form, neither;
- it is build-time, runtime, or both;
- its value passes the Coolify integration's
  [value rules](reference/integrations.md#values-coolify-cannot-carry),
  and written back from Varlatch it gives exactly the same bytes. A `${`
  in a value is stored as `$${`, so Varlatch's own reference expansion
  hands Coolify the text it holds now.

Each moved variable becomes a Secret in the new environment, under the
same name.

**Coolify's default form.** A variable created in Coolify's interface is
usually stored neither literal nor multiline. Such a variable is taken
over as it is: its name is listed under
[Names Coolify resolves](reference/integrations.md#values-coolify-resolves),
so the integration never rewrites its form and Coolify keeps resolving
references in it. A later change in Varlatch to such a value must keep
to the stricter rule for those names (no quotes, backslashes or line
breaks), or the integration holds it. A move lists at most 100 such
names.

**Runtime only and build only.** Coolify gives some variables only to the
running application, or only to the build. The integration records these
names (its `runtimeOnly` and `buildOnly` options), so a variable it
creates again later keeps its exposure: a runtime-only secret never
becomes a build-time one.

A move takes over at most 500 variables. Everything else stays in
Coolify, with its reason:

| Reason | Why it stays |
| --- | --- |
| Invalid name | Not a name Varlatch can hold as an item. |
| Set by Coolify | A `SERVICE_` or `COOLIFY_` name. |
| Empty | Empty in Coolify: there is nothing to move. |
| No value | Coolify holds no value for it. |
| Hidden from Varlatch | Coolify did not show its value to the connection's token: see [Before you start](#before-you-start). |
| Locked | Locked in Coolify (shown once), so its value cannot be read back. |
| Not a secret in the contract | The contract marks it non-sensitive; a move takes over Secrets only. |
| Stored in a special form | Stored in a form the integration would rewrite (for example literal without multiline), or neither build-time nor runtime. |
| Cannot be written back | Its value breaks a rule of the Coolify integration, so the integration could not write it as it is. |
| Not text | Not text Varlatch can store (not UTF-8, or too long). |
| Would not stay the same | Written back from Varlatch, it would not be exactly the same value. |
| Over the resolve limit | More than 100 default-form names; this one is over the limit. |
| Over the item limit | More than 500 variables; this one is over the limit. |

Two production variables with the same name stop the plan: Varlatch
cannot tell which one to take over, so remove the duplicate in Coolify
first. So does an answer from Coolify that cannot be read exactly.

## Plan the move

As an organization admin:

1. Open the project, then its **Integrations** tab. Under **Already
   running an app on Coolify?**, press **Move an app in…**.
2. Pick the **Coolify connection** and the **Application** (from the
   list the connection's token can see, or paste its UUID from the
   application's address in Coolify).
3. Name the **New environment** and choose its **Tier**. The move
   creates this root environment, so the name must not be taken in the
   project. The tier decides who can read the values, through the
   project's grants.
4. Press **Plan the move**.

As a member, find the open allowance under **Who may move an app in** on the
same tab and press **Plan this move**. Everything else comes from the
allowance. Planning does not use the allowance up.

Varlatch reads the application once, with GET requests only, and opens
the plan on its own page. It says what will happen, for example "22
settings move in, 11 stay in Coolify", then lists the variables that move
in (with each one's exposure, and whether Coolify resolves it) and the
ones that stay, grouped by reason.
It never shows a value. Nothing else is created, and Coolify is
unchanged.

If no variable qualifies, no plan is kept and the dialog says "Nothing in
this application can be moved in". When Coolify hides most values from Varlatch,
give the token Read sensitive in Coolify, replace the connection's
credential, and plan again. If Coolify cannot be read, the dialog says
which request stopped and why: the token rejected or missing a
permission, the API turned off, an address Coolify does not allow, the
application not found, and so on.

A plan can be handed over for 30 days. Through the API, it is
`POST /v1/organizations/{org}/projects/{project}/moves`, with
`connectionId`, `applicationUuid`, `environmentName` and
`environmentTier`, or a member's `allowanceId` alone. A machine
credential can plan too, but sees only which names are taken over or
left, and cannot hand the move over.

## Review and hand over

Only the person who planned a move can hand it over. Below the plan, its
page shows:

- **After the move**: what the integration will do
  ([below](#after-the-handover));
- **Who can reach these values here**. For a member's move, this is the
  audience the admin approved with the allowance. For an admin's move,
  the approval lists them, by name and access mode, as the project's
  grants stand when you hand the move over: who could see them, who
  could use them in runs or through a broker, and who could manage their
  integration;
- **How Coolify uses them** (folded): the names Coolify resolves, and
  those Coolify gives at runtime only or at build time only.

Press **Move it in**. The approval names the Secrets moved in,
the integration the move leaves pushing to the application, and who could
see, use or manage them. You see it before your passkey is asked for,
and can still cancel. It also covers the organization's security control
modes, which it does not show.

Varlatch then reads the application once more (the version and the
variables; each request retried once, after a second, on a network error
or a server error from Coolify) and compares the read with everything the
approval covers. There are three outcomes.

**Refused.** Something no longer holds, the read failed, or the approval
expired before the last step. Nothing was created, nothing was written
to Coolify, and the move is still planned. A refusal before the read
sends nothing to Coolify; a failed read, or an approval that expired
after it, may already have made the read's GET requests. The approval
is not used and stays valid until it expires, so you can try again once
the cause is fixed. Examples: the organization is frozen, a permission
was taken away, the allowance was revoked, expired or used, more people
could reach the values than the admin approved, Coolify could not be
read, or an environment with the move's name now exists (then throw the
plan away and plan again with another name).

**No longer valid.** Something the approval covers changed since the plan
or the approval, and Varlatch found it during or after the read. Nothing
was created and Coolify is unchanged, but the move is closed for good and
its approval with it: plan the move again. The page says why, and the
API answers `MOVE_CHANGED` with `details.reason`:

| The page says | `details.reason` | What changed |
| --- | --- | --- |
| The project was deleted. | `project-removed` | The project. |
| A permission the move needs was taken away. | `permission-lost` | Your permissions on the move's path. |
| The import allowance was revoked, expired or used. | `allowance-ended` | The allowance. |
| More people or machines could reach the moved Secrets. | `audience-changed` | Who could reach the Secrets, in any way, since the approval: someone added or removed, a different kind of access, a Tailnet Requirement, or a security control mode made stricter or looser. The approval covers that list exactly. On a member's path, also a list wider than the allowance's. |
| The Coolify connection was replaced or removed. | `connection-changed` | The connection or its credential. |
| An environment with this name was created. | `environment-name-taken` | The project's environments. |
| Another integration pushes to this application now. | `destination-claimed` | The application's integrations. |
| Coolify answered with another version. | `coolify-version-changed` | Coolify was upgraded or downgraded. |
| The project's contract changed. | `contract-changed` | The active contract revision changed, so which names count as Secrets may differ. |
| The application's variables in Coolify changed. | `rows-changed` | What the move takes over: a moved variable's value, settings or comment, the variable deleted and created again, or which production variables qualify. An edit to a variable the move leaves, that still leaves it, or to a preview-deployment variable that stays one, changes nothing; turning a preview variable into a qualifying production variable closes the move. |

**Moved in.** In one write, Varlatch:

1. creates the new root environment with the move's name and tier;
2. writes each variable it took over into it as a Secret;
3. creates the integration for the application: active, mapping exactly
   the moved names, with the moved runtime-only, build-only and
   default-form names in its options, and with removing orphans and
   redeploying off;
4. records every moved name as already written with the value Coolify
   holds, so the integration's first push sends nothing.

The page then links to the new environment and its integration. On a
member's path, the allowance is used up by this step.

If no clear answer comes back (a lost connection, for example), the page
says the result could not be confirmed and reads the move again before it
offers anything. Hand it over again only if it is still planned.

## After the handover

From now on the integration is an ordinary
[integration](reference/integrations.md), and the approval covered that.
Ordinary writes to Coolify can begin at once, with no edit in Varlatch:

- A Varlatch edit to a moved Secret is pushed to the application.
- Every six hours a forced repair reads the application back and rewrites
  any variable whose value differs (reported as drift), or every value
  when that read fails. It also rewrites a variable stored in another
  form than the integration keeps.
- A production variable someone deletes in Coolify is created again by
  that repair, with its build-time and runtime flags. Its preview copy,
  if it had one, is left as it was; Coolify adds a new preview copy only
  when none of that name exists.

The variables that stayed in Coolify are not part of the integration and
are left alone. Changing the integration later, such as adding names to
its mapping, needs `config.sync.manage` and the authority to disclose what
it pushes, as for any integration.

## Undo

Undo works in Varlatch only, while the move's record lives (30 days). On
the move's page, press **Undo the move…** and confirm. Varlatch then:

1. revokes the integration the move created, so it sends no further
   request to Coolify;
2. removes, one at a time, each moved Secret whose current version is
   still the one the move wrote and that no other integration of the
   environment (or of an environment derived from it) could push, now or
   later. A Secret saved again since, even with the same value, has a new
   version and is kept;
3. keeps any other moved Secret, so Undo never leads to a delete in
   Coolify.

Undo itself sends nothing to Coolify. A request a push had already sent
when the integration was revoked may still take effect there; the report
shows such pushes (below). Undo does not bring back what Coolify held
before, if a push changed it since the move, and it never deletes what a
push wrote.

Its report lists each name:

| Undo | Meaning |
| --- | --- |
| Removed | Removed from the environment. |
| Kept: changed since the move | Someone changed it since the handover. |
| Kept: another integration could push it | Removing it could remove it in Coolify too. |
| Already gone | It was deleted since the handover. |

with the number of pushes that named it since the handover, and the
outcome Varlatch recorded for the last one: **Confirmed**, **Failed**,
**Unknown** (a push was attempted, but its run recorded no outcome, so
Coolify may or may not have applied it), or **none** when no push named
it. The report says what Varlatch recorded, never what Coolify holds.
Only the Undo request answers it, and the dashboard keeps it for your
session: once the move is undone, the server does not give it again, and
a later Undo is refused (`STATE_CHANGED`, reason `move-not-adopted`).
The `sync.move_undone` audit event keeps the names removed, kept and
already gone, without the push counts.

If Undo stops part way or no clear answer comes back, reload the move's
page. While it still shows **Moved in**, run Undo again: that is safe,
since an integration already revoked is not revoked again and a Secret an
earlier attempt removed is reported as already gone. Once it shows
**Undone**, Undo finished, and its report cannot be shown again.

**Who may undo.** Someone with `config.sync.manage` on the organization
and `config.value.write` on the move's environment. On a member's path,
also the member who made the move, while they still hold
`config.sync.import` on the project and the integration is still exactly
the one the move created (pausing and resuming it do not count as a
change); otherwise the page says Undo needs an organization admin. Undo
asks for no approval, and waits while the organization is frozen.

### Remove the environment

Undo's answer says whether the environment holds nothing but what the
move wrote. When it does, and you may remove the environment, the report
in your session offers **Remove the environment…** (after a reload, the report and this button are gone; the
API's `remove-environment` request still works). Varlatch checks again in
the write that removes it, so anything written to it in between keeps it.
A refused removal says what keeps the environment:

- it holds a value the move did not write, or one changed since;
- it has an integration besides the move's;
- an environment derived from it exists;
- a capability issued for it is not revoked;
- an OAuth connection reaches it;
- an entry link for it is still pending;
- an item of the active contract names it.

Removal is an ordinary environment removal otherwise. It needs
`config.sync.manage` on the organization, `project.manage` on the project
and `config.value.write` on the environment, or the same member's Undo.
Nothing is sent to Coolify.

## Discard a move

A move that was not handed over (planned, or no longer valid) can be
discarded with **Throw this plan away…**. Its staged values are dropped and it can no
longer be handed over. No environment was created, and Coolify is not
changed. It needs the permissions its plan needed; a move planned through
an allowance is discarded by the member who planned it, or by an
organization admin. Discarding works while the organization is frozen.

## How long records live

A move's record lives 30 days from the plan. It holds the staged values
until the move is handed over, invalidated or discarded, which drops them
at once. It also holds the encrypted copy of every variable the plan read
(kept as evidence, never shown to anyone) for the whole 30 days, whatever
the move's state. After 30 days the API no longer shows the move, and
Varlatch's sweep, which runs every minute with sync on or off, marks it
expired (`sync.move_expired`) and removes it with everything it held.
The record of a move whose project or environment was deleted is removed
too.

Import allowances also live 30 days. The sweep removes an expired one;
only one that nobody used or revoked is recorded, as
`sync.import_allowance_expired`.

The sweep never touches what a handover created. After 30 days the
environment, its Secrets and the integration stay, and the move can no
longer be undone. To stop the sync then, revoke the integration
(**Stop sending** on its card); Coolify keeps its variables. Delete
the environment only if you mean to delete it and everything in it:
ordinary removal still refuses while a derived environment exists or the
active contract names this environment, but it makes none of the move's
other checks. It deletes every value in it, whoever wrote it, revokes its
capabilities and forgets the tokens of its OAuth connections.

A project's moves are listed on its Integrations tab, under **Moves**,
newest first, with their state: Planned, Moved in, No longer valid,
Undone or Thrown away. An admin sees the moves of the tiers they may plan
on; a member the moves they planned through an allowance.

## Let a member move an app in

A Coolify connection reaches every application of its Coolify team. So
`config.sync.import` alone lets a member move nothing: an organization
admin approves each move with an **import allowance**, one application
into one new environment, once.

**Create one.** On the project's Integrations tab press **Let
someone else do this…**, or on the **Connections** page press **View** at the
foot of a Coolify connection's card, then **Let someone else move an app in…**. Pick
the connection, the application, and the new environment's name and tier
(the tier is the admin's choice, not the member's), then **Approve and
create**. Only an organization admin can create one, whatever another
member's grants, with what an admin's move needs on that tier, from a
dashboard session, approved with a passkey every time.

The approval lists who could see the moved Secrets, who could use
them in runs or through a broker, and who could manage the integration
the move leaves pushing to the application, as the project's grants
stand then. The allowance keeps that list. When the member plans or hands
the move over, Varlatch computes it again: if more people or machines
could reach the values (a new grant, role, member or group, wider access
for someone on the list, a Tailnet Requirement removed or changed, or a
security control set to a looser mode), the move is refused and needs a
new allowance. A narrower list is accepted.

**Use it.** A member who holds "Move apps in" on the project sees the
project's allowances under **Who may move an app in**, with counts of who could
reach the values, and presses **Plan this move** on an open one. Planning
does not use it up; the handover does. An allowance moves one application
once.

**Expiry and revoking.** An allowance expires 30 days after it is created
and is never extended: create a new one, which shows and binds the
audience as it is then. An admin revokes an unused one with **Take back**
(it needs `config.sync.manage` on the organization, asks for no approval,
and works while the organization is frozen). A move planned with it can
no longer be handed over; the member can discard it.

Admins see each allowance's audience by name, on the project and on the
connection. [Integrations](reference/integrations.md#letting-a-member-move-an-application-in)
has the API details.

## Audit

| Event | When |
| --- | --- |
| `sync.platform_values_read` | Varlatch read an application's variables with a connection's credential (counts, never a value). |
| `sync.move_planned` | A move was planned. |
| `sync.move_handover` | A move was handed over. |
| `sync.move_invalidated` | A handover found a change and closed the move. |
| `sync.move_undone` | A move was undone. |
| `sync.move_discarded` | A move was discarded. |
| `sync.move_expired` | A move's 30 days ended, whatever its state. |
| `sync.import_allowance_created`, `_revoked`, `_consumed`, `_expired` | An import allowance was created, revoked, used by a handover, or expired without being used or revoked. |

The handover also records `environment.created`, a `value.written` for
each Secret and `sync.target_created`, as those changes always are. None
of these events contains a value.

## API

| Request | What it does |
| --- | --- |
| `POST /v1/organizations/{org}/projects/{project}/moves` | Plan a move. |
| `GET …/projects/{project}/moves` | List the project's moves, a page at a time. |
| `GET …/projects/{project}/moves/{move}` | Read one move. |
| `POST …/moves/{move}/handover` | Hand it over (a dashboard session and an approval with the `Varlatch-Approval` header, operation `sync.move.handover`). |
| `POST …/moves/{move}/undo` | Undo it, with its report. |
| `POST …/moves/{move}/remove-environment` | Remove the environment of an undone move. |
| `POST …/moves/{move}/discard` | Discard a move that was not handed over. |
| `GET`, `POST …/projects/{project}/import-allowances` | List or create a project's import allowances (operation `sync.import_allowance.create`). |
| `POST …/import-allowances/{allowance}/revoke` | Revoke one. |
| `GET /v1/organizations/{org}/platform-connections/{connection}/import-allowances` | List a connection's import allowances. |

A handover that finds a change during or after its read answers
`MOVE_CHANGED` (409) with the reason. A member's plan, or a handover
before its read, that finds a wider audience than the allowance's answers
`ALLOWANCE_AUDIENCE_CHANGED` (409).
