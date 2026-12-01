# Members and access

People reach an organization as **admins**, **members** or **viewers**,
by invitation. Access is denied unless something allows it.

## Invite your team

Invite each person from the dashboard (Access, then Members), or from the
repository with the CLI:

```sh
varlatch invite "Ada Lovelace"                 # a member
varlatch invite "Grace Hopper" --role admin    # an organization admin
varlatch invite "Alan Turing" --role viewer    # a viewer: names and structure, never values
```

Each invitation is a one-time link: send it to that person. No email is
involved. Opening it creates their account and passkey. What they do
next is in [Join a team](../join-a-team.md).

## What admins, members and viewers can do

The three roles rank admin above member above viewer.

- An **admin** can do everything in the organization.
- A **member** can read and change development environments, read
  staging environments, and see only the names of production items.
- A **viewer** sees which projects, environments and items exist in
  every tier, and each item's metadata: whether it is sensitive, where
  its value comes from and whether one is set. Validation tells a viewer
  which required items are missing, but checking a stored value needs
  permission to read it: without a grant, those items are reported as
  not evaluated. A viewer reads no values and no Contract, in any
  environment, development included, and changes nothing.

For anything else, add a grant in the dashboard under Access: a member
who deploys to production, or a viewer who should read one project's
development values (a grant of `config.value.read` scoped to that
project's `development` tier). Grants only add access, whatever the role.
A grant of `contract.read` lets a viewer read the Contract, including its
defaults and examples.

### What a viewer can still do

A viewer changes no configuration through their role. These remain:

- **Entry links.** A viewer can enter a value through an entry link made
  for any member of the organization, or for them by name. The link's
  maker's authority is used, and the viewer is recorded as the value's
  author. An entry link "for any member" means anyone with a live
  membership of the organization, viewers included. A viewer can also
  list, inspect and cancel the entry links they made earlier, for example
  before they became a viewer.
- **Leaving** the organization, and reviewing what they set up before,
  which removal lists.
- **Their own account**: signing in, CLI sessions, revoking their own
  credentials, and creating an organization of their own where the
  installation allows anyone to.
- **Membership.** A viewer counts as a member wherever only membership
  matters: the organization is visible to them, and during an incident
  freeze they see the freeze notice.

## When someone leaves

An admin removes them from the dashboard (Access, then Members, then the
person's menu), or with the CLI:

```sh
varlatch member remove "Ada Lovelace" --confirm "Ada Lovelace"
varlatch member role "Grace Hopper" member     # admin to member, or back with admin
varlatch member role "Alan Turing" viewer      # any of admin, member and viewer
varlatch member leave --confirm acme           # leave an organization yourself
```

From their next request they reach nothing in the organization: the
Grants given to them directly are revoked, and they leave every group and
team. Their sign-in itself is not affected. What they set up, such as
integrations, Connections, webhooks and machine credentials they were
shown, keeps working: removal lists it for you to review. The last admin
of an organization cannot be removed or leave.

A role change between any two roles moves the person up or down that
ranking. A change to a higher role is a promotion, which is refused while
the organization is frozen. A change to a lower role is a demotion, which
is allowed then, so you can take access away during an incident. Giving
someone the role they already have changes nothing. A demotion removes
only the built-in access of the higher role: the person's grants stay, so
review them when you make someone a viewer.

When the organization turns on the `admin-step-up` security control,
removing someone, changing a role and inviting an admin each need your
approval with a trusted passkey: see
[Admin step-up](security-controls.md#admin-step-up). A role change's
approval names the person and both roles. Inviting a member or a viewer,
and leaving, do not need it.

Then see what they received, from the dashboard (Former members, then
What they received) or the CLI:

```sh
varlatch member exposure "Ada Lovelace"        # --json for one record per line
```

The report lists each version of each value they received, how, and
whether Varlatch still serves it, with what they could reach when they were
removed and what they set up. Rotate what is still served, at the provider
too: a new value in Varlatch does not revoke the old one there. Then mark
each version as revoked at the provider; the report never does that on its
own. It needs permission to read the audit log, and never shows a value.
