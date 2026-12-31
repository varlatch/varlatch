# Connect an app

A deployment platform or another program that needs an environment's values
usually gets them in five steps: somebody makes a machine identity, gives it a
grant, issues a credential, copies the token, and pastes it into the program.
**Connecting an app** does that with one approval. The program sends you to
Varlatch, you see what it asks for, choose the environment and approve with
your passkey, and you're back in the program. Nobody copies a token, and
nobody gets to see one.

This needs the Go server and an app its operator allowed: `/v1/meta` then
lists `apps.connect`.

## Allow an app to ask

Nothing can ask until whoever runs the server names it in
[`connect_apps`](../self-hosting/configuration.md#connect_apps), by the exact
address the browser goes back to:

```ini
connect_apps = https://apps.example.com/secrets/connected
```

Restart `varlatchd` to apply it. Naming an app gives it nothing: it may now
send people to the page, and each of them decides. A link from anywhere else
is told that the app isn't allowed.

## What you approve

The page says who asks and, in the app's own words, what for. You choose the
organization, the project and the environment, then approve with a trusted
passkey. When the project or environment that the app suggests doesn't exist
yet, the page can make it: see
[Something new](#something-new). That approval is asked for **always**, also while every
[security control](security-controls.md) is off, and you need to be allowed to
manage identities and access (`identity.manage` and `policy.manage`), as an
admin is.

Varlatch then makes, together:

- a machine identity of the kind `service`, named after the app and its words;
- a grant with `config.metadata.read`, `config.value.read` and `secret.reveal`
  on that environment: the app reads its secrets and its other values. Like any
  grant on an environment, it covers the environments derived from it. It
  changes nothing and reaches no other environment. When the app asks for it, the
  page says so and the grant also has `entry-link.create`: the app may then send
  people of your organization to a [page here](entry-links.md) where they fill in or
  change a value, with their own rights. It never sees them do it;
- a credential. It doesn't expire, unless your organization enforces
  [credential lifetimes](security-controls.md): then it gets the
  organization's default, and the app has to be connected again before that.

When the environment still misses values that its contract needs, Varlatch names
them after the approval. **Add them now** takes you to the environment, where a
button brings you back to the app; or you go back right away and add them later.
The app gets its access when you are back there.

Only a dashboard session can ask for this, not the CLI's sign-in or a machine:
the approval names the app, and whoever asks gets the answer. Approve only what
you started in the app yourself: a program that got hold of your dashboard
session, such as one you just signed in for, could ask in the app's name.

The audit log names the app and your approval with each of the three.

To end it, retire the identity under **Access**, **Machines**. Connecting the
same app again makes another identity and doesn't end the earlier one.

An app that was connected to Varlatch 0.73.0 or older reads only names and
secrets. A secret that [refers](contract-semantics.md#validation-reports) to a
value that isn't secret then reaches it with the reference still in it, such as
`${DB_HOST}`. Connect the app again to let it read those values too.

### An app that signs in with its own tokens

An app that runs jobs on machines of its own, such as an automation service,
needs no credential of yours: it can prove who it is with tokens it signs
itself ([Brokers on many machines](ci-and-machines.md#brokers-on-many-machines)).
Connecting it takes the same one approval, and nothing is handed over that could
leak or has to be kept. `/v1/meta` lists `apps.connect-tokens`.

The page then suggests a project of its own for the app. When it isn't there
yet, making it, with its environments, is chosen already: it starts empty, so
the app can use only what is added there for it. You can choose an existing
project and environment instead; the app can then use **every** secret in it.

Varlatch makes, together:

- a `ci` identity for the app itself, with `capability.issue` and
  `config.metadata.read` on the environments you chose, and with
  `entry-link.create` when it asked to send people a page where they fill in or
  change a value, with their own rights. It reads no value;
- for each environment a `broker` identity that the app's machines sign in to.
  It has no grants, exercises Capabilities only, and only those of the job its
  token is for;
- for each environment an `agent` identity with `secret.use` there and nowhere
  else.

A machine that uses a secret gets its value: that's what using it means. The app
decides which of the secrets in those environments a job uses, and for which
sites. What it can't do is change one, or reach another environment.

To end it, retire the app's `ci` identity under **Access**, **Machines**:
everything it issued stops with it. Retire its `broker` and `agent` identities
too, to tidy up.

### Something new

When you're in no organization yet, the page lets you create one first, and
you become its admin. If your team already has one, ask an admin there to
[invite you](members.md) instead.

An app you just started somewhere may have no project here yet. The lists then
end with **Create project** or **Create environment**, with the name that the
app suggests. A project that isn't there is chosen as a new one, and the page says
what it makes; what exists is in the same list. A new environment in a project
that is there already is yours to choose. When you continue, the page first makes
it, with your own rights, and then asks for your passkey.

What's made is empty, so the app gets no values until you add them. A new
environment inherits nothing from another one. It gets the tier `production`,
unless it's called `staging` or has a usual name for development or tests, such
as `dev`, `preview` or `test`. The page says which: everyone in the
organization except [viewers](members.md) can read and change what's in a
`development` environment, and read what's in `staging`. A new project has its contract in Varlatch.

When you don't approve after that, the new project or environment stays, and
nothing is connected to it.

## For an app's maker

### A credential for one environment

Make an [HPKE](https://www.rfc-editor.org/rfc/rfc9180) key pair for
**MLKEM768-X25519** for each request, remember it with a random `state` and who
started it, and send that person's browser to:

```
https://varlatch.example.com/connect#return_to=…&label=…&key=…&state=…
```

| Parameter | What it is |
| --- | --- |
| `return_to` | your address, exactly as in `connect_apps` |
| `label` | what the values are for, such as `acme/shop/production`: at most 100 letters, digits, spaces and `. _ / -` |
| `key` | the public key, base64url without padding |
| `state` | at most 200 letters, digits, `_` and `-`; it comes back as it was |
| `entry_links` | optional: `1` to also ask for `entry-link.create`, so that you can open [a window](entry-links.md#a-window-of-your-own-app) where a person fills in or changes a value. Only when `/v1/meta` lists `values.entry-links-for-apps` |
| `organization`, `project`, `environment` | optional: what the page chooses at first, or offers to make when it isn't there |

The browser comes back to `return_to` with the answer in the fragment, so no
server's log gets it:

- `state`, and `error=cancelled` when the person didn't want to; or
- `state`, `organization`, `project`, `environment`, `sealed`, and `expires`
  (empty when the credential doesn't); with `entry_links=1` when you asked for that
  and got it.

`sealed` is the credential's token, sealed to your key: base64url without
padding, the encapsulated key followed by the ciphertext. Open it with HPKE in
base mode, HKDF-SHA256 and AES-256-GCM, no additional data, and this `info`,
five lines joined by a line feed and none at the end:

```
varlatch-connect-v1
<return_to>
<organization>
<project>
<environment>
```

In Go:

```go
info := strings.Join([]string{"varlatch-connect-v1", returnTo, org, project, environment}, "\n")
token, err := hpke.Open(key, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(info), sealed)
```

With the token, `POST …/environments/{environment}/disclosures` gives the secrets
you name, and `GET …/environments/{environment}/effective-configuration?include=values`
what isn't secret. `callerView.unexpanded` in the answer names each item whose
`value` still has a reference in it, for example to another secret that you
didn't ask for. Don't start anything with such a value. During a rotation,
`retiring.value` is the old value as it was stored, with its references.

What's on your side:

- **Take an answer only from the person who started the request**, in the same
  session, and once. Give them an hour: they may create an account or add
  missing values first. Without this, somebody could send another
  person an answer of their own, and have that person's app use the wrong
  environment.
- **Show which environment you were given.** The person may have chosen another
  than you suggested.
- Keep the private key where the token will be kept, and throw it away
  afterwards.
- When you replace a connection, revoke the old credential.

### With your own tokens

Your app needs an OIDC issuer: discovery and keys at an `https` address with the
**same origin as `return_to`**. Leave out `key` and `environment`, and add
`access`, base64url without padding of this JSON:

```json
{
  "app": { "issuer": "https://apps.example.com", "subject": "workspace:42" },
  "entryLinks": true,
  "uses": [
    {
      "environment": "invoices",
      "machines": {
        "issuer": "https://apps.example.com",
        "subject": "machine:*",
        "claims": { "workspace": "42", "environment": "invoices" }
      },
      "runIdClaim": "job"
    }
  ]
}
```

- `app` is who your server is for this customer: one exact subject, and `claims`
  if you need more.
- `uses` has one to five environments, by the names you suggest. `machines` is
  whose tokens may exercise there. Its `subject` may end with `*`. No token may
  match two uses, or a use and `app`: give each a claim or subject with a value of
  its own. `runIdClaim` names the claim with the job,
  which is the `runId` of the Capabilities that a token may exercise.
- `entryLinks` is optional: to send people to [a page](entry-links.md) where they
  fill in or change a value.

The browser comes back with `state` and `answer`, base64url of this JSON:

```json
{
  "organization": "acme",
  "project": "automations",
  "audience": "https://varlatch.example.com/organizations/acme",
  "identityId": "idn_…",
  "connection": "con_…",
  "uses": [{ "environment": "invoices", "brokerIdentityId": "idn_…", "agentIdentityId": "idn_…" }]
}
```

`uses` is in the order you asked, with the environments that the person chose.
From then on every token, your server's and your machines', needs `audience` as
its `aud` and the claim **`varlatch_connection`** with the value of
`connection`. Without that claim nothing signs in. Each token is exchanged once
and may be valid for at most 24 hours.

What's on your side:

- **Take an answer only from the person who started the request**, in the same
  session, and once. Give them an hour: they may add missing values first. All
  your customers share your issuer, so
  this is what keeps them apart: a customer could send somebody else a link with
  their own subject in it. Varlatch gives `connection` to the browser of
  who approved, and shows it to nobody but those who manage identities in that
  organization. Don't take it from anywhere else, and never show it to another
  customer or put it in a log.
- **Let no customer choose a claim that a binding looks at**, `varlatch_connection`
  above all.
- **Show which environments you were given.**

### Ask for a value by name

When your app needs a value that isn't there, send a person who may add it to the
environment's page with the names in the link. `/v1/meta` lists `values.add-link`
when the server understands it:

```
https://varlatch.example.com/o/acme/p/shop/e/production#add=STRIPE_KEY,MAIL_KEY
```

| Parameter | What it is |
| --- | --- |
| `add` | up to 50 names, separated by commas: capitals, digits and `_`, starting with a letter |
| `return_to` | optional: your address, exactly as in `connect_apps` |
| `state` | needed with `return_to`: at most 200 letters, digits, `_` and `-` |

The page opens with an empty field for each name that has no value yet, and says
that the names came from a link. It never takes a value from a link, and it saves
nothing until the person does. Names that have a value already are listed as such
and stay as they are.

With `return_to` and `state` the page has a button back to your app, which opens
`return_to` with `#state=…&add=done`. That says that the person came back, not that
they saved something: look for yourself with the access you have. Check that
`state` is one you gave this person.
