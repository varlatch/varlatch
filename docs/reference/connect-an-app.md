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
yet, you can choose to have it made: see
[Something new](#something-new). That approval is asked for **always**, also while every
[security control](security-controls.md) is off, and you need to be allowed to
manage identities and access (`identity.manage` and `policy.manage`), as an
admin is.

Varlatch then makes, together:

- a machine identity of the kind `service`, named after the app and its words;
- a grant with `config.metadata.read` and `secret.reveal` on that environment.
  Like any grant on an environment, it covers the environments derived from
  it. It changes nothing and reaches no other environment;
- a credential. It doesn't expire, unless your organization enforces
  [credential lifetimes](security-controls.md): then it gets the
  organization's default, and the app has to be connected again before that.

Only a dashboard session can ask for this, not the CLI's sign-in or a machine:
the approval names the app, and whoever asks gets the answer. Approve only what
you started in the app yourself: a program that got hold of your dashboard
session, such as one you just signed in for, could ask in the app's name.

The audit log names the app and your approval with each of the three.

To end it, retire the identity under **Access**, **Machines**. Connecting the
same app again makes another identity and doesn't end the earlier one.

### Something new

When you're in no organization yet, the page lets you create one first, and
you become its admin. If your team already has one, ask an admin there to
[invite you](members.md) instead.

An app you just started somewhere may have no project here yet. The lists then
end with **Create project** or **Create environment**, with the name that the
app suggests. It's never chosen for you, and what exists comes first. When you
choose it and continue, the page first makes it, with your own rights, and then
asks for your passkey.

What's made is empty, so the app gets no values until you add them. A new
environment inherits nothing from another one. It gets the tier `production`,
unless it's called `staging` or has a usual name for development or tests, such
as `dev`, `preview` or `test`. The page says which: everyone in the
organization except [viewers](members.md) can read and change what's in a
`development` environment, and read what's in `staging`. A new project has its contract in Varlatch.

When you don't approve after that, the new project or environment stays, and
nothing is connected to it.

## For an app's maker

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
| `organization`, `project`, `environment` | optional: what the page chooses at first, or offers to make when it isn't there |

The browser comes back to `return_to` with the answer in the fragment, so no
server's log gets it:

- `state`, and `error=cancelled` when the person didn't want to; or
- `state`, `organization`, `project`, `environment`, `sealed`, and `expires`
  (empty when the credential doesn't).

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

What's on your side:

- **Take an answer only from the person who started the request**, in the same
  session, once, and within minutes. Otherwise somebody could send another
  person an answer of their own, and have that person's app use the wrong
  environment.
- **Show which environment you were given.** The person may have chosen another
  than you suggested.
- Keep the private key where the token will be kept, and throw it away
  afterwards.
- When you replace a connection, revoke the old credential.
