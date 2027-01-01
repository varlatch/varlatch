# Phone notifications

Varlatch can tell a person's phone, or another browser of theirs, that one of their
machines asks for more time. It uses **web push**, which Chrome, Edge, Firefox and
Safari have built in: no app to install, no account with anybody, and nothing to set
up on the server. To turn it on, see
[Get notified on your phone](../renew-from-your-phone.md#get-notified-on-your-phone).

This needs the Go server: `/v1/meta` lists `account.push`.

## What is sent, and through whom

A browser's maker runs its push service: Google for Chrome, Apple for Safari,
Mozilla for Firefox. Your server sends the message there, and the service passes it
on to the browser.

- **The push service cannot read it.** The message is encrypted for that one browser
  (RFC 8291). The service does see your server's IP address, which browser it is for,
  when, and that the sender runs Varlatch.
- **The message** is the machine's name, how long it asks for, and a link to the
  request's page. Never a token, a secret's name, your email address or Organization
  data. Anybody who sees your lock screen can read it, unless your phone hides it.
- **It only tells.** Approving takes your passkey on the request's page.
- **Once per request and device,** within 10 seconds, never retried. It is dropped
  when the request is answered, cancelled or expires before the server has sent it. A
  phone that is off gets it when it is back within 10 minutes, also when the request
  was answered meanwhile: its page then says so.

The server must be able to open **outgoing HTTPS connections** to the push services
(`fcm.googleapis.com`, `*.push.apple.com`, `*.push.services.mozilla.com`,
`*.notify.windows.com`). The browser names the address, so it is held to the same
rule as a [notification URL](notification-url.md#what-is-accepted): https, public
addresses only, checked again as it connects, no redirect, no proxy, and the host
operator's `outbound_allow` exceptions do not apply.

## What is kept

- **The installation's signing key,** made the first time somebody opens
  **Account → My computers**. Push services use it to see that the sender is the
  server the browser subscribed to.
- **Each browser's subscription** (its address and keys), with a name such as
  "Chrome on Android", when it was added, and how the last message went.

Both are sealed under the installation's Root KEK and never answered, logged or
audited. A Root KEK rotation checks and rewraps them. If an older release rotated the
Root KEK after a rollback, the signing key can no longer be read: a new one is made,
and everybody turns notifications on again.

A browser belongs to one person: when somebody else turns notifications on in it, it
no longer gets yours. It is removed when

- you turn it off, or sign out in it, or end its session from another browser
  (**Sign out everywhere else** ends all the others);
- the browser takes the permission back: the push service then answers "gone" to the
  next message;
- the installation moves to another address (`varlatchd admin public-url-changed`).

A session that only expires leaves it on, so your phone still hears about a request
after a week away. The next sign-in on that phone takes it over.

The dashboard's service worker (`/sw.js`) shows the message and opens its page. It
keeps nothing and never sees the dashboard's own requests.

## API

All routes need a person's dashboard session.

| Route | What it does |
| --- | --- |
| `GET /v1/me/push` | `{"publicKey", "subscriptions": [{"id", "name", "current", "createdAt", "lastSentAt", "lastResult"}]}`. `publicKey` is the browser's `applicationServerKey`. |
| `POST /v1/me/push/options` | `{"endpoint", "p256dh", "auth"}` from the browser's subscription: checks it and answers passkey options bound to you, this session and this subscription. |
| `POST /v1/me/push` | The same with `"assertion"`: adds the browser. It needs a **trusted** passkey with a PIN, fingerprint or face. With `"model"` (from **0.76.4**), the device's model becomes its name. |
| `PUT /v1/me/push/session` | `{"endpoint"}`: this browser signed in again. `{"kept": false}` when the server does not know it. With `"model"` (from **0.76.4**), a name such as "Chrome on Android" becomes the model; one you chose stays. |
| `PATCH /v1/me/push/{subscription}` | `{"name"}`, 1 to 64 characters: renames the browser. From **0.76.4**. |
| `POST /v1/me/push/{subscription}/test` | Sends a test message: `{"result": "delivered" \| "failed" \| "gone"}`. At most 10 in 10 minutes. |
| `DELETE /v1/me/push/{subscription}` | Removes the browser, without a passkey. |

`delivered` means that the push service took the message, not that the phone has
shown it.

## Audit and logs

- `identity.push_subscribed` records the browser's name and the passkey that
  confirmed it; `identity.push_renamed` the old and the new name;
  `identity.push_unsubscribed` the reason: `removed`,
  `another-account` or `gone`. Signing out, moving the installation and making a new
  signing key remove browsers too, without this event.
- A refused passkey is `authentication.failed` with method `push-subscription`.
- A message that is not delivered is logged with the request, the person and a
  reason, never the browser's address.
