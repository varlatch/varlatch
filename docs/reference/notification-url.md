# Notification URL

A person can keep one **notification URL** on their account: where their
machines will announce their remote renewal requests, so the request
reaches their phone. Varlatch sends no email; you bring the URL, such as
an [ntfy](https://ntfy.sh) topic's.

This needs the Go server: `/v1/meta` lists `account.notification-url`.
The routes below are the API; the dashboard's account page uses them. For a
worked setup example with ntfy and remote renewal, see
[Renew from your phone](../renew-from-your-phone.md#get-notified-on-your-phone).

## What is accepted

- An absolute **https** URL, at most 2048 characters. A fragment is
  dropped, since it is never sent.
- **No user name or password** in the URL. To publish to a protected ntfy
  topic, use ntfy's `auth` query parameter (the `Authorization` header's
  value, encoded as unpadded base64url, as ntfy documents it).
- A host that resolves to **public addresses only**. Private, loopback,
  link-local, unspecified, multicast and reserved addresses are refused,
  and so is a name with one such address among others. The host
  operator's `outbound_allow` exceptions ([Outbound policy](outbound-policy.md))
  do **not** apply to notification URLs.

A refused URL answers `422 VALIDATION_FAILED` with `details.reason`:

| `details.reason` | Why |
| --- | --- |
| `invalid` | Not an absolute URL. |
| `too-long` | Over 2048 characters. |
| `scheme` | Not https. |
| `credentials` | A user name or password in the URL. |
| `unresolved` | The host name does not resolve. |
| `private_address`, `host_only_address`, `never_address`, `mixed_answers` | The host resolves to an address that is not public. |

The message never repeats the URL.

## Reading it

`GET /v1/me/notification-url` answers:

```json
{ "configured": true, "host": "ntfy.example.com", "readable": true, "updatedAt": "2026-12-05T10:00:00.000Z" }
```

Only the **host** is ever shown, never the URL: its path can itself be a
secret (whoever knows an ntfy topic's name can publish to it and read
it). `readable` is false when the URL was sealed under a Root KEK this
server no longer has (a rotation an older release ran after a
rollback): nothing is sent to it, and you set it again.

## Setting or changing it

Whoever controls the URL learns when your machines ask for more time, so
setting or changing it takes one of your **trusted passkeys** with user
verification (a PIN or biometric), from a dashboard session:

1. `POST /v1/me/notification-url/options` with `{"url": "..."}` checks the
   URL as above and answers `{"publicKey": ...}`: WebAuthn request options
   listing your trusted passkeys, with a challenge bound to you, this
   session and this URL. It is single use and lasts 5 minutes; starting
   again in the same session supersedes it. At most 10 starts in 10
   minutes (`429 RATE_LIMITED` with `details.retryAt`). Without a trusted
   passkey it answers `403 PERMISSION_DENIED` with
   `details.reason: no-trusted-passkey`.
2. `PUT /v1/me/notification-url` with `{"url": "...", "assertion": {...}}`
   checks the URL again, verifies the assertion and stores the URL. It
   answers like the read. A refused assertion uses up the challenge and
   answers `403 PERMISSION_DENIED` with `details.reason`, such as
   `url-mismatch` for a challenge issued for another URL.

The URL is stored sealed under the installation's Root KEK, bound to your
identity, and never in plaintext. A Root KEK rotation checks and rewraps it
like the installation's other keys. Changing the URL drops any alert still
waiting for the old one.

## Clearing it

`DELETE /v1/me/notification-url` clears it from a dashboard session, with
no passkey, and answers `204`. Alerts still waiting for it are dropped.
Clearing when none is set is not an error.

## What is sent

One plain-text `POST` per renewal request, as an ntfy topic accepts it:

- the body: the message, at most 4,096 bytes (ntfy sends a longer one as
  an attachment);
- `Title`: a short title, RFC 2047 encoded when it is not ASCII;
- `Click`: the request's page in the dashboard, which the notification
  opens.

No token, secret name or Organization data is sent. Each alert is sent
**at most once**, never retried, within 10 seconds, with at most four
sent at a time. It is dropped when the request is answered, expires or
is cancelled first, or when the URL changes. A slow or broken receiver
never holds up the request; the dashboard still shows it.

Every connection is checked again as it opens (the addresses the name
resolves to then, so a name that later points at a private address is
refused), no redirect is followed and no proxy is used.

## Audit and logs

- `identity.notification_url_set`, `identity.notification_url_changed`
  (with `previousHost`) and `identity.notification_url_cleared` record
  the host only, and for a set or change the passkey that confirmed it.
- A refused assertion is `authentication.failed` with method
  `notification-url`.
- An alert that is not delivered is logged with the request, the person
  and a reason (`refused` with the address class, `redirect`, `timeout`,
  `status` with the HTTP status code, `unreadable`), never the URL or what
  the receiver answered.
