# Renew from your phone

A CLI sign-in (`varlatch login`) lasts 12 hours by default. When it runs out
while you are away from that machine (an overnight run on a laptop or remote
box, or a desktop you walked away from), you can let the machine ask for more
time and approve the renewal from your phone's browser with your passkey.

No mobile app is needed: your phone opens your installation's dashboard over
HTTPS, and the machine picks up the renewed session automatically.

Remote renewal applies only to a person's CLI sessions created with
`varlatch login` (in a browser or with a device code). It does not cover
service credentials, CI/OIDC logins, or tokens imported with
`varlatch login --token`.

## Before you start

- **Server and CLI on 0.58.0 or later.** You need the Go server (`varlatchd`)
  and the Go `varlatch` CLI. Check the server version in the dashboard under
  **Settings → Server** and your CLI with `varlatch --version`. Basic remote
  renewal shipped in **0.58.0**; the remembered turned-off state, `none` exit
  for `--cancel` when nothing is waiting, `--cancel --wait` rejection,
  already-closed outcomes on `--cancel`, and chain-end times on **Account →
  Sessions** are available **from 0.59.0**. Once a machine is enrolled, use
  only the Go CLI (0.58.0 or later) on that machine, not an older or legacy
  TypeScript CLI writing the same credential store.
- **A trusted passkey on your phone.** Approving renewals, turning remote
  renewal on, and setting a notification URL all require a **trusted** passkey
  that verifies it is you (PIN, fingerprint, or face) in your phone's browser:
  - Open your installation at its configured public HTTPS address (`public_url`).
    Passkeys are bound to that exact host name, so a tailnet-only address or a
    different host name will not work.
  - A passkey synced to your phone (for example through iCloud Keychain or
    Google Password Manager) or a security key your phone can read works as
    long as it is marked **Trusted**.
  - To add a new passkey on your phone, open the dashboard in your phone's
    browser, sign in, go to **Account → Security**, choose **Add passkey**,
    and give it a name. A passkey added while signed in starts **Unconfirmed**:
    choose **Confirm with another passkey** and approve with one of your
    existing trusted passkeys (with its PIN, fingerprint, or face).
  - If none of your passkeys is trusted yet, ask your server administrator for
    a re-enrollment link (`varlatch admin reenroll`); the passkey you create
    from that link starts trusted. See
    [Your passkeys](reference/passkeys-and-sessions.md#your-passkeys).
- **Allowed on the installation.** An Installation Admin manages remote renewal
  in the dashboard under **Server → Phone approvals**:
  - **On this installation:** **Allowed** (default) or **Blocked**. Even when
    allowed, remote renewal is **off by default for every machine** until you
    turn it on yourself. Setting it to **Blocked** stops new enrollments, new
    requests, and approvals of pending requests, without affecting sessions
    already issued.
  - **Renewal length:** configurable from 30 minutes to 24 hours (**2 hours**
    by default). Each offered renewal expiry is capped at the chain's end and
    rounded down to the minute, so near the end of a chain the offered session
    can be shorter than the renewal length.
  - **Chain's maximum age:** how long a machine can keep renewing from a single
    enrollment before you must sign in at the machine again, configurable from
    1 to 30 days (**7 days** by default).
  - **May people remember their computers?** (from **0.75.0**): **Blocked**
    (default) or **Allowed**. See [Remember a computer](#remember-a-computer).
    When allowed, you also choose how long a remembered computer can ask
    (**90 days** by default, 7 to 365) and what one approval gives it
    (**12 hours** by default, 30 minutes to 24 hours). Blocking it again puts
    every remembered computer back under the limits above at its next request.

  Changing these settings applies to new enrollments, new request admission,
  and future approvals; sessions already issued keep their expiry.

## Turn remote renewal on for a machine

On the machine whose session you want to renew remotely, make sure you are
signed in with `varlatch login` (in a browser, or with `--start` and `--wait`
on a machine without a browser), then run:

```sh
varlatch session remote-renewal enable --server https://vault.example.com
```

If you are inside a repository with `varlatch.toml`, or signed in to only one
server, `--server` is optional.

1. The CLI prints a confirmation link (valid for **10 minutes**) and waits.
2. Open that link on your phone (or on another device signed in to the same
   account). Check the account email, installation address, and machine name at
   the top of the page. From **0.72.0** you can name the machine here: the
   suggestion is its host name. You can also change the name later.
3. Optional: tap **Test on this phone** to check that your phone has a trusted
   passkey that works on this address. The test confirms nothing.
4. Tap **Confirm with passkey** and complete the prompt with your PIN,
   fingerprint, or face.

If you pass `--no-wait`, the CLI prints the confirmation link and exits
immediately while keeping its new machine key **staged**. After confirming on
your phone, run `varlatch session remote-renewal enable` again (without
`--no-wait`) so the CLI collects the confirmation and finalizes the key;
otherwise `varlatch session renew --remote` refuses with
`enrollment-unconfirmed`.

Once confirmed and collected, the CLI keeps the machine-only key in
`remote-renewal/` next to `credentials.json`, readable only by you
([What Varlatch puts on your machine](reference/uninstall.md#what-varlatch-puts-on-your-machine)).
Confirming enrollment starts a **renewal chain** for this session.

From **0.63.0**, with both the server and the CLI on it, the machine signs its
requests with two keys, one of them post-quantum (ML-DSA-65), and the server
needs both. A machine enrolled before that keeps its one key until you sign in
on it again and run `enable`. A CLI from before **0.63.0** cannot renew a
machine that enrolled two keys: sign in there again.

### When turning it on is refused

`varlatch session remote-renewal enable` refuses before enrolling when:

- **You signed in with a token, OIDC, or an older CLI:** sessions created with
  `varlatch login --token`, a CI/OIDC exchange, or an older/legacy CLI cannot
  be enrolled. Sign in again at the machine with `varlatch login`, then run
  `enable`.
- **`VARLATCH_TOKEN` is set in the environment:** remote renewal works only on
  your stored CLI session. Unset `VARLATCH_TOKEN` first.
- **You are inside an agent-safe run:** `varlatch session` commands are refused
  inside `varlatch run --agent-safe`. Turn remote renewal on outside the agent
  run.
- **Remote renewal is blocked on the installation:** ask an Installation Admin
  to set **Server → Phone approvals** to **Allowed**.
- **Remote renewal was already turned off for this session** (from **0.59.0**,
  once the CLI knows about the turn-off): once off, it stays off until you sign
  in again (see below). On 0.58.0, or before the CLI has heard about a
  dashboard turn-off, `enable` can instead report `already-enrolled` (exit `0`)
  while renewals stay blocked; sign in again in that case too.
- **An earlier renewal chain is still being ended:** run
  `varlatch session cleanup` first so the CLI can finish ending the old chain.

## Turn it off

You can turn remote renewal off for a machine at any time:

- **From the dashboard (works even after the session has expired):** open
  **Account → My computers**, open the computer's menu, and choose **Stop it
  asking** (before **0.73.0**: **Your machines**, **Turn off**; before
  **0.72.0**: **Account → Sessions**, where it can still be done). Use the dashboard if the machine's session has already expired
  (while still in its 24-hour grace window), because the CLI command below
  authenticates with the stored session and fails once it expires.
- **From the machine (while the stored session is still valid):**

```sh
varlatch session remote-renewal disable --server https://vault.example.com
```

Turning it off stops any new renewal requests for that session and closes any
request currently waiting. The machine's current session stays valid until it
expires (and any renewal you already approved before turning it off can still
be installed).

**Once off, it stays off for that session.** You cannot re-enable remote
renewal on the same session. From **0.59.0**, the machine also remembers that
remote renewal was turned off (locally after `disable`, or once it hears the
`disabled` rule from the server after a dashboard turn-off), so `status --json`
reports `"disabled": true` and `enable` or a new `renew --remote` refuses
locally. To turn remote renewal back on, sign in again at the machine with
`varlatch login` to start a fresh session, then run
`varlatch session remote-renewal enable`.

If you want an **immediate server-side cutoff** of the machine's access as
well, choose **Sign out** in the computer's menu under **Account → My computers**,
or under **Account → Sessions** (which revokes the session
and every renewal in its chain and closes pending requests). You can also run
`varlatch logout` on the machine, but check its output to confirm it says the
session and its remote renewals were revoked and removed: if the server was
unreachable or a newer renewal existed elsewhere, `logout` removes local files
only and tells you the sessions stay live until expiry or until you revoke them
under **Account → Sessions**.

## Get notified on your phone

Your phone can show a message whenever a machine asks for more time, even while it
is locked. From **0.76.0**, Varlatch sends it itself:

1. On your phone, sign in to your installation and open **Account → My computers**.
2. Tap **Allow notifications**. Your browser asks whether Varlatch may send them:
   say yes, then confirm with your passkey.
3. Tap **Send a test**. The message shows up within a few seconds.

Tap a message to open the request, then approve it with your passkey. Nobody can
approve from the message itself.

- **On an iPhone or iPad,** first add Varlatch to your Home Screen (**Share**, then
  **Add to Home Screen**) and open it from there: Apple allows notifications only to
  such an app. We have tried this on Android, but not yet on a real iPhone. Until
  then, [ntfy](#worked-example-with-ntfy) is the safer choice there.
- **You do this once,** not for each computer: the phone is told about all your
  computers, also ones you add later. Each Varlatch server has its own, so with two
  servers you do it on both.
- **Signing out ends it.** Signing in again after your sign-in merely ran out does
  not: your phone is still told.
- **Turn it off** in the same place, for the phone in your hand or for another
  device in the list: from **0.76.4**, in its **⋮** menu. You can have up to 10 devices.
- **Each device has a name.** From **0.76.4**, an Android phone is listed by its model,
  such as **Pixel 9a**, when its browser tells it. Others show their browser, such as
  **Safari on iPhone**. Choose **Rename** in the **⋮** menu to give one your own name.
- **Not sure which one it is?** From **0.76.3**, each has **Send a test**: the message
  shows up on the device it is, and one where notifications were turned off leaves the list.

[Phone notifications](reference/phone-notifications.md) has what is sent, through
whom, and what your server needs.

The other way is a personal **Notification URL**, such as an ntfy topic's. You can
have both, and then get both messages. Without either, pending requests still appear in a banner at the top of the
dashboard and under **Account → My computers** (before **0.73.0**: **Your machines**;
before **0.72.0**: **Account → Sessions → Renewal requests**).

### Worked example with ntfy

[ntfy](https://ntfy.sh) is a simple push-notification service with apps for iOS
and Android. You can use `ntfy.sh` or your own public ntfy server:

- **iOS users:** self-hosted ntfy servers need upstream configuration for
  instant iOS push notifications, otherwise alerts can arrive after the
  10-minute answer window expires. Either use `https://ntfy.sh` or configure
  your server as documented in
  [ntfy iOS instant notifications](https://docs.ntfy.sh/config/#ios-instant-notifications).

1. **Pick a private, hard-to-guess topic.** Anyone who knows an unprotected
   topic name on a public ntfy server can read its alerts or publish to it, so
   generate a long random name (for example, `varlatch-` followed by a random
   string of letters and digits) rather than a guessable word. Or use a
   protected topic on your ntfy server with ntfy's `auth` query parameter:
   `auth` takes the **`Authorization` header value encoded as unpadded
   base64url** (such as `Bearer <token>` encoded in base64, then `+` replaced
   by `-`, `/` by `_`, and trailing `=` removed; never the raw access token; see
   [ntfy authentication via query parameter](https://docs.ntfy.sh/publish/#query-param)
   and [What is accepted](reference/notification-url.md#what-is-accepted)).
2. **Subscribe on your phone.** Install the ntfy app and subscribe to that
   topic so alerts wake your phone.
3. **Save the URL in Varlatch.** In the dashboard, open **Account → Sessions**
   and scroll to **Tell your phone through ntfy** (before **0.76.0**: **Tell your phone**;
   before **0.73.0**: **Renewal notifications**). Paste your topic URL (for example
   `https://ntfy.sh/your-long-random-topic`), click **Save with passkey**, and
   confirm with a trusted passkey.

To change the URL later, choose **Change** (requires a trusted passkey). To
stop receiving alerts, choose **Clear** (no passkey needed).

### What the ntfy alert carries and what stays private

- **No secrets in the alert.** The notification carries only the machine name,
  an estimate of the extra time, your account email, your installation's
  dashboard address, and a link to the request page (using ntfy's `Title` and
  `Click` headers, so tapping the alert opens the page directly). It never
  contains a token, a secret name, or organization data.
- **Only the host is shown.** Varlatch stores your notification URL encrypted.
  The dashboard displays only its host (for example `ntfy.sh`), never the full
  URL or topic path.
- **Public HTTPS only.** The URL must start with `https://`, must not contain a
  username or password, and must resolve only to public addresses (private or
  LAN receivers are refused, and organization outbound exceptions do not
  apply).

For the API and delivery details, see
[Notification URL](reference/notification-url.md).

## Approve or deny a request on your phone

A request starts either automatically from a desktop app or manually when you
run:

```sh
varlatch session renew --remote --server https://vault.example.com --wait
```

(Without `--wait`, the command sends the request, prints its request link, and
exits.)

Open the request page on your phone in any of four ways:

- tap the notification on your phone;
- open the request link printed by `varlatch session renew --remote` directly
  on your phone (it must be on your installation's configured dashboard origin,
  `public_url` over `https://`);
- click **Review** in the banner at the top of the dashboard;
- open **Account → My computers** in the dashboard, where you can also approve
  or deny it directly.

### Check the account and details

At the top of the page, Varlatch shows the **account email** and the
**installation address** the request belongs to. That makes it clear which
account you are approving if you use more than one.

If your phone's browser is signed in to a **different account**, the page says:
*"This request belongs to another account. Sign in with the account it was sent
to."* with a **Sign out** button. It reveals no email and does not confirm
whether the request exists, so a forwarded link leaks nothing.

For your own account, the page shows:

- the machine name and whether its session still has time left or expired;
- the IP address and user agent the request arrived with (shown as untrusted
  context, not proof of the machine);
- how much of the **10-minute** answer window remains;
- the exact expiry time approving will grant (the renewal length or the chain's
  end, whichever is sooner, rounded down to the minute). If you renew early and
  the offered expiry is earlier than the current session's expiry, the page
  notes that approving will cap the current session to that earlier time too.
  If fewer than 10 minutes remain before the chain ends, the page shows **Close
  the request** instead of **Approve with passkey**.

### Approve

Tap **Approve with passkey** and confirm with your trusted passkey (PIN,
fingerprint, or face).

Approving does not break the machine's current session right away. The machine
installs and activates the renewed session the next time any `varlatch` command
contacts the server, while `--wait` is still running, or during `varlatch run`
(which checks every minute while its command runs). Once the machine uses the
renewed session, the old session is replaced.

### Approve several at once

From **0.75.0**. When more than one computer waits for you, **Account → My
computers** has a tick box on each. Tick the ones you expect, then approve them
with one passkey check, at most 20 at a time. Nothing is ticked for you.

Each computer gets exactly the time its card shows. If one changed in the
meantime (its request expired, or the settings changed), only that one is not
approved, and the page says why.

If a request comes from another internet address than the last one you approved
for that computer, its card says so. That is normal for a laptop that moved.

### Deny

Tap **Deny** (no passkey needed). The machine is told the renewal was denied
and cannot ask again for that session for **1 hour**. If you did not expect the
machine to ask, also sign it out under **Account → My computers**.

### Expiry, the 24-hour grace window, and limits

- **10-minute request expiry:** an unanswered request expires after 10 minutes.
  Nothing is renewed, and the machine can ask again.
- **24-hour grace window:** you do not have to catch a session before it
  expires. An enrolled machine can still ask for a renewal for up to **24
  hours** after its session expired (longer for a
  [remembered](#remember-a-computer) computer), as long as the session was not revoked and
  the chain has not ended. That covers an overnight run whose session expired
  hours before you see the alert.
- **Limits:** each machine can have **1 pending request** and make **10 requests
  in 24 hours**. All your machines together can have **20 pending requests** and
  make **100 requests in 24 hours**. After a denial, that session waits 1 hour.
  (Before **0.72.0**: 3 pending requests and 10 in 24 hours across all your
  machines.)

### My computers

**Account → My computers** (**Your machines** in **0.72.0**) lists the machines where you
are signed in with `varlatch login`, and those that can still ask, the ones waiting for you first:

- **Waiting for you:** approve or deny it there, at the exact time it shows.
- **Signed in:** its session is valid, until the time shown.
- **Can ask:** its session ended, and it can still ask for a new one.
- **Signed out:** only signing in there helps. It leaves the list
  after 30 days, or when another machine takes its name.

A machine keeps its name when its session is renewed. Two of your machines
cannot have the same name while they are signed in or can still ask. The menu of
a machine has **Rename**, **Stop it asking** (it can no longer ask; its session
runs out) and **Sign out** (that, and its session ends now). A computer without remote
renewal is in the same list: choose **Let it ask for more time** for the command that
turns it on.

A new `varlatch login` on a computer starts a new session, which may not ask yet. From
**0.76.2**, with both the server and the CLI on it, `varlatch login` asks whether to keep
it on: press Enter and confirm with your passkey. The computer keeps the name you gave it.
Where nobody can answer (a script, a coding agent), it prints the command instead. It
does not ask when you had chosen **Stop it asking** or **Sign out**.

Machines that work unattended, such as CI jobs and servers, are under **Access →
Machines** instead.

### Remember a computer

From **0.75.0**. A machine can normally ask for 24 hours after its session ends,
and for 7 days in all. After a weekend off, you have to sign in there again.
**Remember** a computer of yours and it can still ask, for up to **90 days**
after it was last signed in. One approval then gives it **12 hours**. You still
approve every time, with your passkey.

An Installation Admin has to allow it first, under **Server → Phone approvals**.
Then either:

- tick **Remember this computer** when you turn remote renewal on, or
- choose **Remember it** under **Account → My computers**, while the machine is
  signed in or can still ask.

When you are back at a remembered computer whose session has ended, run this
there and approve on your phone:

```sh
varlatch session renew --remote --wait
```

To undo it, choose **Stop remembering** in the machine's menu. Signing it out, or
signing in there again, also ends it.

- **Only for a computer that is yours.** Someone with a copy of its files could
  ask in its name for as long as it is remembered, though you would still have
  to approve. Approve only when you just asked. If you lose the computer, or
  approved something you did not ask for, use **Sign out** in its menu.
- **An older enrollment** may need a fresh start first. The page then gives you
  the two commands to run at the machine.
- **An approved session that is never used still ends it**, as below. Then sign
  in at the machine again.

### Chain end and when you must sign in again

Every renewal from one enrollment belongs to a **chain**. From **0.59.0**, you
can see when a machine's chain ends under **Account → Sessions** (shown next to
the session while it can still renew, with the exact time on hover).

You must sign in at the machine again (`varlatch login`), and re-enroll if you
want remote renewal on the new session, when:

- **The chain reaches its maximum age** (7 days from enrollment by default; a
  [remembered](#remember-a-computer) computer has none). No
  renewal can last past the chain's end. Requests are refused once fewer than
  30 minutes remain before the end, and a waiting request is closed as capped
  (via **Close the request**) if fewer than 10 minutes remain when you open or
  try to approve it.
- **An approved renewal expires unused (lapsed).** If you approve a request and
  the new session expires before the machine ever contacts the server to use
  it, the chain ends. Neither the old nor the new session can renew again.
- **More than 24 hours have passed since the session expired** (90 days by
  default for a remembered computer).
- **The session was revoked** in the dashboard or signed out on the machine.
- **Remote renewal was turned off** for the session and the current session has
  expired.

Signing out with `varlatch logout` (or signing in again with `varlatch login`)
attempts to end the machine's whole renewal chain on the server. Check the
command's output: if the server was unreachable at that moment, the CLI tells
you the sessions stay live and retries on its next contact, or when you run
`varlatch session cleanup`. To clear local state without contacting the server,
run `varlatch logout --forget-chain` (the sessions stay usable until they
expire or you revoke them in the dashboard).

## Desktop apps

The **Omarchy plugin**, **macOS menu bar app**, and **Windows tray app** integrate
with the Go CLI's remote renewal state so you can see and manage renewals
without opening a terminal:

- **Remote renewal on or off:** each server has a Remote renewal control to
  enroll the machine (opening the confirmation page in your browser) or turn
  remote renewal off for that session. In the app versions released with
  Varlatch **0.59.0**, when remote renewal has been turned off the app shows
  **"Turned off for this session. Sign in again to turn it on."** and stops
  starting automatic requests until you sign in again. If you turned it off
  from the dashboard instead of the app or CLI, the app learns that it is off
  once the CLI hears it from the server on its next request or check.
- **Automatic request and Ask on phone:** for an enrolled server whose session
  is nearing expiry (or expired within the 24-hour grace window), the app asks
  your phone automatically once for that session. If you deny the request or
  let it expire, the app does not keep asking on its own; choose **Ask on
  phone** on that server's row whenever you want to send a new request (next to
  **Renew** for signing in at the machine).
- **The waiting row and Cancel:** while a request is pending, the server shows
  a waiting row ("Waiting for approval on another device") with **Cancel** to
  withdraw it and a link to open the request page in your browser (using the
  browser profile chosen for that server, if you set one; see
  [Opening links in a chosen browser profile](reference/browser-profiles.md)).
- **Background checks after a wait gives up (in the app versions released with
  Varlatch 0.59.0):** if the app's wait gives up before you approve on your
  phone, you do not need to send another request. The app keeps checking in the
  background (running `varlatch whoami --server <addr>`, which installs an
  approved renewal and never asks again) until the request is settled or
  expires. On start-up, the app also resumes any request that was still
  waiting.

## Scripting

Scripts and wrappers around long-running jobs can request and wait for a remote
renewal with machine-readable output:

```sh
varlatch session renew --remote --server https://vault.example.com --wait --json
```

- `--wait` polls until the request is settled or 10 minutes pass from when it
  was first sent. Without `--wait`, the command sends (or resumes) the request,
  prints its request link, and exits `0`.
- `--json` prints one version-1 JSON object on stdout with `outcome`,
  `requestId`, `url`, `expiresAt`, `credentialExpiresAt`, `rule`, `retryAfter`,
  and `message`. Diagnostics stay on stderr.
- **Early failures have another shape:** running inside an agent-safe run (exit
  `78`), passing invalid flags (exit `64`), or having `VARLATCH_TOKEN` set
  (exit `1`) prints the general
  [error document](reference/scripting.md#when-a-command-fails), with an `error`
  object and no `outcome`.

### Exit codes (`session renew --remote`)

| Exit code | Meaning |
| --- | --- |
| `0` | Renewed and installed (`approved`), request sent without `--wait` (`pending`), or with `--cancel`: nothing waiting (`none`, from **0.59.0**) or a still-usable approval won the race (`approved`). |
| `69` | The server cannot be reached (`unreachable`). The request is kept locally; run the command again to resume. |
| `75` | `--wait` reached its 10-minute limit while the request is still waiting (`pending`), or another `varlatch` process is handling the request. Run again to keep waiting. |
| `77` | The request was denied (`denied`). |
| `78` | Refused because the command ran inside an agent-safe run (`varlatch run --agent-safe`). Nothing was read or sent; `--json` prints the general error document. |
| `79` | Refused by the server (`refused`, `capped`) or locally (`not-enrolled`, `enrollment-unconfirmed`, `chain-end-pending`, `not-signed-in`, or from **0.59.0** `refused` with the rule `disabled`); the machine must sign in again (`lapsed`, `chain-ended`, `sign-in-again`); or `replaced` (this machine already signed in again or signed out while the approval was in flight, so the old chain is being ended and another sign-in may be unnecessary). Check `rule` and `retryAfter` in `--json` output. |
| `80` | The request expired before anyone answered it (`expired`). |
| `81` | The request was cancelled (`cancelled`), either by `--cancel` or because remote renewal was turned off. |

As with other CLI commands, `64` means a usage error (for example, missing
`--remote`, or passing `--cancel` and `--wait` together from **0.59.0**) and
`1` covers other failures (such as `VARLATCH_TOKEN` being set or a rejected
machine proof).

### Cancelling a waiting request

```sh
varlatch session renew --remote --cancel --server https://vault.example.com --json
```

`--cancel` cancels the request currently waiting on this machine. From
**0.59.0**, combining `--cancel` with `--wait` is a usage error (exit `64`).

- If the server cancels the waiting request: exits `81` with outcome
  `cancelled`.
- If no request is waiting locally (from **0.59.0**): exits `0` with outcome
  `none`.
- If you approved the request before the cancel arrived and that approval is
  still usable: installs the renewed session and exits `0` with outcome
  `approved`. (An approval that already expired unused before activation
  returns `lapsed`, exit `79`.)
- If the server already closed the request another way: reports that final outcome and exit code instead, for example `denied` (`77`)
  or `expired` (`80`).
- From **0.59.0**, a `--wait` process already running for the same server ends
  with `cancelled` (`81`) on its next check (on 0.58.0 it can exit `75`
  instead), unless another process started a fresh request in
  between, in which case it follows that fresh request for the rest of its
  original 10-minute wait deadline.

### Example wrapper

```sh
if ! varlatch whoami --server https://vault.example.com >/dev/null 2>&1; then
  out=$(varlatch session renew --remote --server https://vault.example.com --wait --json)
  status=$?
  case "$status" in
    0) ;;
    69|75)
      echo "Renewal is still waiting or the server was unreachable (exit $status); retry later." >&2
      [ -n "$out" ] && printf '%s\n' "$out" >&2
      exit "$status"
      ;;
    *)
      echo "Renewal did not complete (exit $status); check the outcome below or sign in at this machine." >&2
      [ -n "$out" ] && printf '%s\n' "$out" >&2
      exit "$status"
      ;;
  esac
fi
```

For general JSON output and exit status conventions, see
[Scripting the CLI](reference/scripting.md) and
[Passkeys and sessions](reference/passkeys-and-sessions.md#renewing-from-your-phone).

## Troubleshooting

**"This request belongs to another account" on your phone.**
Your phone's browser is signed in to a different Varlatch account than the
machine. Tap **Sign out**, sign in with the account named in the notification
(or check `varlatch whoami` on the machine), and open the link again.

**No passkey works on your phone, or "You have no trusted passkey".**
Make sure you opened the installation's exact `public_url` over `https://` (not
a tailnet address or raw IP), that your phone has a screen lock (PIN,
fingerprint, or face) enabled, and that the passkey on your phone is marked
**Trusted** under **Account → Security**. If it says **Unconfirmed**, choose
**Confirm with another passkey** using a trusted passkey. Use **Test on this
phone** on the enrollment page to verify before relying on it.

**Notifications are not arriving on your phone (or arrive late on iOS).**
Open **Account → Sessions → Tell your phone** and check that your
receiver's host is listed. If the dashboard says the URL can no longer be read,
set it again. Verify that your ntfy app is subscribed to the exact topic, that
the URL uses public `https://` with no redirects and no username or password in
the URL (for a protected ntfy topic, use the `auth` query parameter with the
`Authorization` header value as unpadded base64url, never a raw token), and that your
phone allows background notifications for the ntfy app. If you use iOS with a
self-hosted ntfy server, make sure
[iOS instant notifications](https://docs.ntfy.sh/config/#ios-instant-notifications)
are configured, or use `https://ntfy.sh`. You can always approve directly from
the printed request link, the dashboard banner, or **Account → My computers**
without waiting for an alert.

**`enrollment-unconfirmed` after running `enable --no-wait`.**
When you enroll with `--no-wait`, the machine key stays staged until the CLI
checks back with the server. After confirming on your phone, run
`varlatch session remote-renewal enable` again (without `--no-wait`) so the CLI
collects the confirmation and finalizes the key.

**`enable` refuses the session (token, OIDC, older CLI, or `VARLATCH_TOKEN`).**
Unset `VARLATCH_TOKEN` if it is set in your shell, sign in at the machine with
`varlatch login` using the Go CLI (0.58.0 or later), and run
`varlatch session remote-renewal enable` again.

**`disable` fails on an expired session.**
`varlatch session remote-renewal disable` authenticates with the stored
credential, so it fails once that session has expired. Open **Account → My
computers** in the dashboard and choose **Stop it asking** in the computer's menu
(or **Sign out** to end the chain immediately).

**"Remote renewal was turned off for this session".**
Turning remote renewal off cannot be undone on the same session. Sign in again
at the machine (`varlatch login`), then run
`varlatch session remote-renewal enable`.

**"Remote renewal is blocked on this installation".**
An Installation Admin set **Server → Phone approvals** to **Blocked**. Ask
an Installation Admin to allow it.

**"The server did not accept this machine's proof" (clock skew).**
The machine's clock must be within 5 minutes of the server's clock. Sync the
machine's clock (NTP) and run the command again; the waiting request is kept.

**Approved on your phone, but the machine has not switched yet.**
Approving makes the new session ready; the machine installs and activates it
the next time a `varlatch` command contacts the server. Run
`varlatch whoami --server https://vault.example.com` (or let a running
`varlatch run` or desktop app pick it up). If the approved session expired
before the machine ever reached the server, it lapsed and you must run
`varlatch login` at the machine.

**Lost machine key or wiped home directory.**
The key under `remote-renewal/` cannot be recovered or rotated. Sign in again
with `varlatch login` and run `varlatch session remote-renewal enable`, then
revoke the old session under **Account → Sessions**.

**"An earlier remote renewal chain is still being ended".**
Run `varlatch session cleanup` to retry ending the old chain on the server. If
the server is permanently gone and you want to clear the local state anyway,
run `varlatch logout --forget-chain --server <url>` (and revoke any remaining
sessions in the dashboard if the server is still up).

**Rate-limited or in cooldown (`cooldown`, `pending-quota`, `daily-quota`).**
Wait until the `retryAfter` time (1 hour after a denial on that session; for the
other limits see
[Expiry, the 24-hour grace window, and limits](#expiry-the-24-hour-grace-window-and-limits)), or sign in at the machine
with `varlatch login`.
