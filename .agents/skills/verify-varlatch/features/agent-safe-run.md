# Agent-safe runs

`varlatch run --agent-safe` starts an untrusted program (an AI coding
agent) with Placeholders instead of Secrets. A local Broker substitutes the
real Secret only into requests to the hosts and at the locations the
operator allowed, and scrubs the Secret from responses. The agent gets no
Varlatch credential and an empty config dir of its own.

## Sub-features

- `agent-target-required` every stored Secret needs `--target` or `--omit`, else nothing starts (exit 64).
- `agent-broker-required` a Broker credential is required (`--broker-credential-file` or `VARLATCH_BROKER_CREDENTIAL`), else exit 1.
- `agent-placeholders` the agent's environment holds `vlch_ph_v1_…` Placeholders, proxy variables, `VARLATCH_AGENT_RUN`, its own `VARLATCH_CONFIG_DIR`.
- `agent-no-credential` `varlatch` commands inside the run are not authenticated (exit 77).
- `agent-no-grant-warning` without a `secret.use` grant for the agent, the run warns that exercises will be denied.
- `agent-substitute` `varlatch request` through the Broker: the destination receives the real Secret at the target.
- `agent-scrub` a Secret echoed back by the destination reaches the agent as its Placeholder; the run reports it.

## How to get to it (user POV)

- `varlatch run --agent-safe --agent <identity> --allow-host <host[:port]>... --target <NAME>=header:<name>|query:<name>|json:<pointer>|form:<name> ... --omit <NAME>... [--broker-credential-file <path>] -- <agent command>`
- Inside the run, the agent calls `varlatch request [-X ..] [-H ..] [--json ..] <https-url>`
  or any client that honors `HTTPS_PROXY`.
- The agent and broker identities and the agent's `secret.use` grant are
  created in the dashboard (here: `vv identity`, `vv api`).

## Driving it with vv

Preconditions:

- Baseline (`$V up`, `$V doctor` healthy).
- A Secret: `$V exec store "printf %s 'postgres://verify:synthetic-pw@db.invalid:5432/app' | varlatch values set DATABASE_URL --stdin"`.
- An agent identity, a broker identity with its credential in
  `$VV_STATE/local-broker.cred`, and the agent's grant:
  `$V identity agent "coding agent"`, `$V identity broker "local broker"`,
  then
  `$V api grant POST /organizations/verify/grants "{\"subjectIdentityId\":\"<agent idn_ from the identity transcript>\",\"scope\":{\"kind\":\"project\",\"projectId\":\"<prj_ from: $V api projects GET /organizations/verify/projects>\"},\"actions\":[\"secret.use\"]}"`
  (`[http 201]`).
- A destination: `P=$($V echo-https)` prints its port.
- The expected hash at the destination:
  `printf %s 'Bearer postgres://verify:synthetic-pw@db.invalid:5432/app' | sha256sum`.

- **Missing target.** Run
  `$V exec no-target 'varlatch run --agent-safe --agent "coding agent" --broker-credential-file "$VV_STATE/local-broker.cred" --allow-host 127.0.0.1:1 -- env'`.
  Exit 64; stderr `DATABASE_URL has no substitution target … Nothing was started.`
- **Missing broker credential.** Run
  `$V exec no-broker 'varlatch run --agent-safe --agent "coding agent" --allow-host 127.0.0.1:1 --target DATABASE_URL=header:authorization -- env'`.
  Exit 1; stderr `Agent-safe runs need a Broker credential`.
- **The agent's environment.** Run
  `$V exec agent-env 'varlatch run --agent-safe --agent "coding agent" --broker-credential-file "$VV_STATE/local-broker.cred" --allow-host 127.0.0.1:1 --target DATABASE_URL=header:authorization -- sh -c '\''echo "DATABASE_URL=$DATABASE_URL"; env | grep -E "^(HTTPS?_PROXY|VARLATCH_AGENT_RUN|VARLATCH_CONFIG_DIR)=" | sed -E "s#//[^@]*@#//<redacted>@#"; varlatch whoami; echo "whoami-exit=$?"'\'''`.
  Exit 0; `DATABASE_URL=vlch_ph_v1_…`, `HTTPS_PROXY=http://<redacted>@127.0.0.1:<broker port>`,
  `VARLATCH_AGENT_RUN=run_…`, `VARLATCH_CONFIG_DIR=$VV_STATE/tmp/varlatch-agent-run-…`
  (a fresh dir under `TMPDIR`, not the operator's store), `whoami-exit=77`
  with `gives the Agent no Varlatch credential`.
- **Substitution and scrubbing.** Run (with `$P` from `vv echo-https`)
  `$V exec substitute "SSL_CERT_FILE=\$VV_STATE/echo/cert.pem varlatch run --agent-safe --agent 'coding agent' --broker-credential-file \"\$VV_STATE/local-broker.cred\" --allow-host 127.0.0.1:$P --target DATABASE_URL=header:authorization -- sh -c 'echo \"agent sees: \$DATABASE_URL\"; varlatch request -H \"Authorization: Bearer \$DATABASE_URL\" https://127.0.0.1:$P/check'"`.
  Exit 0; stdout `{"youSent": {"authorization": "Bearer vlch_ph_v1_…"}}` (the
  echo was scrubbed back to the Placeholder); stderr `the broker replaced
  Secrets reflected in responses: DATABASE_URL 1`.
- **What the destination received.** Run
  `$V exec received 'cat "$VV_EVIDENCE/echo-received.jsonl"'`. The `/check`
  line has `"placeholderArrived": false` and an `authorizationSha256` equal
  to the expected hash above.

## Gotchas

- The Broker substitutes only into `https://` destinations and verifies
  TLS: `vv echo-https` uses a self-signed certificate, so pass
  `SSL_CERT_FILE=$VV_STATE/echo/cert.pem` to the `varlatch run`.
- Use `127.0.0.1:<port>`, not `localhost:<port>`: the Broker may dial `::1`
  first, where `echo-https` does not listen (`connection refused`, 502).
- `varlatch request` exits 0 even when the Broker refused with 502: read
  stderr (`the Broker refused the request`) and the destination's receipts.
- In double-quoted `vv exec` commands, escape `\$` for everything that must
  expand inside the run (`$VV_STATE`, `$DATABASE_URL`), and leave `$P`
  unescaped.
- The run warns `currently has no secret.use Grant here` without the grant
  but still starts; what a request then gets has not been driven yet:
  record it here when it is.
- Every stored Secret in the environment needs a `--target` or `--omit`,
  not just the one under test.
