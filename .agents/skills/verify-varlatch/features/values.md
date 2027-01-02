# Store and manage values

A user stores an environment's configuration values in Varlatch, lists
them (names and flags, never values), replaces and deletes them, and
rotates a Secret with a grace period during which the previous value still
works. For a coding agent (assisted mode), a Secret's value never comes
from the command line, and replacing or deleting needs the human's explicit
`--replace` / `--confirm`.

## Sub-features

- `values-set-stdin` store a value from stdin (`--stdin`), or from a file (`--from-file`).
- `values-set-arg-human` a person stores a value given on the command line.
- `values-set-arg-refused` assisted mode refuses a Secret's value on the command line (exit 64).
- `values-generate` store a generated random value without showing it (`--generate hex:32`).
- `values-pad` store a value under 8 bytes with padding (`--pad`); an assisted run then starts and masks it whole.
- `values-list` list names, sensitivity, source and rotation state (`--json`).
- `values-replace-guard` assisted mode refuses to overwrite without `--replace <ITEM>` (exit 78).
- `values-rotate` rotate with a grace period; `rotating: true`; new value delivered.
- `values-rotate-complete` retire the previous value; `rotating: false`.
- `values-delete-guard` assisted mode refuses delete without `--confirm <ITEM>` (exit 78).
- `values-delete` delete with `--confirm`; the item disappears from the list.

## How to get to it (user POV)

- `varlatch values set <ITEM> [<value>] [--stdin | --from-file <path> | --generate <spec>] [--replace <ITEM>] [-e <env>]`
- `varlatch values list [--json] [-e <env>]`
- `varlatch values rotate <ITEM> [--stdin ...] [--grace <s>] [--replace <ITEM>]`, then `varlatch values rotate-complete <ITEM>`
- `varlatch values delete <ITEM> [--confirm <ITEM>]`
- The dashboard's environment page (not mapped: see README).

## Driving it with vv

Preconditions:

- Baseline (`$V up`, `$V doctor` healthy). No values stored.

- **Set from stdin.** Run
  `$V exec set-stdin "printf %s 'postgres://verify:synthetic-pw@db.invalid:5432/app' | varlatch values set DATABASE_URL --stdin"`.
  Exit 0; stdout `DATABASE_URL set (version ver_…).`
- **Value on the command line, assisted.** Run
  `$V exec set-arg-refused 'varlatch values set LOG_LEVEL debug'`. Exit 64;
  stderr `in assisted mode a Secret's value is never taken from the command
  line. Nothing was stored.`
- **Value on the command line, human.** Run
  `$V exec --human set-arg-human 'varlatch values set LOG_LEVEL debug'`.
  Exit 0; `LOG_LEVEL set (version ver_…).`
- **Generate.** Run `$V exec generate 'varlatch values set API_KEY --generate hex:32'`.
  Exit 0; stdout says `to a generated value (hex, 32 random bytes; not shown)`.
- **Pad a short value.** Run `$V exec pad 'printf %s 48z1 | varlatch values set DOOR_CODE --pad --stdin'`, then
  `$V exec pad-run 'varlatch run --omit LOG_LEVEL -- sh -c '\''echo "$DOOR_CODE"; printf %s "${DOOR_CODE#*:}" | sha256sum'\'''`.
  Exit 0; stdout `[REDACTED:DOOR_CODE]` and the hash of `48z1`; stderr says it is masked only as a whole.
  `$V exec pad-delete 'varlatch values delete DOOR_CODE --confirm DOOR_CODE'` cleans up.
- **List.** Run `$V exec list 'varlatch values list --json'`. Exit 0;
  `items` has `API_KEY`, `DATABASE_URL`, `LOG_LEVEL`, each `"sensitive": true,
  "source": "self", "rotating": false`; no value appears anywhere.
- **Replace guard.** Run
  `$V exec replace-refused "printf %s other | varlatch values set DATABASE_URL --stdin"`.
  Exit 78; stderr `DATABASE_URL already has a value … add --replace
  DATABASE_URL. Nothing was stored.`
- **Rotate.** Run
  `$V exec rotate "printf %s 'postgres://verify:rotated-pw@db.invalid:5432/app' | varlatch values rotate DATABASE_URL --stdin --grace 3600 --replace DATABASE_URL && varlatch values list --json"`.
  Exit 0; `DATABASE_URL rotating — new primary ver_…, previous value valid
  until …`; the list shows `DATABASE_URL` with `"rotating": true`.
- **New value delivered.** Run
  `$V exec rotated-run 'varlatch run --omit LOG_LEVEL -- sh -c '\''printf %s "$DATABASE_URL" | sha256sum'\'''`.
  The hash equals `printf %s 'postgres://verify:rotated-pw@db.invalid:5432/app' | sha256sum`
  (`ef9ec6f2…051a96`).
- **Complete rotation.** Run
  `$V exec rotate-complete 'varlatch values rotate-complete DATABASE_URL && varlatch values list --json'`.
  Exit 0; `previous value retired`; `"rotating": false`.
- **Delete guard and delete.** Run `$V exec delete-refused 'varlatch values delete API_KEY'`
  (exit 78, `Nothing was deleted.`), then
  `$V exec delete 'varlatch values delete API_KEY --confirm API_KEY && varlatch values list --json'`.
  Exit 0; `API_KEY deleted from development.`; the list no longer has `API_KEY`.

## Gotchas

- There is no `values get`: reading a value is `varlatch run` (see
  [run.md](run.md)). Prove a value by hashing it inside the run.
- Without an active Contract every item is a Secret; `LOG_LEVEL=debug` is
  then a short Secret, and an assisted `run` that does not `--omit` it
  exits 78.
- `--stdin` stores the bytes as given: use `printf %s`, not `echo`, or the
  value gets a trailing newline and the hashes differ.
- `values rotate` of an item that has a value needs `--replace` in assisted
  mode too.
