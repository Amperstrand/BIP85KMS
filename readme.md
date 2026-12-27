# BIP85KMS — stateless deterministic key derivation

**purpose + identifier → key.** One BIP-39 mnemonic is the whole secret. Every
key of every device is recomputed from its purpose and the device's
identifier, so there is no database of keys anywhere: nothing to leak, nothing
to back up but the mnemonic, nothing to reconcile.

The key material follows published standards — **BIP-39 → BIP-32 → BIP-85**,
with **NIP-06** for Nostr keys and the key types' own standards (RFC 7748,
RFC 8032, OpenSSH, age) — and every official test vector of those standards is
run against this code. Access is an **SSH forced command**: no listener, no
port, no authentication design of our own.

> **Use at your own risk.** This is a small, heavily tested tool, not an
> audited product. Whoever can run `fleet serve` can derive *any* device's
> secrets. Read [Security](#security) before deploying.

## How it works

```
purpose + identifier ──(index rule, unkeyed)──► index ──► path ──► key

  BIP-39 mnemonic ──► BIP-32 master key ──┬──► BIP-85 entropy   m/83696968'/{app}'/…   (all hardened)
                                          └──► NIP-06            m/44'/1237'/{account}'/0/0
```

* **Stateless.** Derivation is a pure function of (mnemonic, purpose,
  identifier). Nothing derived is ever stored; a key exists only in the
  response that asked for it.
* **Unkeyed index.** `idx = BE32(SHA-256("conwrt-bip85/index/v1" ‖ purpose ‖
  0x00 ‖ id))[0..4] & 0x7FFFFFFF`. Anyone can compute an index, so consumers
  plan and check paths without the seed; only `index → key` needs it.
* **No secret in derivation.** The derivation asks a *key source* for bytes
  and never sees the mnemonic. The seed file is the only source today; one
  backed by a hardware signer can be added without touching derivation.

The scheme is specified in [docs/SCHEME.md](docs/SCHEME.md); which parts are
standards and which are this project's convention is in
[docs/STANDARDS-ALIGNMENT.md](docs/STANDARDS-ALIGNMENT.md).

## Purposes

| purpose         | standard   | path (`idx` = the fleet index)             | value                               | public               |
|-----------------|------------|--------------------------------------------|-------------------------------------|----------------------|
| `root_pw`       | BIP-85     | `m/83696968'/707764'/20'/{idx}'` (PWD BASE64) | 20-char password (120 bit)       | —                    |
| `wifi:<net>`    | BIP-85     | `m/83696968'/128169'/32'/{idx}'` (HEX)      | 64 hex chars (WPA PSK)              | —                    |
| `provision_key` | BIP-85     | `m/83696968'/128169'/32'/{idx}'` (HEX)      | 64 hex chars                        | —                    |
| `wg`            | BIP-85     | HEX → X25519 (RFC 7748)                    | base64 private key                  | base64 public key    |
| `wg_psk`        | BIP-85     | HEX, 32 raw bytes                          | base64 preshared key                | —                    |
| `ssh_hostkey`   | BIP-85     | HEX → Ed25519 seed (RFC 8032)              | OpenSSH private key file            | `ssh-ed25519 …`      |
| `age`           | BIP-85     | HEX → X25519 identity (age)                | `AGE-SECRET-KEY-1…`                 | `age1…`              |
| `nostr`         | NIP-06     | `m/44'/1237'/{idx}'/0/0`                    | `nsec…`                             | `npub…`              |

An identifier is `mac:<12 lowercase hex>` (the unit's canonical MAC), with an
optional `#n` collision suffix. **PWD BASE85 is never used** — its alphabet
contains `` ` ``, `$` and `|`; PWD BASE64 does not.

## Install and run

Node 22 or later.

```sh
npm ci && npm run build:cli          # -> dist/cli.js, a single-file ESM bundle
install -D -m 0755 dist/cli.js /usr/local/lib/bip85kms/cli.mjs
printf '#!/bin/sh\nexec /usr/bin/node /usr/local/lib/bip85kms/cli.mjs "$@"\n' > /usr/local/bin/bip85kms
chmod 0755 /usr/local/bin/bip85kms
```

The wrapper names `node` by its **absolute path**. It is run by sshd's forced
command, which uses sshd's own `PATH` — there `node` need not be found, and
the KMS would answer `command not found` (exit 127). `/usr/bin/node` is where
most distributions put it; confirm on the host with `command -v node` and
write that path.

For development, `npx tsx src/cli.ts …` runs the same thing from source.

### Exit codes

Every command exits `0` on success, `1` on a refusal or a mismatch, or `2`
on a malformed argument or pin.

| exit   | meaning                       | examples                                                                                                                                                                                                                                                             |
|--------|-------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `0`    | success                       | the request was served; `fleet root` printed the fingerprint; `fleet check` found no collision and could check every purpose                                                                                                                                         |
| `1`    | refusal or mismatch           | a seed file that is not `0400`; a seed that is not the pinned one; a request the schema refuses; a `fleet check` that found a collision or left a purpose unchecked; a file or stream that could not be read or written; an audit line `fleet serve` could not write |
| `2`    | malformed argument or pin     | an unknown, missing or malformed argument; an `--expect-root` that is not 8 hex digits; a `--wifi-net` that is not a network name, or names a network twice                                                                                                          |

`--help` is a success. A failed write to stdout or stderr (a closed pipe, a
full disk, a read-only descriptor) is exit `1` — never a stack trace. It is
also one line on the other stream, except on stdout when stdout is not a
terminal: there the line would be read as data (a fingerprint, a response, a
JSON summary), so only the exit code says it. `fleet serve` holds every rule
itself (below).

### The seed

A seed file is a BIP-39 mnemonic — **English wordlist, 12, 15, 18, 21 or 24
words, valid checksum** — in a regular file owned by the account that runs the
KMS, with mode `0400`. Twenty-four words (256 bits) is what a fleet seed should
be; the shorter lengths are accepted because BIP-39 defines them.

```sh
install -d -m 0700 -o kms -g kms /etc/conwrt-fleet
# …write the mnemonic there with an editor or `cat > …`, as that account, then:
chmod 0400 /etc/conwrt-fleet/master.seed
```

The seed is never read from an environment variable and there is no mnemonic
argument. A file that is a symlink, not mode 0400, not owned by the current
uid, not a regular file or over 4 KiB is refused. `--allow-insecure-seed-file`
relaxes the checks for tests and always warns.

### Confirming the seed is *the* fleet seed

A BIP-39 checksum proves a mnemonic is *well-formed*, not that it is the
right one. A wrong-but-valid file — another file, a mistyped word (1 in 16
for 12 words, 1 in 256 for 24) — derives a whole different key set with **no
symptom**, and every device would receive passwords nobody can reproduce
from the paper backup.

So a deployment **pins itself to the fleet's fingerprint** — the BIP-32
master fingerprint, the first four bytes of HASH160 of the master *public*
key. It is public information (it identifies a seed and derives nothing),
so it is safe to record:

```sh
$ bip85kms fleet root --seed-file /etc/conwrt-fleet/master.seed
73c5da0a
```

(That is the published test mnemonic's; yours will differ.)

1. **Record it** when the fleet seed is created — `fleet root` prints it —
   in the private registry, next to the paper backup.
2. **Pin it** everywhere the seed is used, with `--expect-root <8 hex>`:
   on `fleet serve` (in the forced command) and on `fleet derive`. A seed
   with another fingerprint is refused, exit `1`, *before* the request is
   read and before anything is derived.
3. **Check it in a restore drill**:
   `bip85kms fleet root --seed-file <restored> --expect-root <recorded>` —
   exit `0` only if the restored seed is the fleet's.
4. **Read it in the audit trail**: every audit line of `fleet serve` carries
   `root=<fingerprint>`.

`root=-` in an audit line means nothing was derived: the request was refused
before any key was asked for one — no key source could be opened, or the
seed's fingerprint could not be established.

### `fleet index` — no seed needed

```sh
$ bip85kms fleet index --purpose root_pw --id mac:020000000001 --json
{"scheme":"conwrt-bip85-v1","purpose":"root_pw","id":"mac:020000000001","index":33866236,"standard":"BIP-85","app":707764,"path":"m/83696968'/707764'/20'/33866236'"}
```

### `fleet derive` — one request, offline

```sh
$ bip85kms fleet derive --seed-file /etc/conwrt-fleet/master.seed --request - <<'EOF'
{"scheme":"conwrt-bip85-v1","id":"mac:020000000001","purposes":["root_pw"],"public_only":false}
EOF
{"scheme":"conwrt-bip85-v1","values":{"root_pw":{"app":707764,"path":"m/83696968'/707764'/20'/33866236'","value":"ORV6vHB3TcwiOpTkcCHW","public":null}}}
```

(The value above is a golden vector: it comes from the *published* BIP-39
test mnemonic and is public.)

A request is one JSON object of at most 4096 bytes with exactly four keys:
`scheme` (`"conwrt-bip85-v1"`), `id`, `purposes` (1 … 32, no duplicates) and
`public_only` (an explicit boolean). The schema is strict — unknown, missing or
duplicate keys, a foreign scheme, a bad purpose or identifier and oversized
input are refused — and error messages never echo what was sent. With
`public_only: true` the response carries public halves only and no `value`
anywhere.

`--expect-root <8 hex>` pins the seed here too: a seed whose master
fingerprint differs is refused before the request is read.

### `fleet serve` — the KMS behind SSH

One process serves one request: stdin → request, stdout → response, exit `0`;
otherwise exit `1` with a one-line message, on the stream that still works.
No prompts, no network, no state.

```
restrict,command="/usr/local/bin/bip85kms fleet serve --expect-root <fingerprint>" ssh-ed25519 <client key>
```

```sh
$ printf '%s' '{"scheme":"conwrt-bip85-v1","id":"mac:020000000001","purposes":["root_pw","wg"],"public_only":false}' \
  | ssh -i fleet-client.key kms@kms-host
```

That `authorized_keys` line is the whole access model: sshd authenticates,
`restrict` turns everything else off (no shell, no port forwarding, no agent
or X11 forwarding, no pty), and deleting the line revokes the key. A
client-supplied command is ignored; only the request on stdin reaches the KMS.

**Use the absolute path.** sshd runs a forced command with *its own* `PATH`,
which need not contain `/usr/local/bin` — where the install step above puts
the wrapper. A wrong path fails closed (`command not found`, exit 127), but
that is a confusing way to find out.

**Pin the seed in it.** `--expect-root <fingerprint>` makes a KMS that is
handed the wrong seed file refuse every request, instead of quietly serving
a different key set.

One **audit line** is written per request and never contains a value:

```
bip85kms-fleet-audit v=1 ts=2026-12-25T19:44:14.144Z key=SHA256:mywWGpnxjJC35QwgQon8+9xRu61Q2zFRrXoXkWamXWw from=127.0.0.1:33432 root=73c5da0a event=derive result=ok source=seed-file id=mac:020000000001 purposes=root_pw,wg,nostr public_only=false
```

* `key=` is the fingerprint of the key that authenticated — the same one
  `ssh-keygen -lf` prints — taken from the file sshd names in `SSH_USER_AUTH`.
  That needs `ExposeAuthInfo yes` in `sshd_config`; without it the field is `-`.
* `from=` is the client address of `SSH_CONNECTION`.
* `root=` is the master fingerprint of the seed that answered (above; the
  example shows the published test mnemonic's). `-` means nothing was
  derived: the request was refused before any key was asked for one.
* **sshd forwards a forced command's stderr to the client**, so an audit line
  on stderr is seen by the caller, not kept on the server. For a server-side
  trail, add `--audit-file PATH`: the line is appended there instead (created
  `0600`). The file is opened for appending before the request is read; if it
  cannot be — it is a directory or a symlink, it is not writable, or it
  already exists with a mode that lets group or other read it (`chmod 0600`
  it) — serving is refused.
* **No response without an audit line.** The line is *written* before the
  response is released, in either mode: the write to stderr is awaited like
  the response itself is, and the audit file must take every byte of it. When
  that fails — the client's pipe closed, a full disk, a filesystem that went
  read-only — **no response is released**: the exit code is `1`, and one line
  on the stream that still works says so. Never a stack trace. A line a full
  disk cut short stays in the audit file as it landed — the record of a
  release that was refused —, and the next line gets a line of its own: a
  file that does not end in a line end is given one first, and a failure to
  write that is a failed audit write too. A file the service account cannot
  read back (`chmod 0200`: a trail it may append to but not read) cannot be
  looked at, and is given its line end first as well — one empty line before
  a record when the file already ended in a line end, never two records read
  as one.
* **`/dev/null` is not an audit target — nor is any other character device
  that is not a terminal.** stderr redirected there (`2>/dev/null`, or
  descriptor 2 closed at exec — Node re-opens it on `/dev/null`) would throw
  the line away, so `fleet serve` refuses and names `--audit-file`;
  `2>/dev/zero` takes the line and records nothing, and is refused the same
  way. A pipe, a regular file and a terminal are audit targets; a pipe whose
  reader discards the line, or a terminal nobody reads, cannot be detected
  by any process. `--audit-file /dev/null` is refused for the same reason.
* If stdout refuses the *response* after its audit line was written, that is
  one line on stderr and exit `1` — the release is on record; a second audit
  line is never written.

### `fleet check` — collision test over identifiers

The index has 31 bits per purpose. For n identifiers the chance of any
collision is about `n(n−1)/2^32` (n = 100: 2.3e-6; n = 1000: 2.3e-4). A
collision means two entries derive the same bytes.

```sh
$ bip85kms fleet check --ids registry.jsonl --wifi-net fleet --wifi-net guest
```

`registry.jsonl` is JSON Lines, one `{"id": "mac:…", "idx_bump": 1}` per
entry, in registry order. The command reads **identifiers only** — no seed, no
secrets — and fails closed (exit 1), naming both identifiers, the purpose and
the first free `#n` suffix for the newer one. It is a consumer-side safety net;
derivation itself never consults a registry.

Name every Wi-Fi network **once**. A network named twice (`--wifi-net fleet
--wifi-net fleet`) is not a collision: it is the same `wifi:<net>` purpose
twice, which would pair every identifier with itself — so it is a usage error
(exit 2) and the check does not run.

**It is also the only defence against a *forced* collision**, so it never
passes on a check it could not perform:

* The index is unkeyed. Anyone who can get an identifier of their choosing
  into the registry can pick one that lands on a device's index — the odds
  above are for accidental collisions only.
* So `fleet check` also **exits 1** when the registry export is **empty** (an
  empty or failed export checks nothing) and when no `--wifi-net` was given:
  then every `wifi:<net>` purpose went unchecked. It names what it could not
  check and why, and the summary carries `"unchecked": ["wifi"]`.

```sh
$ bip85kms fleet check --ids registry.jsonl
bip85kms: error: fleet check cannot pass — NOT checked: wifi:<net> (no --wifi-net was given); …
$ echo $?
1
```

**Gate identity registration on it.** No identifier is added to the registry
— and no device is provisioned from one — unless `fleet check` **exits `0`**
over the complete registry with every Wi-Fi network named.

## Security

* **The mnemonic is the whole secret.** Protect the seed file (mode 0400, a
  dedicated account), keep it out of backups and dotfile syncs, and back it up
  offline. Losing it loses every key; leaking it leaks every key.
* **Client key = every device's secrets.** A key that may run `fleet serve` can
  ask for any identifier. Bind it with `from=` where possible, keep other
  users off the KMS host, and read the audit trail.
* **Unlogged by design.** No value is ever written to stderr, the audit line or
  an error message. Refusals name the rule that was broken, never the request.
* **Fail closed.** An insecure seed file, an unknown scheme, a malformed
  request, an audit file that cannot be opened, an audit line that could not
  be written, an audit target that would not keep the line (`/dev/null`, any
  other character device that is not a terminal): each is a refusal, never a
  fallback.
* **The seed is pinned.** A deployment names its fleet seed by the master
  fingerprint (`--expect-root`) and refuses to derive from any other.
* **A published test mnemonic is recognised and warned about.** Every vector in
  this repository is derived from one, on purpose: they are public.

## Repository

```
src/master.ts            BIP-39 mnemonic -> BIP-32 master key
src/bip85/               BIP-85: the application table, entropy, DRNG, outputs
src/keys/                NIP-06 / NIP-19, X25519, Ed25519 + OpenSSH, age
src/fleet/               the conwrt-bip85-v1 scheme: index rule, purposes,
                         request schema, derivation, collision check, key source
src/fleet/node/          the seed-file source and `fleet serve` (Node only)
src/cli.ts               the command line
python/                  an independent, standard-library-only reference
test/vectors/            official BIP-39, BIP-85 and NIP-06 vectors (provenance inside)
test/goldens/            golden vectors of the scheme, from the published test mnemonic
```

Nothing under `src/bip85`, `src/keys` or `src/fleet` (outside `node/`) imports
a Node module; a test enforces it.

## Validation

```sh
npm run typecheck
npm test                   # vitest: every official vector, the goldens, the CLI, the Python reference
npm run test:reference     # the Python reference on its own (Python 3.9+)
```

What the suites check:

* **BIP-85: all 15 official vectors**, transcribed mechanically from a pinned
  snapshot of the spec and asserted field for field.
* **BIP-39: all 24 official vectors** (entropy, mnemonic, passphrased seed,
  master key); **NIP-06: both official vectors**; **RFC 7748 §6.1**.
* **The Python reference** (`python/bip85_reference.py`: `hashlib` and `hmac`
  only, curve arithmetic and RIPEMD-160 written out) reproduces every one of
  those sets and every fleet golden. It shares no code with the TypeScript
  implementation, so agreement is evidence rather than a shared bug.
* The CLI is exercised in-process and spawned end to end; the seed-file rules
  and `fleet serve` refusals are covered case by case.

## What is not here

* Deployment on a fleet host and the conwrt client that requests keys from it
  are separate work; this repository is the derivation engine and the forced
  command.
* A key source backed by the Amperstrand signer project. The interface it must
  implement is two derivation operations and its master fingerprint
  ([docs/SCHEME.md](docs/SCHEME.md) §1).

## License

[MIT](LICENSE)
