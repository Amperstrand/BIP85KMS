# `conwrt-bip85-v1` — the fleet derivation scheme

This is the normative description of what bip85kms derives. It is written so
that a client (the conwrt KMS client, or anything else) can verify itself
against the same vectors: `test/goldens/fleet-conwrt-bip85-v1.json` is the
conformance set and `python/bip85_reference.py` an independent implementation
of everything below.

**Standards vs. convention.** The key MATERIAL follows standards — BIP-39,
BIP-32, BIP-85, NIP-06, RFC 7748, RFC 8032. Everything labelled CONVENTION in
this document is this project's own choice: the identifier grammar, the index
rule, which application a purpose uses and how its bytes become a key type.
See [STANDARDS-ALIGNMENT.md](STANDARDS-ALIGNMENT.md).

**Statelessness.** Derivation is a pure function of the mnemonic, the purpose
and the identifier. Nothing derived is stored, anywhere: the KMS holds one
mnemonic and recomputes every key on demand. `fleet check` is the only piece
that looks at a list of identifiers, and it is a consumer-side safety net, not
part of derivation.

## 1. The secret and the key source

The secret is a BIP-39 mnemonic: **English wordlist, 12, 15, 18, 21 or 24
words, valid checksum** (128 … 256 bits). The BIP-39 passphrase is empty. 24
words is what a fleet seed should be; the shorter lengths are accepted
because BIP-39 defines them.

    mnemonic ──BIP-39 (PBKDF2-HMAC-SHA512, 2048)──► seed ──BIP-32──► master key m

Derivation never owns the secret. It talks to a **key source** with exactly
two operations, both asynchronous because a hardware or network signer is:

| operation                            | returns                                                            |
|--------------------------------------|--------------------------------------------------------------------|
| `bip85Entropy(app, params)`          | the 64 bytes of BIP-85 entropy at `m/83696968'/{app}'/…`           |
| `nip06SecretKey(account)`            | the 32-byte secp256k1 private key at `m/44'/1237'/{account}'/0/0`   |

and one public attribute, `rootFingerprint`: the BIP-32 master fingerprint
of the key the source holds (below).

`app` must be an application number registered in the BIP-85 spec; every path
segment is hardened. The only source implemented is the **seed file**
(`src/fleet/node/seed-file-source.ts`); one backed by the Amperstrand signer
project would implement the same two operations and nothing else would
change.

A seed file is a regular file (no symlink), owned by the running uid, mode
`0400`, at most 4096 bytes of UTF-8 text holding the mnemonic (whitespace
between words is free). `--allow-insecure-seed-file` relaxes the checks for
tests and always prints a warning; what it lets through can still be
unreadable, and every way of failing to open the file is the same
`SEED_FILE_UNREADABLE` refusal. The seed is never read from an environment
variable and there is no mnemonic argument.

### The seed is pinned by its master fingerprint

A BIP-39 checksum proves a mnemonic is well-formed, not that it is the right
one. A wrong-but-valid seed file derives a different key for every purpose of
every identifier, silently. A deployment therefore names its fleet seed by
the **BIP-32 master fingerprint**:

    root = HASH160( compressed master public key )[0..4]        8 lower-case hex

HASH160 is RIPEMD-160 over SHA-256. The fingerprint is public information:
it identifies a seed and derives nothing from it, so it is printed, recorded
and logged. `fleet root` prints it; record it with the paper backup when the
fleet seed is created.

`--expect-root <8 hex>` (on `fleet root`, `fleet derive` and `fleet serve`)
pins it. A source whose fingerprint differs is refused with `ROOT_MISMATCH`
— on `fleet serve` before stdin is read — and nothing is derived. A source
that does not report a well-formed fingerprint is refused with `BAD_ROOT`,
pinned or not. The refusal names both fingerprints and never a secret.

The fingerprint is computed independently of this implementation by the
Python reference, and anchored to the BIP-32 text itself: a serialized
extended key records its *parent's* fingerprint, so the `m/0'` xprv of the
spec's test vector 1 states that vector's master fingerprint.

## 2. Identifiers  (CONVENTION)

    id      ::= "mac:" 12×[0-9a-f] [ "#" n ]        n ≥ 1, no leading zero

The MAC is the unit's canonical vendor MAC as recorded in the registry, in
lower-case hex without separators. The optional `#n` suffix is the collision
counter a registry records as `idx_bump` (§4). Serial and UUID identifiers
are reserved for a later version of the scheme and are refused.

## 3. Purposes and the index rule  (CONVENTION)

    idx = BE32( SHA-256( "conwrt-bip85/index/v1" ‖ purpose ‖ 0x00 ‖ id ) )[0..4] & 0x7FFFFFFF

`purpose` and `id` are the exact strings of their grammars, the id including
any `#n`. The result lies in `[0, 2^31)` — the range of a hardened BIP-32
index, and of a NIP-06 account. The rule is **unkeyed**: anyone can compute an
index, so consumers plan and check paths without asking the KMS. Only the step
index → key needs the mnemonic.

| purpose        | standard   | application   | path (idx = fleet index)           | value                                            | public                |
|----------------|------------|---------------|------------------------------------|--------------------------------------------------|-----------------------|
| `root_pw`      | BIP-85     | PWD BASE64    | `m/83696968'/707764'/20'/{idx}'`   | 20-char password                                 | —                     |
| `wifi:<net>`   | BIP-85     | HEX           | `m/83696968'/128169'/32'/{idx}'`   | 64 hex chars (WPA PSK)                           | —                     |
| `provision_key`| BIP-85     | HEX           | `m/83696968'/128169'/32'/{idx}'`   | 64 hex chars                                     | —                     |
| `wg`           | BIP-85     | HEX → X25519  | `m/83696968'/128169'/32'/{idx}'`   | base64, clamped scalar                           | base64                |
| `wg_psk`       | BIP-85     | HEX           | `m/83696968'/128169'/32'/{idx}'`   | base64 (raw 32 bytes)                            | —                     |
| `ssh_hostkey`  | BIP-85     | HEX → Ed25519 | `m/83696968'/128169'/32'/{idx}'`   | OpenSSH private key file                         | `ssh-ed25519 …` line  |
| `age`          | BIP-85     | HEX → X25519  | `m/83696968'/128169'/32'/{idx}'`   | `AGE-SECRET-KEY-1…`                              | `age1…`               |
| `nostr`        | NIP-06     | —             | `m/44'/1237'/{idx}'/0/0`           | `nsec…`                                          | `npub…`               |

`<net>` is `[a-z0-9_-]{1,16}`: every `wifi:<net>` is its own purpose with its
own index, the same key type.

### How bytes become a key  (CONVENTION, each rule taken from its standard)

* **HEX purposes** take the first 32 of the 64 bytes of BIP-85 entropy
  (`m/83696968'/128169'/32'/{idx}'` — the spec truncates trailing bytes).
* **`root_pw`** is the BIP-85 PWD BASE64 application at `pwd_len = 20`: base64
  of all 64 bytes, first 20 characters. That is the RFC 4648 alphabet, which
  contains none of `` ` ``, `$`, `|`; **PWD BASE85 is never used**, its RFC
  1924 alphabet does. 20 characters are 120 bits.
* **`wg`** — a WireGuard private key is 32 bytes. The stored value is the
  **clamped** scalar (RFC 7748 §5: clear the low 3 bits of byte 0, clear the
  top bit of byte 31, set the next bit). X25519 clamps its input anyway, so a
  scalar and its clamped form have the same public key
  `X25519(scalar, 9)`, base64. `wg genkey` emits unclamped bytes; both are
  valid WireGuard keys.
* **`wg_psk`** is 32 bytes of symmetric material, used exactly as derived (as
  `wg genpsk` output): no clamping, no public half.
* **`ssh_hostkey`** — the 32 bytes are the Ed25519 **seed** (RFC 8032
  §5.1.5): the scalar is derived from SHA-512(seed) and clamped there, so the
  stored bytes are never clamped. Container: the OpenSSH private key format
  (`PROTOCOL.key`), cipher `none`, KDF `none`, empty comment. `ssh-keygen`
  fills the two `checkint` values randomly; a deterministic KMS uses the first
  32 bits of `SHA-256(publicKeyBlob)`. `ssh-keygen -y` reads the file.
* **`age`** — the 32 bytes are the identity, unclamped ("an X25519 identity is
  `read(CSPRNG, 32)`"); Bech32 with HRP `AGE-SECRET-KEY-` in upper case. The
  recipient is `X25519(identity, 9)`, Bech32 HRP `age`.
* **`nostr`** — NIP-06: `m/44'/1237'/{account}'/0/0` straight from the master
  key, where **the fleet index IS the account index**. The last two segments
  are not hardened: that is the NIP-06 path as specified. `nsec`/`npub` are
  Bech32 (NIP-19) of the 32-byte key and of its x-only public key.

## 4. Collisions and `fleet check`  (CONVENTION)

`idx` is uniform over 2^31 values, so for n identifiers under one purpose
the probability of any collision is about `n(n−1)/2^32`:

| n     | P(≥ 1 collision) |
|-------|------------------|
| 10    | 2.1e-8           |
| 100   | 2.3e-6           |
| 1000  | 2.3e-4           |
| 10000 | 2.3e-2           |

The HEX purposes share one path shape, hence one index space: count
`n × (HEX purposes in use)`. A collision means two entries derive the same
bytes — the same secret serving two roles.

**Accidental and forced collisions.** The table is the *accidental* case. The
index rule is unkeyed, so it says nothing about an adversary: anyone can
compute the index of any (purpose, identifier) pair, so someone who can get
an identifier of their choosing into the registry — a device they control, a
forged entry — can search for an identifier that lands on a target device's
index under a chosen purpose (seconds on one core) and would then be handed
that device's secret. `fleet check` is the **only** defence against that.
That is why it has to cover the whole registry, and why it never passes on a
check it could not perform.

`fleet check --ids FILE [--wifi-net NAME]...` reads a registry export (JSON
Lines, one `{"id": "mac:…", "idx_bump": 1}` per line, in registry order;
`idx_bump` optional, other keys ignored) and **identifiers only** — no seed,
no secrets. It **fails closed (exit 1)** when:

1. **A collision.** Any two entries would derive the same path. It names both
   identifiers, the purpose and the path, and prints the first free suffix
   for the newer identifier: record it as `idx_bump`.
2. **An empty registry.** The export holds no identifier. An empty or failed
   export checks nothing, so it passes nothing.
3. **An unchecked purpose family.** Without `--wifi-net`, *every* `wifi:<net>`
   purpose of every identifier is unchecked. The summary then carries
   `"unchecked": ["wifi"]` and `"ok": false`.

A network named twice (`--wifi-net fleet --wifi-net fleet`, or `fleet,guest`
together with `guest`) is none of these: it is the same `wifi:<net>` purpose
twice in the purpose list, which would pair every identifier *with itself*
and suggest a suffix for each. The purpose list must be explicit — the
library refuses a repeated purpose (`validateCheckPurposes`) and the command
line a repeated network (a usage error, exit `2`) — and the collision test
does not run.

**The gate.** Registering an identity — adding an identifier to the
registry, and provisioning a device from it — must be gated on a `fleet
check` that **exits `0`** over the complete registry with every Wi-Fi
network named. A check that was not run, that exited `1`, or that ran
without the Wi-Fi networks is not a pass.

The derivation itself never consults a registry; a bumped identifier is
simply a different `id` string and therefore a different index.

## 5. Request  (CONVENTION)

One JSON object, at most **4096 bytes**, exactly four keys:

```json
{"scheme":"conwrt-bip85-v1","id":"mac:020000000001","purposes":["root_pw","wifi:fleet","ssh_hostkey"],"public_only":false}
```

| key           | rule                                                                  |
|---------------|-----------------------------------------------------------------------|
| `scheme`      | exactly `"conwrt-bip85-v1"`                                           |
| `id`          | an identifier (§2)                                                    |
| `purposes`    | array of 1 … 32 purpose strings (§3), no duplicates                   |
| `public_only` | explicit boolean — `true` returns public halves only, never a value   |

The schema is strict: unknown keys, missing keys, duplicate keys, a foreign
scheme, a bad identifier or purpose, non-UTF-8 and oversized input are all
refused. Error messages name the field and the rule; they **never echo a value
from the request**.

## 6. Response

```json
{"scheme":"conwrt-bip85-v1","values":{"root_pw":{"app":707764,"path":"m/83696968'/707764'/20'/33866236'","value":"ORV6vHB3TcwiOpTkcCHW","public":null}}}
```

Per purpose, in request order: `app` (BIP-85 application number, `null` for
NIP-06), `path` (reveals only the unkeyed index), `value` (omitted entirely
when `public_only` is true) and `public` (`null` when the purpose has none).

## 7. Commands

| command        | needs the seed | does                                                            |
|----------------|----------------|-----------------------------------------------------------------|
| `fleet index`  | no             | prints the index of a purpose and an identifier                |
| `fleet check`  | no             | the collision test of §4                                        |
| `fleet root`   | yes            | prints the seed's master fingerprint; derives nothing; honours `--expect-root` |
| `fleet derive` | yes            | one request from a file or stdin → the response on stdout      |
| `fleet serve`  | yes            | the forced-command mode: one request on stdin, one audit line   |

Exit codes: `0` success, `1` refused or failed, `2` usage error.

### `fleet serve`

    restrict,command="/usr/local/bin/bip85kms fleet serve --expect-root <master fingerprint>" ssh-ed25519 <client key>

The path is absolute on purpose: sshd runs a forced command with its own
`PATH`, which need not hold `/usr/local/bin`.

One process serves one request: stdin → exactly one request (≤ 4096 bytes,
then EOF, within 10 s); stdout → the response, one line; exit `0` on success,
`1` with a one-line message on the stream that still works otherwise. The seed
is checked before stdin is touched, so a misconfigured KMS refuses without a
client — including a seed that is not the pinned one (`--expect-root`, §1).
No prompts, no network, no state: sshd is the authenticator and deleting the
line is the revocation.

Exactly one **audit line** is written — never a value:

    bip85kms-fleet-audit v=1 ts=<UTC ISO-8601> key=<fingerprint|-> from=<addr:port|-> root=<master fingerprint|-> event=derive result=<ok|refused> [reason=<kebab>] [source=<kind>] [id=<id|->] [purposes=<csv|->] [public_only=<bool|->]

* `key` is the `ssh-keygen -l` fingerprint of the key that authenticated,
  computed from the key itself in the file sshd names in `SSH_USER_AUTH`. That
  needs `ExposeAuthInfo yes` in `sshd_config`; without it the field is `-`.
* `from` is the client address of `SSH_CONNECTION`.
* `root` is the master fingerprint of the seed that answered (§1). It is `-`
  exactly when nothing was derived: no key source was opened, or its
  fingerprint could not be established. On a pin mismatch it is the
  fingerprint of the seed that was *found*.
* Fields that would echo a refused request hold `-` unless the value passes
  its grammar on its own.
* `reason` appears on refusals only (`empty`, `unknown-scheme`,
  `too-large`, `stdin-timeout`, `insecure-seed-file`, `root-mismatch`,
  `bad-root`, …).

**Where the audit line goes.** By default to stderr — which sshd forwards to
the *client*. A deployment that needs a server-side audit trail passes
`--audit-file PATH`: the line is appended there instead (one `write(2)` per
line, `O_APPEND`, file created `0600`). The file is opened for appending
before the seed is read and before stdin is, and if it cannot be — it is a
directory or a symlink, it is not writable, or it already exists with a mode
that lets group or other read it (`chmod 0600`) — serving is refused: never
unaudited. A pre-existing file is not tightened behind the operator's back,
because the trail lists every identifier and purpose requested.

**`/dev/null` is not an audit target — nor is any other character device
that is not a terminal.** A line written to `/dev/zero` is not lost to an
error: the device takes it and records nothing. Without `--audit-file`,
stderr redirected to `/dev/null` (`2>/dev/null`, or descriptor 2 closed at
exec — Node re-opens a closed stdio descriptor on `/dev/null`) is refused, as
is `--audit-file /dev/null`. That is told by device number, `fstat` of the
descriptor against `stat` of `/dev/null`: a descriptor has no path. Any other
character device that is not a terminal is refused in stderr mode by `fstat`
alone (`S_ISCHR`, and not `isatty`), named by the path `/proc/self/fd/2`
still knows or by its device numbers. A pipe, a regular file and a terminal
are audit targets; a pipe whose reader discards the line, or a terminal
nobody reads, cannot be detected by any process.

**The audit line is written before the response — and the response depends on
it.** A release is recorded before it is attempted, and the record must have
*landed*: without `--audit-file` the write to stderr is awaited exactly like
the write of the response to stdout (a real stream reports a failure — EPIPE,
ENOSPC — afterwards, through the write callback and as an `error` event);
with it, the audit file must take every byte of the line. When the line could
not be written, no response is released: the exit code is `1`, and one line on
the stream that still works says so. Never unaudited, never a stack trace.

A write that took only part of the line leaves a fragment in the audit file:
the record of a release that was refused. It is left in place, and the next
line gets a line of its own — when the file does not end in a line end, one
is written first, and a failure to write it is a failed audit write (no
response). Whether it does is looked at through a second, read-only open of
the path; a file this account cannot read back (mode `0200` — a trail it may
append to but not read) cannot be looked at, and there the line end is
written anyway: an empty line before the record where the file already ended
in one, never a record glued to the fragment before it.

If stdout refuses the *response* after its audit line was written, that is one
line on stderr and exit `1`: never a stack trace, never a second audit line.
`result=ok` therefore means *derived and released to the channel*.

Threat model: whoever holds the client key can pull **any** identifier's
secrets. Bind the key with `from=` where possible, keep the KMS host's other
users out, and treat the audit trail as the record of what was taken.

## 8. Vectors and change control

* `test/vectors/bip-0085-test-vectors.json` — the 15 official BIP-85 vectors,
  mechanically transcribed from the committed spec snapshot.
* `test/vectors/bip-0039-english.json`, `nip-06.md` — the official BIP-39 and
  NIP-06 vectors.
* `test/goldens/fleet-conwrt-bip85-v1.json` — four golden vectors of this
  scheme, every one derived from the published 12-word BIP-39 test mnemonic
  (`abandon … about`). They are public by construction.

A new implementation verifies itself by deriving the goldens from that
mnemonic; `python/bip85_reference.py --selftest` is a complete worked example.

Anything that moves a key — the index domain string, a purpose's application,
path or encoding, a key-type mapping — is a new scheme name, not a change to
`conwrt-bip85-v1`. Adding a purpose or a seed source is not.
