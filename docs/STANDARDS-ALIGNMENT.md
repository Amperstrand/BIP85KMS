# Standards alignment

Owner's ruling (2026-12-25): *"bip85kms was an experiment and we should
probably align with existing proposals or standards (nobody uses bip85kms so
backwards compatibility is not an issue) … the idea of bip85kms is that we
generate deterministic per device keys and entropy so that we don't need a
database of keys but can derive things based on their purpose and
identifier."*

This document says, for every piece of the system, whether it follows a
standard — and which — or is this project's own convention. [SCHEME.md](SCHEME.md)
is the normative text of the scheme itself.

## 1. Key type → standard

| what                       | standard                                                        | where                        |
|----------------------------|-----------------------------------------------------------------|------------------------------|
| mnemonic → seed            | BIP-39 (PBKDF2-HMAC-SHA512, 2048 rounds; 12/15/18/21/24 words; English wordlist; checksum verified) | `src/master.ts` |
| seed → root key            | BIP-32 (master from `HMAC-SHA512("Bitcoin seed", seed)`)         | `@scure/bip32`               |
| entropy                    | BIP-85: `HMAC-SHA512("bip-entropy-from-k", k)` at `m/83696968'/{app}'/…`, **every segment hardened, registered applications only** | `src/bip85/` |
| root password              | BIP-85 application 707764' PWD BASE64 (`pwd_len = 20`)           | `src/fleet/purposes.ts`      |
| Wi-Fi PSK, provision key   | BIP-85 application 128169' HEX (`num_bytes = 32`), 64 hex chars  | `src/fleet/purposes.ts`      |
| WireGuard key              | BIP-85 HEX 32 bytes → X25519 scalar (RFC 7748 §5 clamping)       | `src/keys/x25519.ts`         |
| WireGuard preshared key    | BIP-85 HEX 32 bytes, used as is (symmetric material)             | `src/fleet/purposes.ts`      |
| SSH host key               | BIP-85 HEX 32 bytes → Ed25519 seed (RFC 8032 §5.1.5) in the OpenSSH private key format (`PROTOCOL.key`) | `src/keys/ed25519-openssh.ts` |
| age identity               | BIP-85 HEX 32 bytes → age X25519 identity (age specification)   | `src/keys/age.ts`            |
| Nostr key                  | NIP-06 `m/44'/1237'/{account}'/0/0` from the BIP-32 root; NIP-19 `nsec`/`npub` | `src/keys/nip06.ts`, `src/keys/nip19.ts` |

Mapping BIP-85 entropy to a key *type* is not standardised by BIP-85 ("Each
application SHOULD use up to the required number of bits necessary for their
operation"). The byte mappings above are this project's convention, each taken
from the standard of the key type in question and spelled out in SCHEME.md §3.

## 2. The BIP-85 application table

Read from the spec itself (v2.1.1, 2026-12-05; snapshot committed at
`test/vectors/bip-0085.mediawiki`, sha256 pinned in the tests):

| application    | number   | path format                                                   | here            |
|----------------|----------|---------------------------------------------------------------|-----------------|
| BIP39          | 39'      | `m/83696968'/39'/{language}'/{words}'/{index}'`               | implemented     |
| HD-Seed WIF    | 2'       | `m/83696968'/2'/{index}'`                                     | implemented     |
| BIP32 XPRV     | 32'      | `m/83696968'/32'/{index}'`                                    | implemented     |
| HEX            | 128169'  | `m/83696968'/128169'/{num_bytes}'/{index}'`                   | implemented     |
| PWD BASE64     | 707764'  | `m/83696968'/707764'/{pwd_len}'/{index}'`                     | implemented     |
| PWD BASE85     | 707785'  | `m/83696968'/707785'/{pwd_len}'/{index}'`                     | implemented; **used by no purpose** |
| RSA / RSA-GPG  | 828365'  | `m/83696968'/828365'/{key_bits}'/{key_index}'[/{sub_key}']`   | refused: `NOT_IMPLEMENTED` |
| DICE           | 89101'  | `m/83696968'/89101'/{sides}'/{rolls}'/{index}'`               | implemented     |
| Nostr          | 128002'  | `m/83696968'/128002'/{identity}'/{account_index}'`            | implemented     |

Any other number is refused with `UNREGISTERED_APPLICATION`, **including 0'**:
the spec uses `m/83696968'/0'/{index}'` for its own raw test cases, but 0 is not
in its Applications table. It is reachable only through one dedicated function
whose sole purpose is running the official vectors. Nostr identity `0'` and
account `0'` are reserved by the spec (v2.1.1) and refused.

RSA is registered but has no interoperable output — the spec leaves key
generation to the implementation and publishes no vectors — so it reports
`NOT_IMPLEMENTED` rather than inventing one.

## 3. This project's convention

Not standardised anywhere; documented in SCHEME.md and stable under the scheme
name `conwrt-bip85-v1`:

* the identifier grammar (`mac:<12 hex>`, optional `#n` collision suffix);
* the unkeyed index rule
  `BE32(SHA-256("conwrt-bip85/index/v1" ‖ purpose ‖ 0x00 ‖ id))[0..4] & 0x7FFFFFFF`;
* which application each purpose uses and its fixed parameters;
* the OpenSSH `checkint` convention (first 32 bits of `SHA-256(publicKeyBlob)`);
* storing the clamped form of the WireGuard scalar;
* the request/response schema and the `fleet serve` audit line.

## 4. Decisions worth knowing

**Nostr: NIP-06, not BIP-85.** The `nostr` purpose follows NIP-06
(`m/44'/1237'/{account}'/0/0`), per the lane brief. Two facts for the owner:

* BIP-85 v2.1.0 (2026-08-02) registers a Nostr application,
  `m/83696968'/128002'/{identity}'/{account_index}'`, fully hardened and with
  official vectors. The earlier survey's statement that 128002 "is NOT a
  registered BIP-85 app" predates that. This repository implements it
  (`deriveBip85Nostr`, vector-tested); switching the purpose to it is a
  one-line change in `src/fleet/purposes.ts` and a new scheme name, since it
  moves every Nostr key.
* The NIP-06 text in nostr-protocol/nips is marked `draft`, `unrecommended`,
  `optional` ("prefer a single nsec"). It remains the derivation Nostr
  tooling interoperates on.

A fully hardened tree is the only shape a BIP-85-capable signer must support;
NIP-06 additionally needs one non-hardened pair (`0/0`). The key-source
interface therefore has two derivation operations — plus one public
attribute, the master fingerprint a deployment pins its seed by (SCHEME.md
§1).

**Seed lengths.** BIP-39 defines 12, 15, 18, 21 and 24 words; all five are
accepted, every other count refused. 24 words (256 bits) is the recommendation
for a fleet seed.

**PWD BASE85 is never used.** Its RFC 1924 alphabet contains `` ` ``, `$`,
`|`, `{`, `}` and `~` — unsafe in any value a shell may handle unquoted. PWD
BASE64 is the RFC 4648 alphabet.

## 5. Test vectors

| set                        | count | source                                                        | asserted by |
|----------------------------|-------|---------------------------------------------------------------|-------------|
| BIP-85 official vectors    | 15    | the spec snapshot (bitcoin/bips `8a959f1c`)                   | vitest, Python reference |
| BIP-39 official vectors    | 24    | trezor/python-mnemonic `vectors.json` (named by BIP-39)       | vitest, Python reference |
| NIP-06 official vectors    | 2     | nostr-protocol/nips `06.md` (`5491bd5c`)                      | vitest, Python reference |
| RFC 7748 §6.1 (X25519)     | 1     | the RFC                                                       | vitest, Python reference |
| fleet goldens              | 4     | derived from the published 12-word BIP-39 zero-entropy mnemonic | vitest, Python reference |

BIP-85 publishes its vectors from a master xprv and has never published a
mnemonic (all 51 revisions of the spec file were checked). The step it does
not cover — mnemonic → root key — is pinned against root keys that are
published: BIP-86's for the 12-word zero-entropy mnemonic and the two NIP-06
vectors. Every golden in this repository comes from that one 12-word
mnemonic.

The Python reference (`python/bip85_reference.py`, standard library only:
`hashlib` and `hmac`, with the curve arithmetic written out) reproduces every
one of these sets. It shares no code with the TypeScript implementation.

## 6. What the old implementation did, and why it is gone

The owner's reason, verbatim: *"nobody uses bip85kms so backwards
compatibility is not an issue"* and *"you are free to improve it … to have it
align with the bip"*. Removed, none of it BIP-85-conformant:

* **Entropy at `m/83696968'/{index}'`** — a two-level path. BIP-85 defines
  `m/83696968'/{app_no}'/…`; the second segment is an application number, so
  this collided with the application namespace.
* **The "semantic" base `m/83696968'/67797668'`** (BIP-Keychain) — an
  application number that is not registered in BIP-85.
* **The label → index scheme** `HMAC-SHA512(parentEntropy, label) → 31 bits`
  — keyed by the secret, so indices needed the seed, with no registry and no
  collision handling. Replaced by the unkeyed index rule and `fleet check`.
* **Age keys from `HMAC-SHA256(masterKey, index)`** — not BIP-85 at all.
* **A second, disagreeing implementation** (`python/cli.py`, on `bipsea` and
  `cryptography`), which disagreed with the TypeScript one in the semantic
  loop (hardened vs. unhardened index). Replaced by the Python *reference*,
  which is checked against the same vectors as the TypeScript code.
* **A Cloudflare Worker with bearer auth that failed open** when `API_KEY` was
  unset, and a browser demo that derived from a typed-in mnemonic. Access is
  now an SSH forced command: no listener, no port, no auth design of our own.
