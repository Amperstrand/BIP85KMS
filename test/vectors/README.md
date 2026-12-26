# Test vectors — provenance and licences

Everything under this directory is **published test data**, committed so the
test suite runs offline and so every number a test asserts can be traced to
its source. Nothing here is a secret, and nothing derived from anything here
may be used for a real wallet or a real device.

| File | What | Source | Licence of the source |
|---|---|---|---|
| `bip-0085.mediawiki` | Unmodified snapshot of BIP-85 "Deterministic Entropy From BIP32 Keychains", version 2.1.1 | bitcoin/bips, commit `8a959f1c18583398b56f5e727c26ce2d2619020e` (2026-12-06), retrieved 2026-12-25 — sha256 `cc4d210f…34e254b`, pinned in `test/node/bip85.vectors.test.ts` | BSD-2-Clause OR OPUBL-1.0; redistributed here under the BSD-2-Clause option |
| `bip-0085-test-vectors.json` | The 15 test vectors of that snapshot, transcribed by `scripts/extract-bip85-vectors.mjs` | generated from the snapshot; a test asserts byte-identical re-extraction | as above |
| `bip-0039-english.txt` | The BIP-39 English wordlist (2048 words) | bitcoin/bips, commit `ce1862ac6bcffa1dd20aad858380e51e66e949ea` (unchanged since 2014-02-07) — sha256 `2f5eed53…24dbda`, pinned in `test/node/seed.test.ts` | BIP-39 is MIT licensed |
| `bip-0039-english.json` | The 24 official BIP-39 English vectors (entropy, mnemonic, seed, xprv; passphrase `TREZOR`) | trezor/python-mnemonic `vectors.json`, the file BIP-39 names for its test vectors, commit `b57a5ad77a981e743f4167ab2f7927a55c1e82a8` — source sha256 recorded in the file | MIT |
| `nip-06.md` | Snapshot of NIP-06 "Basic key derivation from mnemonic seed phrase" | nostr-protocol/nips, commit `5491bd5c6311456964e1126d66d28b73d6f1781a` (2026-05-31) — sha256 `a7d86f43…c3723b7a`, pinned in `test/node/keys.test.ts` | the nostr-protocol/nips repository carries no LICENSE file; NIPs are published for implementation use and these are their conformance vectors |

The golden vectors of this project's own scheme live in `test/goldens/` and
are derived from ONE of the mnemonics above (the 12-word zero-entropy vector).

## Updating a snapshot

1. Download the new file from its upstream URL and note the commit.
2. Replace the snapshot, then update the sha256 constant in the test that
   pins it.
3. For BIP-85: `npm run vectors:extract -- test/vectors/bip-0085.mediawiki
   --commit <sha> --retrieved <YYYY-MM-DD> --out test/vectors/bip-0085-test-vectors.json`
   and re-read `src/bip85/applications.ts` against the new application table.
