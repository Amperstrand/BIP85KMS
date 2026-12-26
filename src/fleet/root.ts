/**
 * The BIP-32 master fingerprint — how a deployment confirms that the seed
 * file is THE fleet seed (STANDARD: BIP-32; the pin is this project's rule).
 *
 * The fingerprint is the first four bytes of HASH160 of the master PUBLIC
 * key (RIPEMD-160 over SHA-256). It is public information: it identifies a
 * seed the way an account number identifies an account, and it cannot derive
 * anything from it. So it may be printed, recorded and logged — unlike the
 * mnemonic.
 *
 * Why it matters: a BIP-39 checksum proves a mnemonic is well-formed, not
 * that it is the right one. A wrong-but-valid seed file (another file, a
 * mistyped word — 1 in 16 for 12 words, 1 in 256 for 24) derives a whole
 * different key set with no symptom, and every device would receive
 * passwords nobody can reproduce from the paper backup. A deployment
 * therefore PINS itself to the fleet's fingerprint:
 *
 *   bip85kms fleet root  --seed-file <seed>                  # prints it once; record it
 *   bip85kms fleet root  --seed-file <seed> --expect-root <fp>   # a restore drill: 0 / 1
 *   bip85kms fleet derive --seed-file <seed> --expect-root <fp> …
 *   bip85kms fleet serve  --seed-file <seed> --expect-root <fp>   # in the forced command
 *
 * and every audit line of `fleet serve` carries `root=<fingerprint>`, so
 * the trail shows WHICH seed answered each request.
 *
 * The fingerprint comes from the key source, which is a trust boundary
 * (src/fleet/source.ts): a hardware or network signer reports the
 * fingerprint of the key it holds. What a source reports is accepted only
 * through the closed grammar below, and a source that cannot state its root
 * is refused.
 */

import { ripemd160 } from "@noble/hashes/ripemd160";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex } from "../bip85/encoding";
import type { HDKey } from "../master";
import { FleetError } from "./scheme";
import type { KeySource } from "./source";

/** A BIP-32 master fingerprint as this project writes it: 8 lower-case hex digits. */
export const ROOT_PATTERN = /^[0-9a-f]{8}$/;

/** `--expect-root` as typed: exactly 8 hex digits, either case. */
export const EXPECTED_ROOT_PATTERN = /^[0-9a-fA-F]{8}$/;

/** A typed fingerprint in the form this project compares and prints. */
export function normalizeRoot(value: string): string {
	return value.toLowerCase();
}

/**
 * The BIP-32 master fingerprint of a key: the first four bytes of HASH160
 * of its COMPRESSED public key.
 */
export function masterFingerprint(master: HDKey): string {
	const publicKey = master.publicKey;
	if (!(publicKey instanceof Uint8Array) || publicKey.length !== 33) {
		throw new FleetError("BAD_ROOT", "the master key has no compressed public key: cannot compute its fingerprint");
	}
	// HASH160 is 20 bytes; the fingerprint is its FIRST FOUR.
	return bytesToHex(ripemd160(sha256(publicKey)).subarray(0, 4));
}

/**
 * The master fingerprint of a key source, refused unless it is the pinned
 * one. Returns the fingerprint (it goes into the audit line).
 *
 * Throws BAD_ROOT when the source does not report a well-formed fingerprint,
 * and ROOT_MISMATCH when it differs from `expected`. Both are refusals that
 * must happen BEFORE anything is derived. The message names both
 * fingerprints — public values — and never a secret.
 */
export function checkedRoot(source: KeySource, expected?: string): string {
	const reported = source.rootFingerprint;
	if (typeof reported !== "string" || !ROOT_PATTERN.test(reported)) {
		throw new FleetError("BAD_ROOT", "the key source did not report a valid BIP-32 master fingerprint; refusing to derive from it");
	}
	if (expected !== undefined && expected !== reported) {
		throw new FleetError(
			"ROOT_MISMATCH",
			`the seed is not the expected fleet seed: its BIP-32 master fingerprint is ${reported}, but --expect-root pins ${expected}; nothing was derived`,
		);
	}
	return reported;
}
