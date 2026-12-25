/**
 * BIP-85 entropy derivation — the one function every application builds on.
 *
 * STANDARD (BIP-85, "Specification"): derive the private key k of a fully
 * hardened path below the BIP-32 master root key, then
 *
 *     entropy = HMAC-SHA512(key = "bip-entropy-from-k", msg = k)
 *
 * The result is 64 bytes. Hardened derivation needs only HMAC-SHA512 and the
 * BIP-32 CKD, so nothing here touches elliptic-curve arithmetic beyond what
 * @scure/bip32 does internally. See ./applications.ts for which paths exist;
 * this module refuses every application the spec does not register.
 */

import { HDKey } from "@scure/bip32";
import { hmac } from "@noble/hashes/hmac";
import { sha512 } from "@noble/hashes/sha512";
import { utf8ToBytes } from "@noble/hashes/utils";
import { BIP85_MAX_INDEX, BIP85_PURPOSE, Bip85Error, hardenedPathString, resolveBip85Path } from "./applications";

/** Domain-separation key of the BIP-85 HMAC, as an ASCII string. */
export const BIP85_HMAC_KEY = "bip-entropy-from-k";
/** BIP-85 entropy is always the full HMAC-SHA512 output: 64 bytes. */
export const BIP85_ENTROPY_BYTES = 64;

const HMAC_KEY_BYTES = utf8ToBytes(BIP85_HMAC_KEY);

export interface Bip85Entropy {
	/** The hardened path that was derived, e.g. `m/83696968'/128169'/32'/0'`. */
	readonly path: string;
	/** Private key k at that path (32 bytes). */
	readonly privateKey: Uint8Array;
	/** HMAC-SHA512("bip-entropy-from-k", k): 64 bytes. */
	readonly entropy: Uint8Array;
}

function entropyAt(master: HDKey, segments: readonly number[]): Bip85Entropy {
	const path = hardenedPathString(segments);
	if (!master.privateKey) {
		throw new Bip85Error(
			"NO_PRIVATE_KEY",
			"BIP-85 derives hardened children, which needs the BIP-32 master PRIVATE key (a public-only key cannot be used).",
		);
	}
	const privateKey = master.derive(path).privateKey;
	if (!privateKey) {
		throw new Bip85Error("NO_PRIVATE_KEY", `no private key at ${path}`);
	}
	// "the key is 'bip-entropy-from-k', and the message payload is the private key k"
	const entropy = hmac(sha512, HMAC_KEY_BYTES, privateKey);
	if (entropy.length !== BIP85_ENTROPY_BYTES) throw new Error("HMAC-SHA512 did not return 64 bytes"); // invariant
	return { path, privateKey, entropy };
}

/**
 * Derives 64 bytes of BIP-85 entropy at a REGISTERED application's hardened path.
 *
 * `params` are the hardened segments after the application number, in the
 * order the spec's path format lists them (the index last, except for the
 * Nostr application, which has none). Unregistered application numbers and
 * out-of-range parameters throw Bip85Error.
 */
export function bip85Entropy(master: HDKey, app: number, params: readonly number[]): Bip85Entropy {
	return entropyAt(master, resolveBip85Path(app, params));
}

/**
 * The entropy of the spec's OWN raw test cases: `m/83696968'/0'/{index}'`
 * (BIP-85 "Test case 1", "Test case 2" and the BIP85-DRNG vector).
 *
 * Application number 0 is not in the spec's Applications table, so the public
 * API rejects it like any other unregistered number; this function exists for
 * exactly one purpose — running the official vectors through the same entropy
 * code — and is used by no fleet purpose.
 */
export function bip85SpecTestEntropy(master: HDKey, index: number): Bip85Entropy {
	if (!Number.isInteger(index) || index < 0 || index > BIP85_MAX_INDEX) {
		throw new Bip85Error("BAD_PARAMS", `the spec test index must be an integer between 0 and ${BIP85_MAX_INDEX}`);
	}
	return entropyAt(master, [BIP85_PURPOSE, 0, index]);
}
