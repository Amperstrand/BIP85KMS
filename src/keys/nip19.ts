/**
 * NIP-19 Bech32 encodings of Nostr keys (STANDARD).
 *
 * `nsec` and `npub` are plain Bech32 (not Bech32m, no TLV) over the raw 32
 * bytes: the secret key and the x-only public key respectively.
 */

import { bech32 } from "bech32";
import { secp256k1 } from "@noble/curves/secp256k1";

function bech32Key(hrp: "nsec" | "npub", key: Uint8Array): string {
	if (key.length !== 32) throw new Error(`${hrp} encodes exactly 32 bytes, got ${key.length}`);
	return bech32.encode(hrp, bech32.toWords(key));
}

/** `nsec…` from a 32-byte secp256k1 secret key. */
export function nsecFromSecretKey(secretKey: Uint8Array): string {
	return bech32Key("nsec", secretKey);
}

/** `npub…` from a 32-byte x-only public key. */
export function npubFromXOnlyPublicKey(publicKey: Uint8Array): string {
	return bech32Key("npub", publicKey);
}

/** The x-only public key (32 bytes) of a 32-byte secp256k1 secret key. */
export function xOnlyPublicKey(secretKey: Uint8Array): Uint8Array {
	if (secretKey.length !== 32) throw new Error("secp256k1 secret keys are 32 bytes");
	// Compressed = 02/03 prefix + x; Nostr uses the bare x coordinate.
	return secp256k1.getPublicKey(secretKey, true).slice(1);
}

/** `npub…` for a 32-byte secp256k1 secret key. */
export function npubFromSecretKey(secretKey: Uint8Array): string {
	return npubFromXOnlyPublicKey(xOnlyPublicKey(secretKey));
}
