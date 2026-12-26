/**
 * secp256k1 scalar validation shared by the key adapters.
 *
 * A 32-byte string is only a usable secp256k1 secret key when 1 <= k < n.
 * Random 256-bit entropy fails this with probability below 2^-127; every
 * standard that maps entropy to a secp256k1 key (BIP-85 HD-Seed WIF and
 * Nostr applications) says to HARD-FAIL and move to the next index rather
 * than reduce modulo n. Reducing would bias the key distribution; rejecting
 * keeps the mapping exactly what the standard specifies.
 */

/** secp256k1 group order n (SEC 2, 2.4.1). */
export const SECP256K1_ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

export function secp256k1SecretKeyIsValid(bytes: Uint8Array): boolean {
	if (bytes.length !== 32) return false;
	let k = 0n;
	for (const byte of bytes) k = (k << 8n) | BigInt(byte);
	return k !== 0n && k < SECP256K1_ORDER;
}

export class InvalidSecretKeyError extends Error {
	readonly code = "INVALID_SCALAR";
	constructor(what: string) {
		super(
			`${what}: the 256 bits derived here are not a valid secp256k1 secret key (zero, or >= the curve order). Per the standard this is rejected, not reduced — move to the next index.`,
		);
		this.name = "InvalidSecretKeyError";
	}
}

export function assertValidSecretKey(bytes: Uint8Array, what: string): void {
	if (!secp256k1SecretKeyIsValid(bytes)) throw new InvalidSecretKeyError(what);
}
