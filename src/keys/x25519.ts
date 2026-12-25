/**
 * X25519 private scalars from 32 bytes of entropy.
 *
 * Byte mapping and clamping rule (RFC 7748 §5): before use, a Curve25519
 * scalar is clamped — clear the three least-significant bits of byte 0, clear
 * the most-significant bit of byte 31 and set the second-most-significant bit
 * of byte 31. Clamping is idempotent, and the X25519 function itself always
 * clamps its input, so a scalar and its clamped form have the SAME public key.
 * They differ only in what gets stored:
 *
 *   - WireGuard interface keys: this project stores the CLAMPED scalar, so
 *     the file is already in the form X25519 consumes (robust against
 *     consumers that forget to clamp). `wg genkey` itself emits raw random
 *     bytes; both forms are valid WireGuard private keys.
 *   - age identities: this project stores the RAW 32 bytes, because the age
 *     specification defines an identity as exactly 32 bytes read from a CSPRNG
 *     and lets X25519 clamp at use.
 */

import { x25519 } from "@noble/curves/ed25519";

export function assertX25519Scalar(scalar: Uint8Array): void {
	if (!(scalar instanceof Uint8Array) || scalar.length !== 32) {
		throw new Error("an X25519 private scalar is exactly 32 bytes");
	}
}

/** Returns a clamped COPY of the scalar (RFC 7748 §5). */
export function clampX25519Scalar(scalar: Uint8Array): Uint8Array {
	assertX25519Scalar(scalar);
	const clamped = Uint8Array.from(scalar);
	clamped[0] &= 248;
	clamped[31] &= 127;
	clamped[31] |= 64;
	return clamped;
}

/** The 32-byte X25519 public key of a scalar (clamped or not — same result). */
export function x25519PublicKey(scalar: Uint8Array): Uint8Array {
	assertX25519Scalar(scalar);
	return x25519.getPublicKey(scalar);
}
