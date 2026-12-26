/**
 * age X25519 identities from 32 bytes of entropy (age specification, "The
 * X25519 recipient type").
 *
 * Byte mapping and clamping rule: "An X25519 identity is generated as
 * identity = read(CSPRNG, 32)". The identity is exactly those 32 bytes, so the
 * entropy is used AS-IS (not clamped — X25519 clamps internally per RFC 7748
 * §5, see src/keys/x25519.ts).
 *
 *   secret key file : Bech32, HRP `AGE-SECRET-KEY-`, uppercase
 *   recipient       : Bech32, HRP `age`, lowercase, of X25519(identity, basepoint)
 */

import { bech32 } from "bech32";
import { assertX25519Scalar, x25519PublicKey } from "./x25519";

export interface AgeX25519Identity {
	/** Contents of an age identity file, e.g. `AGE-SECRET-KEY-1…`. */
	readonly secretKey: string;
	/** Recipient line, e.g. `age1…`. */
	readonly recipient: string;
}

export function ageIdentityFromBytes(identity: Uint8Array): AgeX25519Identity {
	assertX25519Scalar(identity);
	const recipient = x25519PublicKey(identity);
	return {
		secretKey: bech32.encode("AGE-SECRET-KEY-", bech32.toWords(identity), 1023).toUpperCase(),
		recipient: bech32.encode("age", bech32.toWords(recipient), 1023).toLowerCase(),
	};
}
