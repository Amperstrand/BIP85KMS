/**
 * Encodings used by the BIP-85 applications. Small, dependency-light, and
 * runtime-agnostic (no Node `Buffer`), so the same code runs in Node, in a
 * Cloudflare Worker and in the browser bundle.
 */

import { base58check, base64 as scureBase64 } from "@scure/base";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex } from "@noble/hashes/utils";

export { bytesToHex };

const base58checkBitcoin = base58check(sha256);

/** RFC 4648 §4 base64 WITH padding (`A-Za-z0-9+/`, `=`). */
export function base64Encode(bytes: Uint8Array): string {
	return scureBase64.encode(bytes);
}

/**
 * RFC 1924 Base85: the alphabet BIP-85's PWD BASE85 application is specified
 * and tested with (the spec's own vector `_s`{TW89)i4`` — Z85 would give
 * `{S}@tw89!I4`). 64 bytes encode to exactly 80 characters.
 */
export const BASE85_RFC1924_ALPHABET =
	"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";

/** RFC 1924 Base85 (the same as Python's `base64.b85encode`): 4 bytes -> 5 chars. */
export function base85Rfc1924Encode(bytes: Uint8Array): string {
	const alphabet = BASE85_RFC1924_ALPHABET;
	let out = "";
	for (let offset = 0; offset < bytes.length; offset += 4) {
		const chunk = bytes.subarray(offset, Math.min(offset + 4, bytes.length));
		let value = 0;
		for (const byte of chunk) value = value * 256 + byte;
		const digits: string[] = [];
		for (let i = 0; i < 5; i++) {
			digits.push(alphabet[value % 85]);
			value = Math.floor(value / 85);
		}
		digits.reverse();
		// A trailing partial chunk of n bytes yields n - 1 characters.
		out += digits.slice(0, chunk.length === 4 ? 5 : chunk.length - 1).join("");
	}
	return out;
}

/** Bitcoin mainnet WIF (compressed): base58check(0x80 || k || 0x01). */
export function wifCompressed(secretExponent: Uint8Array): string {
	if (secretExponent.length !== 32) throw new Error("WIF needs a 32-byte secret exponent");
	return base58checkBitcoin.encode(Uint8Array.from([0x80, ...secretExponent, 0x01]));
}
