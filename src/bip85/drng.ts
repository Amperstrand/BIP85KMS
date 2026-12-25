/**
 * BIP85-DRNG-SHAKE256 — the deterministic random stream of BIP-85.
 *
 * STANDARD (BIP-85, "BIP85-DRNG"): "BIP85-DRNG-SHAKE256 uses BIP85 to seed a
 * SHAKE256 stream (from the SHA-3 standard). The input must be exactly 64
 * bytes long (from the BIP85 HMAC output)." Used by the DICE application and
 * by RSA key generation.
 */

import { shake256 } from "@noble/hashes/sha3";
import { Bip85Error } from "./applications";
import { BIP85_ENTROPY_BYTES } from "./entropy";

export class Bip85Drng {
	readonly #seed: Uint8Array;
	#produced = 0;

	constructor(entropy: Uint8Array) {
		if (!(entropy instanceof Uint8Array) || entropy.length !== BIP85_ENTROPY_BYTES) {
			throw new Bip85Error("BAD_PARAMS", `BIP85-DRNG must be seeded with exactly ${BIP85_ENTROPY_BYTES} bytes of BIP-85 entropy`);
		}
		this.#seed = entropy.slice();
	}

	/** Bytes handed out so far. */
	get position(): number {
		return this.#produced;
	}

	/**
	 * Returns the next `bytes` bytes of the SHAKE256 stream.
	 *
	 * SHAKE256 output byte i never depends on how earlier reads were chunked,
	 * so re-squeezing with a longer output and taking only the new tail yields
	 * exactly the stream an incremental reader would hand out.
	 */
	read(bytes: number): Uint8Array {
		if (!Number.isInteger(bytes) || bytes < 0 || this.#produced + bytes > 2 ** 32) {
			throw new Bip85Error("BAD_PARAMS", "BIP85-DRNG read size must be a non-negative integer");
		}
		const end = this.#produced + bytes;
		const out = shake256(this.#seed, { dkLen: end }).slice(this.#produced, end);
		this.#produced = end;
		return out;
	}
}
