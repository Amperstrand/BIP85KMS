/**
 * The seed-source boundary: where the secret lives, and the ONLY place
 * derivation is allowed to ask for key material.
 *
 *   +------------------+     bip85Entropy(app, params)      +---------------------+
 *   |  deriveFleet()   | ----------------------------------> |     KeySource       |
 *   |  purposes.ts     |     nip06SecretKey(account)        |  (holds the secret) |
 *   |  (no secret)     | <------ 64 bytes / 32 bytes  ------ |                     |
 *   +------------------+                                   +---------------------+
 *                                                                 |
 *              +----------------------+------------------------+----------------------+
 *              |                      |                                               |
 *   src/fleet/node/            (later) a source backed by                  tests:
 *   seed-file-source.ts        the Amperstrand signer project            an in-memory
 *   a 0400 file holding a     ("centralized, HashiCorp-style secret      MasterKeySource
 *   BIP-39 mnemonic            management"): the signer performs the       over a published
 *                              two operations above and returns           test mnemonic
 *                              only their results — the master key
 *                              never leaves it
 *
 * Derivation never owns the secret: it sees two async operations and a
 * close(). A new source therefore means a new implementation of this file's
 * interface plus a CLI flag to select it — nothing in derive.ts, purposes.ts
 * or the request schema changes. The operations are asynchronous because a
 * hardware or network signer is.
 *
 * The interface is exactly the two standards the purpose table needs:
 *   - BIP-85 entropy at a REGISTERED application path, every segment hardened
 *     (all purposes except `nostr`);
 *   - the private key of a NIP-06 account (the `nostr` purpose).
 */

import { HDKey } from "@scure/bip32";
import { bip85Entropy } from "../bip85/entropy";
import { deriveNip06 } from "../keys/nip06";
import { masterFromMnemonic } from "../master";
import { masterFingerprint } from "./root";

export interface KeySource {
	/** Stable, non-secret name for the audit line and for errors, e.g. `seed-file`. */
	readonly kind: string;
	/**
	 * The BIP-32 master fingerprint of the key this source holds (8 lower-case
	 * hex) — PUBLIC information, see root.ts. A deployment pins itself to the
	 * fleet's fingerprint with it, and every audit line carries it. A source
	 * is validated through it before anything is derived.
	 */
	readonly rootFingerprint: string;
	/**
	 * 64 bytes of BIP-85 entropy at `m/83696968'/{app}'/…` for a REGISTERED
	 * application; `params` are the hardened segments after the app number.
	 * Must reject unregistered applications and out-of-range parameters.
	 */
	bip85Entropy(app: number, params: readonly number[]): Promise<Uint8Array>;
	/** The 32-byte secp256k1 private key at the NIP-06 path `m/44'/1237'/{account}'/0/0`. */
	nip06SecretKey(account: number): Promise<Uint8Array>;
	/** Releases the secret material, or the connection to whatever holds it. */
	close(): Promise<void> | void;
}

/**
 * A KeySource that holds a BIP-32 master key in process — the base of the
 * seed-file source, and what tests use over a published test mnemonic.
 */
export class MasterKeySource implements KeySource {
	readonly kind = "master-key";
	/** Public: identifies the seed, derives nothing (root.ts). */
	readonly rootFingerprint: string;
	#master: HDKey | null;

	constructor(master: HDKey) {
		if (!master.privateKey) throw new Error("a key source needs the master PRIVATE key");
		this.rootFingerprint = masterFingerprint(master);
		this.#master = master;
	}

	/** From a BIP-39 mnemonic (12, 15, 18, 21 or 24 English words, checksum verified). */
	static fromMnemonic(mnemonic: string): MasterKeySource {
		return new MasterKeySource(masterFromMnemonic(mnemonic));
	}

	#require(): HDKey {
		if (!this.#master) throw new Error("this key source is closed");
		return this.#master;
	}

	async bip85Entropy(app: number, params: readonly number[]): Promise<Uint8Array> {
		return bip85Entropy(this.#require(), app, params).entropy;
	}

	async nip06SecretKey(account: number): Promise<Uint8Array> {
		return deriveNip06(this.#require(), account).secretKey;
	}

	close(): void {
		if (this.#master) this.#master.wipePrivateData();
		this.#master = null;
	}
}

/** True for anything that quacks like a KeySource (used to validate a source before trusting it). */
export function isKeySource(value: unknown): value is KeySource {
	if (typeof value !== "object" || value === null) return false;
	const candidate = value as Record<string, unknown>;
	return (
		typeof candidate.kind === "string" &&
		candidate.kind.length > 0 &&
		typeof candidate.rootFingerprint === "string" &&
		candidate.rootFingerprint.length > 0 &&
		typeof candidate.bip85Entropy === "function" &&
		typeof candidate.nip06SecretKey === "function" &&
		typeof candidate.close === "function"
	);
}
