/**
 * NIP-06 — "Basic key derivation from mnemonic seed phrase" (STANDARD).
 *
 *   BIP32 is used to derive the path `m/44'/1237'/<account>'/0/0`
 *
 * Nostr keys are NOT derived through BIP-85 for this project's `nostr`
 * purpose: NIP-06 derives straight from the BIP-32 root key of the same
 * BIP-39 mnemonic, on its own branch (purpose 44', coin type 1237' — the
 * Nostr entry of SLIP-44), so it never shares a path with anything under
 * m/83696968'. The last two segments (0/0) are NOT hardened — that is the
 * NIP-06 path exactly as specified.
 *
 * Two things an operator should know:
 *   - The NIP-06 text in nostr-protocol/nips is marked `draft`, `unrecommended`,
 *     `optional` ("prefer a single nsec"). It is still the derivation Nostr
 *     tooling interoperates on.
 *   - BIP-85 (v2.1.0, 2026-08-02) ALSO registers a Nostr application,
 *     m/83696968'/128002'/{identity}'/{account_index}' — fully hardened, with
 *     official test vectors (see deriveBip85Nostr). Which of the two the fleet
 *     `nostr` purpose uses is a one-line choice in src/fleet/purposes.ts.
 *
 * Index range used by this project: `account` is a hardened segment, so
 * 0 <= account <= 2^31 - 1. (The NIP itself only says the account index
 * starts at 0.)
 */

import { HDKey } from "@scure/bip32";
import { npubFromSecretKey, nsecFromSecretKey } from "./nip19";
import { assertValidSecretKey } from "./secp256k1";

export const NIP06_PURPOSE = 44;
export const NIP06_COIN_TYPE = 1237;
export const NIP06_MAX_ACCOUNT = 2 ** 31 - 1;

export interface Nip06Key {
	readonly path: string;
	readonly account: number;
	/** 32-byte secp256k1 secret key. */
	readonly secretKey: Uint8Array;
	readonly nsec: string;
	readonly npub: string;
}

export function nip06Path(account: number): string {
	if (!Number.isInteger(account) || account < 0 || account > NIP06_MAX_ACCOUNT) {
		throw new Error(`NIP-06 account must be an integer between 0 and ${NIP06_MAX_ACCOUNT}`);
	}
	return `m/${NIP06_PURPOSE}'/${NIP06_COIN_TYPE}'/${account}'/0/0`;
}

/** Derives the Nostr key of `account` per NIP-06 from the BIP-32 master key. */
export function deriveNip06(master: HDKey, account: number): Nip06Key {
	const path = nip06Path(account);
	if (!master.privateKey) {
		throw new Error("NIP-06 derivation needs the BIP-32 master PRIVATE key");
	}
	const secretKey = master.derive(path).privateKey;
	if (!secretKey) throw new Error(`no private key at ${path}`);
	assertValidSecretKey(secretKey, `NIP-06 account ${account}`);
	return { path, account, secretKey, nsec: nsecFromSecretKey(secretKey), npub: npubFromSecretKey(secretKey) };
}
