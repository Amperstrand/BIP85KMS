/**
 * The BIP-85 applications — each output encoding exactly as the spec defines
 * it, on top of the entropy derivation in ./entropy.ts.
 *
 * All of this module is STANDARD (BIP-85). The only things decided here that
 * the spec leaves open are called out in comments.
 */

import { HDKey } from "@scure/bip32";
import { entropyToMnemonic } from "@scure/bip39";
import { wordlist as czech } from "@scure/bip39/wordlists/czech";
import { wordlist as english } from "@scure/bip39/wordlists/english";
import { wordlist as french } from "@scure/bip39/wordlists/french";
import { wordlist as italian } from "@scure/bip39/wordlists/italian";
import { wordlist as japanese } from "@scure/bip39/wordlists/japanese";
import { wordlist as korean } from "@scure/bip39/wordlists/korean";
import { wordlist as portuguese } from "@scure/bip39/wordlists/portuguese";
import { wordlist as simplifiedChinese } from "@scure/bip39/wordlists/simplified-chinese";
import { wordlist as spanish } from "@scure/bip39/wordlists/spanish";
import { wordlist as traditionalChinese } from "@scure/bip39/wordlists/traditional-chinese";
import { Bip85Error, getBip85Application, resolveBip85Path } from "./applications";
import { bip85Entropy, type Bip85Entropy } from "./entropy";
import { Bip85Drng } from "./drng";
import { base64Encode, base85Rfc1924Encode, bytesToHex, wifCompressed } from "./encoding";
import { npubFromSecretKey, nsecFromSecretKey } from "../keys/nip19";
import { assertValidSecretKey } from "../keys/secp256k1";

export { BIP85_APPLICATIONS, Bip85Error, isRegisteredBip85Application } from "./applications";
export { bip85Entropy, BIP85_ENTROPY_BYTES } from "./entropy";
export { Bip85Drng } from "./drng";

/** BIP-39 wordlists indexed by the BIP-85 language code (0..9). */
export const BIP39_WORDLISTS = [
	english,
	japanese,
	korean,
	spanish,
	simplifiedChinese,
	traditionalChinese,
	french,
	italian,
	czech,
	portuguese,
] as const;

export type Bip39WordCount = 12 | 15 | 18 | 21 | 24;

export interface Bip85RawEntropy extends Bip85Entropy {
	readonly app: 0;
	/** 64 bytes of entropy, lowercase hex. */
	readonly hex: string;
}
export interface Bip85Wif extends Bip85Entropy {
	readonly app: 2;
	readonly wif: string;
}
export interface Bip85Xprv extends Bip85Entropy {
	readonly app: 32;
	readonly xprv: string;
}
export interface Bip85Mnemonic extends Bip85Entropy {
	readonly app: 39;
	readonly mnemonic: string;
}
export interface Bip85Hex extends Bip85Entropy {
	readonly app: 128169;
	readonly hex: string;
}
export interface Bip85PasswordBase64 extends Bip85Entropy {
	readonly app: 707764;
	readonly password: string;
}
export interface Bip85PasswordBase85 extends Bip85Entropy {
	readonly app: 707785;
	readonly password: string;
}
export interface Bip85Dice extends Bip85Entropy {
	readonly app: 89101;
	readonly rolls: readonly number[];
}
export interface Bip85Nostr extends Bip85Entropy {
	readonly app: 128002;
	readonly nsec: string;
	readonly npub: string;
}

export type Bip85Result =
	| Bip85RawEntropy
	| Bip85Wif
	| Bip85Xprv
	| Bip85Mnemonic
	| Bip85Hex
	| Bip85PasswordBase64
	| Bip85PasswordBase85
	| Bip85Dice
	| Bip85Nostr;

// --- application 0: raw entropy of the spec's own test vectors ------------

export function deriveBip85Raw(master: HDKey, index: number): Bip85RawEntropy {
	const e = bip85Entropy(master, 0, [index]);
	return { ...e, app: 0, hex: bytesToHex(e.entropy) };
}

/** BIP85-DRNG-SHAKE256 seeded with the entropy of an application-0 path. */
export function deriveBip85Drng(master: HDKey, index: number): Bip85Drng {
	return new Bip85Drng(bip85Entropy(master, 0, [index]).entropy);
}

// --- application 2': HD-Seed WIF -------------------------------------------

export function deriveBip85Wif(master: HDKey, index: number): Bip85Wif {
	const e = bip85Entropy(master, 2, [index]);
	const secretExponent = e.entropy.subarray(0, 32); // "most significant 256 bits"
	assertValidSecretKey(secretExponent, `BIP-85 HD-Seed WIF at ${e.path}`);
	return { ...e, app: 2, wif: wifCompressed(secretExponent) };
}

// --- application 32': BIP32 XPRV -------------------------------------------

export function deriveBip85Xprv(master: HDKey, index: number): Bip85Xprv {
	const e = bip85Entropy(master, 32, [index]);
	// "the first 32 bytes are the chain code, and the second 32 bytes are the private key"
	// (the REVERSE of BIP-32 order, as the spec warns).
	const chainCode = e.entropy.subarray(0, 32);
	const secretKey = e.entropy.subarray(32, 64);
	assertValidSecretKey(secretKey, `BIP-85 BIP32 XPRV at ${e.path}`);
	// Depth, child number and parent fingerprint are zero (the HDKey defaults).
	// "Applications may support Testnet by emitting TPRV keys if and only if
	// the input root key is a Testnet key": the derived key inherits the
	// master's version bytes, so a testnet root yields a tprv and nothing else does.
	const xprv = new HDKey({ privateKey: secretKey, chainCode, versions: master.versions }).privateExtendedKey;
	return { ...e, app: 32, xprv };
}

// --- application 39': BIP39 -------------------------------------------------

export function deriveBip85Mnemonic(
	master: HDKey,
	language: number,
	words: Bip39WordCount,
	index: number,
): Bip85Mnemonic {
	const e = bip85Entropy(master, 39, [language, words, index]);
	// "Truncate trailing (least significant) bytes of the entropy to the number
	// of bits required": 11 bits per word of which 1 in 33 is checksum, i.e.
	// words * 4 / 3 bytes = 16/20/24/28/32 bytes (128..256 bits) for 12..24 words.
	const entropy = e.entropy.subarray(0, (words * 4) / 3);
	const wordlist = BIP39_WORDLISTS[language];
	const mnemonic = entropyToMnemonic(entropy, [...wordlist]);
	return { ...e, app: 39, mnemonic };
}

// --- application 128169': HEX ----------------------------------------------

export function deriveBip85Hex(master: HDKey, numBytes: number, index: number): Bip85Hex {
	const e = bip85Entropy(master, 128169, [numBytes, index]);
	// "Truncate trailing (least significant) bytes of the entropy after num_bytes."
	return { ...e, app: 128169, hex: bytesToHex(e.entropy.subarray(0, numBytes)) };
}

// --- application 707764': PWD BASE64 ----------------------------------------

export function deriveBip85PasswordBase64(master: HDKey, pwdLen: number, index: number): Bip85PasswordBase64 {
	const e = bip85Entropy(master, 707764, [pwdLen, index]);
	// "Base64 encode all 64 bytes of entropy. Remove any spaces or new lines ...
	// Slice Base64 result string on index 0 to pwd_len." pwd_len <= 86, so the
	// slice never reaches the padding.
	return { ...e, app: 707764, password: base64Encode(e.entropy).slice(0, pwdLen) };
}

// --- application 707785': PWD BASE85 ----------------------------------------

export function deriveBip85PasswordBase85(master: HDKey, pwdLen: number, index: number): Bip85PasswordBase85 {
	const e = bip85Entropy(master, 707785, [pwdLen, index]);
	// "Base85 encode all 64 bytes of entropy ... Slice Base85 result string on
	// index 0 to pwd_len."
	return { ...e, app: 707785, password: base85Rfc1924Encode(e.entropy).slice(0, pwdLen) };
}

// --- application 89101': DICE -----------------------------------------------

export function deriveBip85Dice(master: HDKey, sides: number, rolls: number, index: number): Bip85Dice {
	const e = bip85Entropy(master, 89101, [sides, rolls, index]);
	const drng = new Bip85Drng(e.entropy);
	// bits_per_roll = ceil(log2(sides)), computed exactly (no floating point).
	const bitsPerRoll = 32 - Math.clz32(sides - 1);
	const bytesPerRoll = Math.ceil(bitsPerRoll / 8);
	const shift = bytesPerRoll * 8 - bitsPerRoll;
	const out: number[] = [];
	// Each trial is accepted with probability sides / 2^bits_per_roll > 1/2, so
	// twice the roll count is already an astronomically safe bound.
	for (let trials = 0; out.length < rolls; trials++) {
		if (trials > 4 * rolls + 64) {
			throw new Error("BIP-85 DICE: DRNG made no progress"); // unreachable
		}
		let trial = 0;
		for (const byte of drng.read(bytesPerRoll)) trial = trial * 256 + byte;
		trial >>>= shift; // "Trim any bits in excess ... (retain the most significant bits)"
		if (trial < sides) out.push(trial); // "If the trial is >= the number of sides, skip it"
	}
	return { ...e, app: 89101, rolls: out };
}

// --- application 128002': Nostr ---------------------------------------------

export function deriveBip85Nostr(master: HDKey, identity: number, accountIndex: number): Bip85Nostr {
	const e = bip85Entropy(master, 128002, [identity, accountIndex]);
	// "Take the first 32 bytes (the 256 most significant bits) as the secp256k1
	// secret key ... discard the trailing 32 bytes ... Bech32 with the nsec HRP (NIP-19)."
	const secretKey = e.entropy.subarray(0, 32);
	assertValidSecretKey(secretKey, `BIP-85 Nostr at ${e.path}`);
	return { ...e, app: 128002, nsec: nsecFromSecretKey(secretKey), npub: npubFromSecretKey(secretKey) };
}

// --- table-driven entry point -----------------------------------------------

/**
 * Derives the application `app` with hardened path `params`, table-driven.
 * Prefer the named functions above: they carry the parameter meaning in their
 * signatures. This entry point exists for callers that have an application
 * number (the test-vector runner, generic tooling).
 *
 * @throws Bip85Error UNREGISTERED_APPLICATION for any number not in the spec,
 *   BAD_PARAMS for wrong parameter counts/ranges, NOT_IMPLEMENTED for RSA.
 */
export function deriveBip85Application(master: HDKey, app: number, params: readonly number[]): Bip85Result {
	// Validates registration and parameter ranges before any derivation.
	resolveBip85Path(app, params);
	switch (app) {
		case 0:
			return deriveBip85Raw(master, params[0]);
		case 2:
			return deriveBip85Wif(master, params[0]);
		case 32:
			return deriveBip85Xprv(master, params[0]);
		case 39:
			return deriveBip85Mnemonic(master, params[0], params[1] as Bip39WordCount, params[2]);
		case 128169:
			return deriveBip85Hex(master, params[0], params[1]);
		case 707764:
			return deriveBip85PasswordBase64(master, params[0], params[1]);
		case 707785:
			return deriveBip85PasswordBase85(master, params[0], params[1]);
		case 89101:
			return deriveBip85Dice(master, params[0], params[1], params[2]);
		case 128002:
			return deriveBip85Nostr(master, params[0], params[1]);
		default:
			// Only RSA (828365) reaches this point: resolveBip85Path has already
			// rejected every other unregistered number.
			throw new Bip85Error(
				"NOT_IMPLEMENTED",
				`BIP-85 application ${app} (${getBip85Application(app).name}) is registered in the spec but not implemented here: the spec leaves RSA key generation to the implementation and publishes no test vectors.`,
			);
	}
}
