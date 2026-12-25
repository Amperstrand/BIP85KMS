/**
 * BIP-39 mnemonic -> BIP-32 master key (STANDARD: BIP-39, BIP-32).
 *
 * This is the ONLY way this project obtains a BIP-32 root key, and every
 * derivation (BIP-85 applications, NIP-06) starts from that one master key:
 * one mnemonic backs every key, and nothing else ever needs storing.
 */

import { HDKey } from "@scure/bip32";
import { mnemonicToSeedSync, validateMnemonic } from "@scure/bip39";
import { wordlist as english } from "@scure/bip39/wordlists/english";

export { HDKey };

/**
 * Normalizes mnemonic text the way BIP-39 expects: NFKD, words separated by
 * single ASCII spaces. Surrounding whitespace and any run of whitespace
 * (spaces, tabs, newlines) between words are accepted.
 *
 * This project only accepts ENGLISH mnemonics: they are the BIP-39 reference
 * wordlist and the one every tool we interoperate with generates. A mnemonic
 * containing a word outside it is rejected by masterFromMnemonic.
 */
export function normalizeMnemonic(text: string): string {
	if (typeof text !== "string") {
		throw new Error("mnemonic must be a string");
	}
	return (
		text
			.normalize("NFKD")
			.trim()
			.split(/\s+/)
			.filter(Boolean)
			.join(" ")
	);
}

export class MnemonicError extends Error {
	readonly code = "BAD_MNEMONIC";
	constructor(message: string) {
		super(message);
		this.name = "MnemonicError";
	}
}

/**
 * BIP-39 mnemonic (12, 15, 18, 21 or 24 English words, checksum verified) to
 * the BIP-32 master key. The BIP-39 passphrase is empty unless given.
 *
 * Error messages never contain the mnemonic or any of its words.
 */
export function masterFromMnemonic(mnemonic: string, passphrase = ""): HDKey {
	const normalized = normalizeMnemonic(mnemonic);
	if (!normalized) {
		throw new MnemonicError("mnemonic is empty");
	}
	if (!validateMnemonic(normalized, [...english])) {
		throw new MnemonicError(
			"mnemonic is not a valid English BIP-39 mnemonic (expected 12, 15, 18, 21 or 24 words from the English wordlist, with a valid checksum)",
		);
	}
	return HDKey.fromMasterSeed(mnemonicToSeedSync(normalized, passphrase));
}
