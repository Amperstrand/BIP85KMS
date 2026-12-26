/**
 * BIP-39 mnemonic -> BIP-32 master key (STANDARD: BIP-39, BIP-32).
 *
 * This is the ONLY way this project obtains a BIP-32 root key from a seed,
 * and every derivation (BIP-85 applications, NIP-06) starts from that one
 * master key: one mnemonic backs every key, and nothing else ever needs
 * storing.
 *
 * Word counts: exactly the five BIP-39 lengths — 12, 15, 18, 21 and 24 words
 * (128, 160, 192, 224 and 256 bits of entropy). Every other count is refused
 * by BIP-39 itself, and so by this module. A 24-word seed is the
 * recommendation for a fleet seed (256 bits); the shorter ones are accepted
 * because BIP-39 defines them and existing wallets generate them.
 */

import { HDKey } from "@scure/bip32";
import { mnemonicToSeedSync, validateMnemonic } from "@scure/bip39";
import { wordlist as english } from "@scure/bip39/wordlists/english";

export { HDKey };

/** The only mnemonic lengths BIP-39 defines. */
export const SEED_WORD_COUNTS = [12, 15, 18, 21, 24] as const;
export type SeedWordCount = (typeof SEED_WORD_COUNTS)[number];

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
 * Refused: any other word count, a word outside the English wordlist, a wrong
 * checksum. Error messages never contain the mnemonic or any of its words.
 */
export function masterFromMnemonic(mnemonic: string, passphrase = ""): HDKey {
	const normalized = normalizeMnemonic(mnemonic);
	if (!normalized) {
		throw new MnemonicError("mnemonic is empty");
	}
	const words = normalized.split(" ");
	if (!(SEED_WORD_COUNTS as readonly number[]).includes(words.length)) {
		throw new MnemonicError(
			`mnemonic has ${words.length} words; BIP-39 defines exactly ${SEED_WORD_COUNTS.join(", ")}`,
		);
	}
	// validateMnemonic checks every word against the wordlist AND the checksum.
	if (!validateMnemonic(normalized, [...english])) {
		throw new MnemonicError(
			"mnemonic is not a valid English BIP-39 mnemonic (every word must be in the English wordlist and the checksum must match)",
		);
	}
	return HDKey.fromMasterSeed(mnemonicToSeedSync(normalized, passphrase));
}
