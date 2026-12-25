/**
 * The fleet seed: a BIP-39 mnemonic (STANDARD: BIP-39) and the BIP-32 master
 * key it yields (STANDARD: BIP-32).
 *
 * The mnemonic is the only secret in the system. It protects every derived
 * key, so the policy here is deliberately narrow:
 *
 *   - ENGLISH BIP-39 wordlist only;
 *   - exactly 12, 15, 18, 21 or 24 words — the five lengths BIP-39 defines —
 *     with a valid checksum; every other word count is refused;
 *   - an optional BIP-39 passphrase is NOT supported: the seed is the file.
 *
 * 24 words (256 bits) is what a fleet seed SHOULD be; the shorter lengths
 * are accepted because BIP-39 defines them and existing wallets generate
 * them, and a 128-bit (12-word) seed is still far beyond brute force.
 */

import { HDKey } from "@scure/bip32";
import { MnemonicError, masterFromMnemonic, normalizeMnemonic, SEED_WORD_COUNTS } from "../master";
import { FleetError } from "./scheme";

/** Word counts a fleet seed may have — exactly the BIP-39 lengths. */
export const FLEET_SEED_WORD_COUNTS = SEED_WORD_COUNTS;

const WORD_COUNTS_TEXT = `${FLEET_SEED_WORD_COUNTS.slice(0, -1).join(", ")} or ${FLEET_SEED_WORD_COUNTS.at(-1)}`;

/**
 * Mnemonics published as test data: every value derived from them is public.
 * Opening a key source on one of them prints a warning.
 */
export const PUBLISHED_TEST_MNEMONICS: readonly string[] = [
	// BIP-39 zero-entropy test vector, 128 bits (BIP-84 / BIP-86 test mnemonic;
	// its root key is published in BIP-86). 12 words. THE mnemonic of every
	// golden vector in this repository.
	Array(11).fill("abandon").concat("about").join(" "),
	// BIP-39 zero-entropy test vector, 256 bits (BIP-84 / BIP-32 test mnemonic). 24 words.
	Array(23).fill("abandon").concat("art").join(" "),
	// NIP-06 test vector 1. 12 words.
	"leader monkey parrot ring guide accident before fence cannon height naive bean",
	// NIP-06 test vector 2. 24 words.
	"what bleak badge arrange retreat wolf trade produce cricket blur garlic valid proud rude strong choose busy staff weather area salt hollow arm fade",
];

export function isPublishedTestMnemonic(text: unknown): boolean {
	if (typeof text !== "string") return false;
	let normalized: string;
	try {
		normalized = normalizeMnemonic(text);
	} catch {
		return false;
	}
	return PUBLISHED_TEST_MNEMONICS.includes(normalized);
}

/**
 * The BIP-32 master key of a fleet seed given as text.
 *
 * Accepts a 12, 15, 18, 21 or 24-word English BIP-39 mnemonic with a valid
 * checksum (whitespace between words is free). Error messages never contain
 * the mnemonic or any of its words.
 */
export function fleetMasterFromSeedText(text: string): HDKey {
	let normalized: string;
	try {
		normalized = normalizeMnemonic(text);
	} catch {
		throw new FleetError("BAD_SEED", "seed is not text");
	}
	const words = normalized ? normalized.split(" ") : [];
	if (!(FLEET_SEED_WORD_COUNTS as readonly number[]).includes(words.length)) {
		throw new FleetError("BAD_SEED", `seed must be a ${WORD_COUNTS_TEXT}-word English BIP-39 mnemonic (got ${words.length} words)`);
	}
	try {
		return masterFromMnemonic(normalized);
	} catch (error) {
		if (error instanceof MnemonicError) {
			throw new FleetError(
				"BAD_SEED",
				`seed is not a valid ${words.length}-word English BIP-39 mnemonic (every word must be in the English wordlist and the checksum must match)`,
			);
		}
		throw error;
	}
}
