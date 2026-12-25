/**
 * The fleet seed: a 24-word English BIP-39 mnemonic (STANDARD: BIP-39) and
 * the BIP-32 master key it yields (STANDARD: BIP-32).
 *
 * The mnemonic is the only secret in the system. It protects every derived
 * key, so the policy here is deliberately narrow; it is shared by the CLI
 * seed-file loader, the Worker secret and the browser demo.
 */

import { HDKey } from "@scure/bip32";
import { MnemonicError, masterFromMnemonic, normalizeMnemonic } from "../master";
import { FleetError } from "./scheme";

/** The fleet seed is a 24-word mnemonic: 256 bits of entropy. */
export const FLEET_SEED_WORDS = 24;

/** Mnemonics published as test data. Keys derived from them are public. */
export const PUBLISHED_TEST_MNEMONICS: readonly string[] = [
	// BIP-39 / BIP-84 / BIP-86 test vector: 128 bits of zero entropy.
	"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
	// BIP-39 24-word test vector: 256 bits of zero entropy.
	Array(23).fill("abandon").concat("art").join(" "),
];

export function isPublishedTestMnemonic(text: unknown): boolean {
	if (typeof text !== "string") return false;
	const normalized = normalizeMnemonic(text);
	return PUBLISHED_TEST_MNEMONICS.includes(normalized);
}

/**
 * The BIP-32 master key of the fleet seed.
 *
 * Accepts exactly a 24-word English BIP-39 mnemonic with a valid checksum
 * (whitespace between words is free). Error messages never contain the
 * mnemonic or any of its words.
 */
export function fleetMasterFromMnemonicText(text: string): HDKey {
	let normalized: string;
	try {
		normalized = normalizeMnemonic(text);
	} catch {
		throw new FleetError("BAD_SEED", "seed is not text");
	}
	const words = normalized ? normalized.split(" ") : [];
	if (words.length !== FLEET_SEED_WORDS) {
		throw new FleetError(
			"BAD_SEED",
			`seed must be a ${FLEET_SEED_WORDS}-word English BIP-39 mnemonic (got ${words.length} words)`,
		);
	}
	try {
		return masterFromMnemonic(normalized);
	} catch (error) {
		if (error instanceof MnemonicError) {
			throw new FleetError("BAD_SEED", `seed is not a valid ${FLEET_SEED_WORDS}-word English BIP-39 mnemonic (unknown word or checksum)`);
		}
		throw error;
	}
}
