/**
 * Mnemonic lengths and checksum validation (BIP-39), for the general loader
 * and for the fleet seed policy.
 *
 *   accepted   12, 15, 18, 21 and 24 words — exactly the five lengths BIP-39 defines
 *   refused    every other count; a word outside the English wordlist; a wrong checksum
 *
 * Coverage of the two lengths the lane brief asks for:
 *   12 words  the published BIP-39 zero-entropy vector (`abandon … about`) —
 *             the mnemonic of every golden in this repository — and the
 *             official NIP-06 vector 1; plus all 8 official 12-word BIP-39 vectors
 *   24 words  NIP-06 test vector 2 (`what bleak badge … arm fade`) through the
 *             fleet seed loader, and all 8 official 24-word BIP-39 vectors
 *   15/18/21  BIP-39 mnemonics of the 160/192/224-bit `0x80…80` entropy, each
 *             round-tripped to its entropy; 18 also via the official vectors
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { HDKey } from "@scure/bip32";
import { entropyToMnemonic, mnemonicToEntropy } from "@scure/bip39";
import { wordlist as scureEnglish } from "@scure/bip39/wordlists/english";
import bip39Vectors from "../vectors/bip-0039-english.json";
import { FLEET_SEED_WORD_COUNTS, fleetMasterFromSeedText, FleetError, isPublishedTestMnemonic, PUBLISHED_TEST_MNEMONICS } from "../../src/fleet";
import { bytesToHex, hexToBytes, masterFromMnemonic, MnemonicError, normalizeMnemonic, SEED_WORD_COUNTS } from "../../src/bip85";
import { deriveNip06 } from "../../src/keys/nip06";
import { NIP06_TEST_VECTOR_12, NIP06_TEST_VECTOR_24, TEST_MNEMONIC_12, TEST_MNEMONIC_24 } from "./helpers";

const WORDLIST_URL = new URL("../vectors/bip-0039-english.txt", import.meta.url);

/** sha256 of the official BIP-39 English wordlist (bitcoin/bips bip-0039/english.txt). */
const WORDLIST_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda";

const refusal = (fn: () => unknown): FleetError | MnemonicError => {
	try {
		fn();
	} catch (error) {
		return error as FleetError | MnemonicError;
	}
	throw new Error("expected a refusal");
};

describe("BIP-39 English wordlist", () => {
	it("is the official list, byte for byte (2048 words, pinned by sha256)", () => {
		const file = readFileSync(WORDLIST_URL);
		expect(createHash("sha256").update(file).digest("hex")).toBe(WORDLIST_SHA256);
		const official = file.toString("utf8").trimEnd().split("\n");
		expect(official).toHaveLength(2048);
		expect([...scureEnglish]).toEqual(official);
	});
});

describe("BIP-39 official test vectors (24, passphrase TREZOR): mnemonic -> seed -> BIP-32 master", () => {
	it.each(bip39Vectors.vectors)("official BIP-39 vector %#", (vector) => {
		const words = vector.mnemonic.split(" ").length;
		expect([12, 18, 24]).toContain(words);
		// entropy <-> mnemonic as published
		expect(bytesToHex(mnemonicToEntropy(vector.mnemonic, [...scureEnglish]))).toBe(vector.entropy);
		// the master key of the published seed
		expect(HDKey.fromMasterSeed(hexToBytes(vector.seed)).privateExtendedKey).toBe(vector.xprv);
		// and the same master key straight from the mnemonic with the published passphrase
		expect(masterFromMnemonic(vector.mnemonic, bip39Vectors.passphrase).privateExtendedKey).toBe(vector.xprv);
	});

	it("covers 12, 18 and 24 words, eight vectors each", () => {
		const counts = bip39Vectors.vectors.map((vector) => vector.mnemonic.split(" ").length);
		for (const words of [12, 18, 24]) expect(counts.filter((n) => n === words)).toHaveLength(8);
	});
});

describe("mnemonic lengths: 12, 15, 18, 21 and 24 words are accepted, with checksum validation", () => {
	/** The BIP-39 mnemonic of n*16 bytes of 0x80 — computed by the standard, then round-tripped. */
	const ofEntropy = (bits: number): string => entropyToMnemonic(new Uint8Array(bits / 8).fill(0x80), [...scureEnglish]);

	it("the five lengths are the only ones BIP-39 defines", () => {
		expect([...SEED_WORD_COUNTS]).toEqual([12, 15, 18, 21, 24]);
		expect([...FLEET_SEED_WORD_COUNTS]).toEqual([12, 15, 18, 21, 24]);
	});

	it.each([12, 15, 18, 21, 24])("%i words: accepted by the loader and by the fleet seed policy, round-trips to its entropy", (words) => {
		// 11 bits per word, one in 33 of them checksum: words * 4 / 3 bytes of entropy.
		const mnemonic = entropyToMnemonic(new Uint8Array((words * 4) / 3).fill(0x80), [...scureEnglish]);
		expect(mnemonic.split(" ")).toHaveLength(words);
		expect(bytesToHex(mnemonicToEntropy(mnemonic, [...scureEnglish]))).toBe(`${"80".repeat((words * 4) / 3)}`);
		expect(() => masterFromMnemonic(mnemonic)).not.toThrow();
		expect(fleetMasterFromSeedText(mnemonic).privateExtendedKey).toBe(masterFromMnemonic(mnemonic).privateExtendedKey);
	});

	it("12 words: the published zero-entropy vector (THE golden mnemonic) and the official NIP-06 vector 1", () => {
		for (const mnemonic of [TEST_MNEMONIC_12, NIP06_TEST_VECTOR_12.mnemonic]) {
			expect(mnemonic.split(" ")).toHaveLength(12);
			const master = fleetMasterFromSeedText(mnemonic);
			expect(master.privateExtendedKey).toBe(masterFromMnemonic(mnemonic).privateExtendedKey);
		}
	});

	it("24 words: the official NIP-06 vector 2 derives the published Nostr key through the fleet seed loader", () => {
		const mnemonic = NIP06_TEST_VECTOR_24.mnemonic;
		expect(mnemonic.split(" ")).toHaveLength(24);
		const key = deriveNip06(fleetMasterFromSeedText(mnemonic), 0);
		expect(bytesToHex(key.secretKey)).toBe(NIP06_TEST_VECTOR_24.secretKey);
		expect(key.nsec).toBe(NIP06_TEST_VECTOR_24.nsec);
		expect(key.npub).toBe(NIP06_TEST_VECTOR_24.npub);
		// and the 24-word zero-entropy vector
		expect(() => fleetMasterFromSeedText(TEST_MNEMONIC_24)).not.toThrow();
	});

	it("every official BIP-39 vector passes the fleet seed policy", () => {
		for (const vector of bip39Vectors.vectors) {
			expect(() => fleetMasterFromSeedText(vector.mnemonic), vector.mnemonic.slice(0, 30)).not.toThrow();
		}
	});

	it("whitespace between and around words is free; the words are not", () => {
		const master = fleetMasterFromSeedText(TEST_MNEMONIC_12);
		expect(fleetMasterFromSeedText(`  ${TEST_MNEMONIC_12.replace(/ /g, "\n")}  `).privateExtendedKey).toBe(master.privateExtendedKey);
		// Words are case-sensitive: BIP-39 words are lower case.
		expect((refusal(() => fleetMasterFromSeedText(TEST_MNEMONIC_12.toUpperCase())) as FleetError).code).toBe("BAD_SEED");
		expect(normalizeMnemonic("  a\t b\n\nc ")).toBe("a b c");
	});

	it.each([1, 2, 3, 6, 9, 11, 13, 14, 16, 17, 19, 20, 22, 23, 25, 26, 27, 30, 36])("refuses %i words", (words) => {
		const text = Array.from({ length: words }, (_, i) => (i === words - 1 ? "about" : "abandon")).join(" ");
		const error = refusal(() => fleetMasterFromSeedText(text)) as FleetError;
		expect(error.code).toBe("BAD_SEED");
		expect(error.message).toContain(`got ${words} words`);
		expect((refusal(() => masterFromMnemonic(text)) as MnemonicError).message).toContain(`has ${words} words`);
	});

	it("refuses a wrong checksum, an unknown word, a non-English word and empty text", () => {
		const cases: [string, RegExp][] = [
			[TEST_MNEMONIC_24.replace("art", "about"), /checksum/], // 24 words, wrong checksum
			[TEST_MNEMONIC_12.replace("about", "abandon"), /checksum/], // 12 words, wrong checksum
			[TEST_MNEMONIC_12.replace("abandon", "notaword"), /checksum/],
			[TEST_MNEMONIC_12.replace("abandon", "abandonar"), /checksum/], // Spanish wordlist
			[TEST_MNEMONIC_12.replace("abandon", "あいこくしん"), /checksum/], // Japanese wordlist
			["abandon abandon artist ad", /got 4 words/],
			["", /got 0 words/],
			["   \n\t", /got 0 words/],
		];
		for (const [text, fragment] of cases) {
			const error = refusal(() => fleetMasterFromSeedText(text)) as FleetError;
			expect(error.code, text.slice(0, 24)).toBe("BAD_SEED");
			expect(error.message, text.slice(0, 24)).toMatch(fragment);
			expect(() => masterFromMnemonic(text), text.slice(0, 24)).toThrow(MnemonicError);
		}
	});

	it("a refusal never echoes the seed or any of its words", () => {
		const seed = Array(23).fill("zoo").concat("zone").join(" ");
		const error = refusal(() => fleetMasterFromSeedText(seed)) as FleetError;
		expect(error.code).toBe("BAD_SEED");
		expect(error.message).not.toContain("zoo");
		expect(error.message).not.toContain("zone");
		expect((refusal(() => masterFromMnemonic(seed)) as MnemonicError).message).not.toContain("zoo");
	});

	it("isPublishedTestMnemonic recognises exactly the published test mnemonics, in any spacing", () => {
		expect(PUBLISHED_TEST_MNEMONICS).toHaveLength(4);
		for (const mnemonic of PUBLISHED_TEST_MNEMONICS) expect(isPublishedTestMnemonic(mnemonic)).toBe(true);
		expect(isPublishedTestMnemonic(` ${TEST_MNEMONIC_12.replace(/ /g, "  ")}\n`)).toBe(true);
		expect(isPublishedTestMnemonic(NIP06_TEST_VECTOR_24.mnemonic)).toBe(true);
		expect(isPublishedTestMnemonic(ofEntropy(128))).toBe(false);
		expect(isPublishedTestMnemonic("")).toBe(false);
		expect(isPublishedTestMnemonic(undefined)).toBe(false);
	});
});
