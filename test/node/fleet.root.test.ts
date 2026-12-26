/**
 * The BIP-32 master fingerprint and the seed pin (`--expect-root`).
 *
 * The expected values come from OUTSIDE this implementation:
 *   - the BIP-32 text: a serialized child key records its parent's
 *     fingerprint, so the xprv the spec publishes for m/0' states the master
 *     fingerprint of test vector 1;
 *   - the Python reference, whose curve arithmetic and RIPEMD-160 are
 *     written out there and share nothing with @scure/@noble
 *     (python/test_reference.py, MasterFingerprint — the same two literals).
 * All seeds here are PUBLISHED BIP-39 test mnemonics.
 */
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { HDKey, masterFromMnemonic } from "../../src/master";
import { checkedRoot, EXPECTED_ROOT_PATTERN, FleetError, masterFingerprint, normalizeRoot, ROOT_PATTERN } from "../../src/fleet";
import { openSeedFileSource } from "../../src/fleet/node/seed-file-source";
import { MasterKeySource, type KeySource } from "../../src/fleet/source";
import { BIP32_TEST_VECTOR_1, TEST_MNEMONIC_12, TEST_MNEMONIC_24, TEST_ROOT_12, TEST_ROOT_24 } from "./helpers";

const refusal = (fn: () => unknown): FleetError => {
	try {
		fn();
	} catch (error) {
		return error as FleetError;
	}
	throw new Error("expected a refusal");
};

describe("the BIP-32 master fingerprint", () => {
	it("of the published 12- and 24-word test mnemonics is what the Python reference computes independently", () => {
		expect(MasterKeySource.fromMnemonic(TEST_MNEMONIC_12).rootFingerprint).toBe(TEST_ROOT_12);
		expect(MasterKeySource.fromMnemonic(TEST_MNEMONIC_24).rootFingerprint).toBe(TEST_ROOT_24);
	});

	it("is the first four bytes of HASH160 of the COMPRESSED master public key — by our own computation and by the library's", () => {
		const master = masterFromMnemonic(TEST_MNEMONIC_12);
		expect(master.publicKey).toHaveLength(33);
		expect(masterFingerprint(master)).toBe(TEST_ROOT_12);
		// @scure/bip32 computes hash160(pubKey) itself: `pubKeyHash` is it, and `fingerprint` its first four bytes as a big-endian u32.
		expect(masterFingerprint(master)).toBe(Buffer.from(master.pubKeyHash!.subarray(0, 4)).toString("hex"));
		expect(master.fingerprint).toBe(Number.parseInt(TEST_ROOT_12, 16));
	});

	it("is what the BIP-32 text states for test vector 1: a serialized child key records its PARENT's fingerprint", () => {
		const master = HDKey.fromMasterSeed(Buffer.from(BIP32_TEST_VECTOR_1.seed, "hex"));
		const published = HDKey.fromExtendedKey(BIP32_TEST_VECTOR_1.m0HardenedXprv);
		expect(published.depth).toBe(1); // m/0'
		expect(masterFingerprint(master)).toBe(BIP32_TEST_VECTOR_1.masterFingerprint);
		expect(published.parentFingerprint).toBe(Number.parseInt(masterFingerprint(master), 16));
		// … and the child derived here serializes to exactly the published xprv.
		expect(master.deriveChild(0x80000000).privateExtendedKey).toBe(BIP32_TEST_VECTOR_1.m0HardenedXprv);
	});

	it("needs a compressed public key", () => {
		const asMaster = (publicKey: unknown): Parameters<typeof masterFingerprint>[0] => ({ publicKey }) as unknown as Parameters<typeof masterFingerprint>[0];
		expect(refusal(() => masterFingerprint(asMaster(new Uint8Array(65)))).code).toBe("BAD_ROOT");
		expect(refusal(() => masterFingerprint(asMaster(null))).code).toBe("BAD_ROOT");
	});

	it("the grammars: a root is 8 lower-case hex; --expect-root takes either case and is normalised", () => {
		for (const ok of [TEST_ROOT_12, "00000000", "ffffffff"]) expect(ROOT_PATTERN.test(ok), ok).toBe(true);
		for (const bad of ["73C5DA0A", "73c5da0", "73c5da0aa", "73c5da0g", "", "73c5da0a ", "0x73c5da0a"]) {
			expect(ROOT_PATTERN.test(bad), JSON.stringify(bad)).toBe(false);
		}
		expect(EXPECTED_ROOT_PATTERN.test("73C5DA0A")).toBe(true);
		expect(EXPECTED_ROOT_PATTERN.test(TEST_ROOT_12)).toBe(true);
		expect(EXPECTED_ROOT_PATTERN.test("73C5DA0")).toBe(false);
		expect(normalizeRoot("73C5DA0A")).toBe(TEST_ROOT_12);
	});
});

describe("the seed pin: checkedRoot()", () => {
	const sourceOver = (root: string): KeySource => ({
		kind: "fake",
		rootFingerprint: root,
		bip85Entropy: async () => new Uint8Array(64),
		nip06SecretKey: async () => new Uint8Array(32),
		close() {},
	});

	it("without a pin it returns the source's root", () => {
		expect(checkedRoot(MasterKeySource.fromMnemonic(TEST_MNEMONIC_12))).toBe(TEST_ROOT_12);
	});

	it("the fleet's own seed passes its pin", () => {
		expect(checkedRoot(MasterKeySource.fromMnemonic(TEST_MNEMONIC_12), TEST_ROOT_12)).toBe(TEST_ROOT_12);
	});

	it("another seed under the fleet's pin is refused, naming BOTH fingerprints and never a secret", () => {
		// A wrong-but-checksum-valid seed: the 24-word published test mnemonic.
		const error = refusal(() => checkedRoot(MasterKeySource.fromMnemonic(TEST_MNEMONIC_24), TEST_ROOT_12));
		expect(error).toBeInstanceOf(FleetError);
		expect(error.code).toBe("ROOT_MISMATCH");
		expect(error.message).toContain(TEST_ROOT_24);
		expect(error.message).toContain(TEST_ROOT_12);
		expect(error.message).toContain("nothing was derived");
		expect(error.message).not.toContain("abandon");
		expect(error.message).not.toContain(" art");
	});

	it("a source that cannot state a well-formed root is refused, pinned or not", () => {
		for (const root of ["", "73C5DA0A", "73c5da0", "73c5da0aa", "not-a-fingerprint"]) {
			expect(refusal(() => checkedRoot(sourceOver(root))).code, JSON.stringify(root)).toBe("BAD_ROOT");
			// it is not "a mismatch" — the source itself is not trustworthy.
			expect(refusal(() => checkedRoot(sourceOver(root), TEST_ROOT_12)).code, JSON.stringify(root)).toBe("BAD_ROOT");
		}
	});
});

describe("the seed-file source states the root of the file it read", () => {
	let dir = "";
	let counter = 0;
	afterAll(() => {
		if (dir) rmSync(dir, { recursive: true, force: true });
	});
	const seedFile = (text: string): string => {
		dir ||= mkdtempSync(join(tmpdir(), "bip85kms-root-"));
		const path = join(dir, `${++counter}.seed`);
		writeFileSync(path, text, { mode: 0o400 });
		chmodSync(path, 0o400);
		return path;
	};

	it("public information, read once at open, still there after close()", () => {
		const source = openSeedFileSource(seedFile(`${TEST_MNEMONIC_12}\n`), { warn: () => {} });
		expect(source.rootFingerprint).toBe(TEST_ROOT_12);
		expect(source.wordCount).toBe(12);
		source.close();
		expect(source.rootFingerprint).toBe(TEST_ROOT_12);
		// another file, another root — and whitespace does not matter
		expect(openSeedFileSource(seedFile(`  ${TEST_MNEMONIC_24.replace(/ /g, "\n")}  `), { warn: () => {} }).rootFingerprint).toBe(TEST_ROOT_24);
	});
});
