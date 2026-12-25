/**
 * THE GATE: every test vector published in BIP-85 must pass, through the same
 * public API that all callers use.
 *
 * test/vectors/bip-0085-test-vectors.json is a mechanical transcription of the
 * unmodified spec snapshot test/vectors/bip-0085.mediawiki. The first tests
 * pin that transcription (snapshot hash, byte-identical re-extraction), so a
 * hand-edit of either file cannot smuggle in a vector the spec does not
 * contain.
 *
 * About the master key: BIP-85 publishes its vectors from an xprv only ("This
 * specification is not concerned with how this was derived") and has never
 * published a mnemonic — all 51 historical revisions of the spec file were
 * checked. So the 15 official vectors are run from the spec's own xprv, and
 * the step the spec does not cover (mnemonic -> master key) is pinned
 * separately below against root keys that ARE published (BIP-86 for 12 words,
 * NIP-06 for 12 and 24 words).
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { HDKey } from "@scure/bip32";
import vectorsJson from "../vectors/bip-0085-test-vectors.json";
import { extractBip85Vectors, renderBip85VectorsJson } from "../../scripts/extract-bip85-vectors.mjs";
import { Bip85Drng, bip85SpecTestEntropy, bytesToHex, deriveBip85Application, masterFromMnemonic } from "../../src/bip85";
import { BIP86_PUBLISHED_ROOT_XPRV, NIP06_TEST_VECTOR_12, NIP06_TEST_VECTOR_24, TEST_MNEMONIC_12 } from "./helpers";
import { deriveNip06 } from "../../src/keys/nip06";

type Vector = (typeof vectorsJson.vectors)[number];

const SPEC_URL = new URL("../vectors/bip-0085.mediawiki", import.meta.url);
const JSON_URL = new URL("../vectors/bip-0085-test-vectors.json", import.meta.url);

/** sha256 of the spec snapshot at upstream commit 8a959f1c18583398b56f5e727c26ce2d2619020e. */
const SPEC_SNAPSHOT_SHA256 = "cc4d210fa90693ac5adec825b45301aa7f4e907c57f47e178aef5c78b34e254b";

describe("BIP-85 official test vectors — transcription", () => {
	it("pins the spec snapshot (BIP-85 v2.1.1) by sha256", () => {
		const spec = readFileSync(SPEC_URL);
		expect(createHash("sha256").update(spec).digest("hex")).toBe(SPEC_SNAPSHOT_SHA256);
		expect(spec.toString("utf8")).toMatch(/^\s*BIP: 85\n/m);
		expect(spec.toString("utf8")).toMatch(/^\s*Version: 2\.1\.1\n/m);
	});

	it("the committed vectors JSON is byte-identical to a fresh extraction from the snapshot", () => {
		const notice = vectorsJson._notice;
		const regenerated = `${JSON.stringify(
			renderBip85VectorsJson(extractBip85Vectors(readFileSync(SPEC_URL, "utf8")), {
				commit: notice.source_commit,
				retrieved: notice.retrieved,
			}),
			null,
			"\t",
		)}\n`;
		expect(regenerated).toBe(readFileSync(JSON_URL, "utf8"));
	});

	it("contains all 15 published vectors across 8 application numbers plus the spec's raw test cases", () => {
		expect(vectorsJson.vectors).toHaveLength(15);
		// 0 is not an application: it is the path of the spec's own raw test cases.
		expect([...new Set(vectorsJson.vectors.map((v) => v.app))].sort((a, b) => a - b)).toEqual([
			0, 2, 32, 39, 89101, 128002, 128169, 707764, 707785,
		]);
		// Every vector starts from the one master key the spec publishes.
		expect(vectorsJson.master_xprv).toMatch(/^xprv9s21ZrQH143K2LBWUUQRF/);
	});
});

describe("BIP-85 official test vectors — derivation (15 of 15)", () => {
	const masterFromXprv = HDKey.fromExtendedKey(vectorsJson.master_xprv);

	/** Runs one vector and returns every published output field with what this code produced. */
	function run(v: Vector): Record<string, [string, string]> {
		const entropy =
			v.app === 0
				? bip85SpecTestEntropy(masterFromXprv, v.params[0]) // the spec's own raw test cases
				: deriveBip85Application(masterFromXprv, v.app, v.params);
		const got: Record<string, [string, string]> = {};
		got.path = [v.path, entropy.path];
		const entropyHex = bytesToHex(entropy.entropy);
		// The spec's DERIVED ENTROPY is the 64-byte HMAC output, or its leading
		// bytes truncated to what the application consumes (BIP39, HD-Seed WIF,
		// HEX). One quirk, verified: the XPRV vector prints only bytes 32..63
		// (the private-key half); its chain code is bytes 0..31, which the
		// published xprv itself carries.
		const expectedEntropy =
			v.app === 32 ? entropyHex.slice(64) : entropyHex.slice(0, v.derived_entropy.length);
		got.derived_entropy = [v.derived_entropy, expectedEntropy];
		if (v.derived_key) got.derived_key = [v.derived_key, bytesToHex(entropy.privateKey)];
		switch (v.app) {
			case 2:
				got.wif = [v.wif!, (entropy as typeof entropy & { wif: string }).wif];
				break;
			case 32:
				got.xprv = [v.xprv!, (entropy as typeof entropy & { xprv: string }).xprv];
				break;
			case 39:
				got.bip39_mnemonic = [v.bip39_mnemonic!, (entropy as typeof entropy & { mnemonic: string }).mnemonic];
				break;
			case 707764:
			case 707785:
				got.pwd = [v.pwd!, (entropy as typeof entropy & { password: string }).password];
				break;
			case 89101:
				got.rolls = [v.rolls!, (entropy as typeof entropy & { rolls: number[] }).rolls.join(",")];
				break;
			case 128002:
				got.nsec = [v.nsec!, (entropy as typeof entropy & { nsec: string }).nsec];
				break;
		}
		if (v.drng_80_bytes) got.drng_80_bytes = [v.drng_80_bytes, bytesToHex(new Bip85Drng(entropy.entropy).read(80))];
		return got;
	}

	for (const v of vectorsJson.vectors) {
		it(`${v.application} — ${v.name} — ${v.path}`, () => {
			const got = run(v);
			// Every segment hardened.
			expect(got.path[1]).toMatch(/^m\/83696968'(\/\d+')+$/);
			for (const [field, [expected, produced]] of Object.entries(got)) {
				expect(produced, field).toBe(expected);
			}
			if (v.drng_80_bytes) {
				// Chunking must not change the stream.
				const seed = bip85SpecTestEntropy(masterFromXprv, v.params[0]).entropy;
				const chunked = new Bip85Drng(seed);
				expect(bytesToHex(chunked.read(30))).toBe(v.drng_80_bytes.slice(0, 60));
				expect(bytesToHex(chunked.read(50))).toBe(v.drng_80_bytes.slice(60));
			}
		});
	}

	it("counts: every published vector was asserted, field for field", () => {
		const fields = vectorsJson.vectors.flatMap((v) => Object.keys(run(v)));
		// path + entropy for 15, + derived_key for 3, + one application output
		// each for 11 application vectors, + DRNG for 1.
		expect(fields.length).toBe(15 * 2 + 3 + 11 + 1);
	});
});

describe("mnemonic -> BIP-32 master key, pinned against PUBLISHED root keys", () => {
	it("12 words: the BIP-39 zero-entropy vector has the root key BIP-86 publishes (test vector 1)", () => {
		expect(TEST_MNEMONIC_12.split(" ")).toHaveLength(12);
		expect(masterFromMnemonic(TEST_MNEMONIC_12).privateExtendedKey).toBe(BIP86_PUBLISHED_ROOT_XPRV);
	});

	it.each([NIP06_TEST_VECTOR_12, NIP06_TEST_VECTOR_24])(
		"official NIP-06 vector ($# words): account 0 from the mnemonic is the published key",
		(vector) => {
			const key = deriveNip06(masterFromMnemonic(vector.mnemonic), 0);
			expect(key.path).toBe("m/44'/1237'/0'/0/0");
			expect(bytesToHex(key.secretKey)).toBe(vector.secretKey);
			expect(key.nsec).toBe(vector.nsec);
			expect(key.npub).toBe(vector.npub);
		},
	);
});
