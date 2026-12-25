/**
 * THE GATE: every test vector published in BIP-85 must pass, through the same
 * public API that all callers use.
 *
 * test/vectors/bip-0085-test-vectors.json is a mechanical transcription of the
 * unmodified spec snapshot test/vectors/bip-0085.mediawiki. The first two
 * tests pin that transcription (snapshot hash, byte-identical re-extraction),
 * so a hand-edit of either file cannot smuggle in a vector the spec does not
 * contain.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { HDKey } from "@scure/bip32";
import vectorsJson from "../vectors/bip-0085-test-vectors.json";
import { extractBip85Vectors, renderBip85VectorsJson } from "../../scripts/extract-bip85-vectors.mjs";
import { Bip85Drng, bytesToHex, deriveBip85Application, masterFromMnemonic } from "../../src/bip85";

/** Root key of the 12-word `abandon ... about` mnemonic, as published in BIP-86 (test vector 1). */
const BIP86_PUBLISHED_ROOT_XPRV =
	"xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu";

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

	it("contains all 15 published vectors across 9 application numbers", () => {
		expect(vectorsJson.vectors).toHaveLength(15);
		expect([...new Set(vectorsJson.vectors.map((v) => v.app))].sort((a, b) => a - b)).toEqual([
			0, 2, 32, 39, 89101, 128002, 128169, 707764, 707785,
		]);
	});
});

describe("BIP-85 official test vectors — derivation", () => {
	const masterFromXprv = HDKey.fromExtendedKey(vectorsJson.master_xprv);

	it("BIP-39 mnemonic -> BIP-32 master matches the root key published in BIP-86", () => {
		// BIP-85 publishes its vectors from an xprv only ("not concerned with how
		// this was derived"), so the mnemonic path is pinned against a published
		// root key instead: that of `abandon ... about` (BIP-86, test vector 1).
		const published12 = Array(11).fill("abandon").concat("about").join(" ");
		expect(masterFromMnemonic(published12).privateExtendedKey).toBe(BIP86_PUBLISHED_ROOT_XPRV);
	});

	for (const v of vectorsJson.vectors) {
		it(`${v.application} — ${v.name} — ${v.path}`, () => {
			const result = deriveBip85Application(masterFromXprv, v.app, v.params);

			// Path: exactly the spec's, every segment hardened.
			expect(result.path).toBe(v.path);
			expect(result.path).toMatch(/^m\/83696968'(\/\d+')+$/);

			// Entropy: the spec's DERIVED ENTROPY is the 64-byte HMAC output, or its
			// leading bytes truncated to what the application consumes (BIP39,
			// HD-Seed WIF, HEX). One verified quirk: the XPRV vector prints only
			// bytes 32..63 (the private-key half); its chain code is bytes 0..31,
			// which the published xprv itself carries.
			const entropyHex = bytesToHex(result.entropy);
			expect(result.entropy).toHaveLength(64);
			const matches =
				entropyHex.startsWith(v.derived_entropy) ||
				(v.app === 32 && entropyHex.slice(64) === v.derived_entropy);
			expect(matches, `entropy ${entropyHex} vs spec ${v.derived_entropy}`).toBe(true);
			if (v.derived_key) expect(bytesToHex(result.privateKey)).toBe(v.derived_key);

			expect(result.app).toBe(v.app);
			switch (result.app) {
				case 0:
					expect(result.hex).toBe(v.derived_entropy);
					break;
				case 2:
					expect(result.wif).toBe(v.wif);
					break;
				case 32:
					expect(result.xprv).toBe(v.xprv);
					break;
				case 39:
					expect(result.mnemonic).toBe(v.bip39_mnemonic);
					break;
				case 128169:
					expect(result.hex).toBe(v.derived_entropy);
					break;
				case 707764:
				case 707785:
					expect(result.password).toBe(v.pwd);
					break;
				case 89101:
					expect(result.rolls.join(",")).toBe(v.rolls);
					break;
				case 128002:
					expect(result.nsec).toBe(v.nsec);
					break;
				default:
					throw new Error("unexpected application");
			}

			if (v.drng_80_bytes) {
				const drng = new Bip85Drng(result.entropy);
				expect(bytesToHex(drng.read(80))).toBe(v.drng_80_bytes);
				// Chunking must not change the stream.
				const chunked = new Bip85Drng(result.entropy);
				expect(bytesToHex(chunked.read(30))).toBe(v.drng_80_bytes.slice(0, 60));
				expect(bytesToHex(chunked.read(50))).toBe(v.drng_80_bytes.slice(60));
			}
		});
	}

});
