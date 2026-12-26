/**
 * The seed-source boundary: derivation owns no secret.
 *
 * deriveFleet() asks a KeySource for bytes — nothing else. These tests pin
 * that with a recording source (it must learn only an application path or an
 * account number, never the mnemonic, the identifier or the purpose), check
 * that what a source returns is validated before use, and check that the
 * core and the fleet library import no Node module.
 */
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { HDKey } from "@scure/bip32";
import goldens from "../goldens/fleet-conwrt-bip85-v1.json";
import { Bip85Error, bytesToHex, deriveBip85Hex, deriveBip85PasswordBase64, getBip85Application, masterFromMnemonic } from "../../src/bip85";
import { deriveFleet, serializeFleetResponse } from "../../src/fleet/derive";
import { FLEET_SCHEME, FleetError, fleetIndex } from "../../src/fleet";
import { FLEET_PURPOSES, purposeDefinition } from "../../src/fleet/purposes";
import { parseFleetRequest } from "../../src/fleet/request";
import { isKeySource, MasterKeySource, type KeySource } from "../../src/fleet/source";
import { deriveNip06 } from "../../src/keys/nip06";
import { secp256k1SecretKeyIsValid } from "../../src/keys/secp256k1";
import { TEST_MNEMONIC_12, TEST_ROOT_12 } from "./helpers";

type Call = { op: "bip85"; app: number; params: number[] } | { op: "nip06"; account: number };

/** A key source that records what it is asked and answers correctly from a master key. */
function recordingSource(mnemonic: string): { source: KeySource; calls: Call[]; closed: () => number } {
	const inner = MasterKeySource.fromMnemonic(mnemonic);
	const calls: Call[] = [];
	let closed = 0;
	const source: KeySource = {
		kind: "fake",
		// A source states the root of the key it holds — here the published test mnemonic's.
		rootFingerprint: inner.rootFingerprint,
		bip85Entropy: (app, params) => {
			calls.push({ op: "bip85", app, params: [...params] });
			return inner.bip85Entropy(app, params);
		},
		nip06SecretKey: (account) => {
			calls.push({ op: "nip06", account });
			return inner.nip06SecretKey(account);
		},
		close: () => {
			closed += 1;
			inner.close();
		},
	};
	return { source, calls, closed: () => closed };
}

const request = (id: string, purposes: string[], publicOnly = false) =>
	parseFleetRequest(JSON.stringify({ scheme: FLEET_SCHEME, id, purposes, public_only: publicOnly }));

describe("deriveFleet() asks a KeySource for bytes and nothing else", () => {
	it("is asked for exactly one BIP-85 path or one NIP-06 account per purpose — never the mnemonic, the identifier or the purpose", async () => {
		const id = "mac:020000000001";
		const purposes = ["root_pw", "wg", "nostr", "wifi:guest"];
		const { source, calls } = recordingSource(TEST_MNEMONIC_12);
		await deriveFleet(source, request(id, purposes));
		expect(calls).toEqual([
			{ op: "bip85", app: 707764, params: [20, fleetIndex("root_pw", id)] },
			{ op: "bip85", app: 128169, params: [32, fleetIndex("wg", id)] },
			{ op: "nip06", account: fleetIndex("nostr", id) },
			{ op: "bip85", app: 128169, params: [32, fleetIndex("wifi:guest", id)] },
		]);
		// Nothing that was handed to the source identifies the device or the seed.
		const text = JSON.stringify(calls);
		expect(text).not.toContain(id.slice(4));
		expect(text).not.toContain("abandon");
		expect(text).not.toContain("root_pw");
	});

	it("produces every golden response from ANY source that implements the two operations correctly", async () => {
		for (const vector of goldens.vectors) {
			const { source } = recordingSource(goldens.seed.mnemonic);
			const { response } = await deriveFleet(source, parseFleetRequest(JSON.stringify(vector.request)));
			expect(serializeFleetResponse(response), vector.name).toBe(JSON.stringify(vector.response));
		}
	});

	it("does not close the source it is given — the caller owns it", async () => {
		const { source, closed } = recordingSource(TEST_MNEMONIC_12);
		await deriveFleet(source, request("mac:020000000002", ["root_pw"], true));
		expect(closed()).toBe(0);
	});

	it("returns the response and NOTHING else: the key source's raw bytes are not in a production return value", async () => {
		const { source } = recordingSource(TEST_MNEMONIC_12);
		const result = await deriveFleet(source, request("mac:020000000002", ["root_pw", "nostr"]));
		// no `trace` key at all — not even an empty one
		expect(Object.keys(result)).toEqual(["response"]);
		expect(JSON.stringify(result)).not.toMatch(/keyHex|"trace"/);
		// … while a caller that asks explicitly gets it (the golden vectors)
		const debug = await deriveFleet(recordingSource(TEST_MNEMONIC_12).source, request("mac:020000000002", ["root_pw", "nostr"]), {
			trace: true,
		});
		expect(Object.keys(debug)).toEqual(["response", "trace"]);
		expect(debug.trace.nostr.keyHex).toMatch(/^[0-9a-f]{64}$/);
		// and it IS more than the response carries: the raw NIP-06 secret key (hex) and the
		// second half of the BIP-85 entropy appear nowhere in the response.
		const serialized = serializeFleetResponse(debug.response);
		expect(serialized).not.toContain(debug.trace.nostr.keyHex);
		expect(serialized).not.toContain(debug.trace.root_pw.keyHex.slice(64));
	});

	it("every purpose on BIP-85 uses a REGISTERED application; nostr uses NIP-06", () => {
		for (const definition of FLEET_PURPOSES) {
			if (definition.standard === "NIP-06") {
				expect(definition.name).toBe("nostr");
				expect(definition.app).toBeNull();
				expect(definition.space).toBe("m/44'/1237'/{idx}'/0/0");
				continue;
			}
			expect(getBip85Application(definition.app as number).number).toBe(definition.app);
			expect(definition.space.startsWith(`m/83696968'/${definition.app}'/`)).toBe(true);
			// All hardened, index last.
			expect(definition.path(7)).toMatch(/\/\d+'$/);
		}
	});
});

describe("a key source is a trust boundary: what it returns is checked before it is used", () => {
	// The answers are deliberately untyped: the point is that deriveFleet() checks them.
	const fake = (bip85: () => Promise<unknown>, nip06: () => Promise<unknown> = async () => new Uint8Array(32)): KeySource => ({
		kind: "fake",
		rootFingerprint: "00000000",
		bip85Entropy: bip85 as KeySource["bip85Entropy"],
		nip06SecretKey: nip06 as KeySource["nip06SecretKey"],
		close() {},
	});

	it.each([
		["too short", async () => new Uint8Array(63)],
		["too long", async () => new Uint8Array(65)],
		["not bytes", async () => "not bytes"],
	])("refuses a BIP-85 source that returns %s, naming the purpose", async (_, answer) => {
		const error = (await deriveFleet(fake(answer), request("mac:020000000001", ["root_pw", "wg"])).catch((e: unknown) => e)) as FleetError;
		expect(error).toBeInstanceOf(FleetError);
		expect(error.code).toBe("BAD_SOURCE");
		expect(error.message).toContain("root_pw");
	});

	it("refuses a NIP-06 source that does not return 32 bytes", async () => {
		const source = fake(async () => new Uint8Array(64), async () => new Uint8Array(31));
		await expect(deriveFleet(source, request("mac:020000000001", ["nostr"]))).rejects.toMatchObject({ code: "BAD_SOURCE" });
	});

	it("a source error propagates; derivation does not swallow it", async () => {
		const source = fake(async () => {
			throw new Error("device busy");
		});
		await expect(deriveFleet(source, request("mac:020000000001", ["root_pw"]))).rejects.toThrow("device busy");
	});

	it("isKeySource() is true only for an object with the four members — a source must state its root", () => {
		expect(isKeySource({ kind: "x", rootFingerprint: "00000000", bip85Entropy() {}, nip06SecretKey() {}, close() {} })).toBe(true);
		expect(isKeySource({ kind: "x", bip85Entropy() {}, nip06SecretKey() {}, close() {} })).toBe(false); // no root stated
		expect(isKeySource({ kind: "x", rootFingerprint: "", bip85Entropy() {}, nip06SecretKey() {}, close() {} })).toBe(false);
		expect(isKeySource({ kind: "x" })).toBe(false);
		expect(isKeySource(null)).toBe(false);
		expect(isKeySource(MasterKeySource.fromMnemonic(TEST_MNEMONIC_12))).toBe(true);
	});
});

describe("MasterKeySource — the in-process source over a BIP-32 master key", () => {
	const master = masterFromMnemonic(TEST_MNEMONIC_12);

	it("returns exactly the BIP-85 entropy of the requested REGISTERED path, and the NIP-06 key", async () => {
		const source = new MasterKeySource(master);
		expect(bytesToHex(await source.bip85Entropy(128169, [64, 7]))).toBe(deriveBip85Hex(master, 64, 7).hex);
		expect(bytesToHex(await source.bip85Entropy(707764, [20, 7]))).toBe(
			bytesToHex(deriveBip85PasswordBase64(master, 20, 7).entropy),
		);
		const secretKey = await source.nip06SecretKey(7);
		expect(secretKey).toHaveLength(32);
		expect(secp256k1SecretKeyIsValid(secretKey)).toBe(true);
		expect(bytesToHex(secretKey)).toBe(bytesToHex(deriveNip06(master, 7).secretKey));
	});

	it("refuses unregistered applications and bad parameters through the source as well", async () => {
		const source = MasterKeySource.fromMnemonic(TEST_MNEMONIC_12);
		for (const app of [0, 1, 67797668, 83696968]) {
			await expect(source.bip85Entropy(app, [0])).rejects.toBeInstanceOf(Bip85Error);
		}
		await expect(source.bip85Entropy(128169, [32])).rejects.toBeInstanceOf(Bip85Error);
		await expect(source.bip85Entropy(128169, [8, 0])).rejects.toBeInstanceOf(Bip85Error);
		await expect(source.nip06SecretKey(2 ** 31)).rejects.toThrow();
	});

	it("close() wipes the master key and the source refuses afterwards", async () => {
		const owned = masterFromMnemonic(TEST_MNEMONIC_12);
		const source = new MasterKeySource(owned);
		await source.bip85Entropy(128169, [32, 0]);
		source.close();
		expect(owned.privateKey).toBeNull();
		await expect(source.bip85Entropy(128169, [32, 0])).rejects.toThrow(/closed/);
		await expect(source.nip06SecretKey(0)).rejects.toThrow(/closed/);
		source.close(); // idempotent
	});

	it("needs a PRIVATE master key", () => {
		expect(() => new MasterKeySource(HDKey.fromExtendedKey(master.publicExtendedKey))).toThrow(/PRIVATE/);
	});

	it("states the master fingerprint of its key, and keeps stating it after close() (it is public information)", () => {
		const source = MasterKeySource.fromMnemonic(TEST_MNEMONIC_12);
		expect(source.rootFingerprint).toBe(TEST_ROOT_12);
		source.close();
		expect(source.rootFingerprint).toBe(TEST_ROOT_12);
	});
});

describe("runtime-agnostic: the core and the fleet library import no Node module", () => {
	const REPO = join(import.meta.dirname, "..", "..");
	const FILES = [
		"src/master.ts",
		...["src/bip85", "src/keys", "src/fleet"].flatMap((dir) =>
			readdirSync(join(REPO, dir))
				.filter((name) => name.endsWith(".ts"))
				.map((name) => `${dir}/${name}`),
		),
	];

	it("checks the whole core", () => {
		expect(FILES.length).toBeGreaterThan(15);
	});

	it.each(FILES)("%s", (path) => {
		// Code lines only: comments may well talk about Node.
		const code = readFileSync(join(REPO, path), "utf8")
			.split("\n")
			.filter((line) => !/^\s*(\/\/|\/\*|\*)/.test(line))
			.join("\n");
		expect(code).not.toMatch(/from\s+["']node:/);
		expect(code).not.toMatch(/(^|[^\w# .])require\(/); // `#require()` is a private method, not CommonJS
		expect(code).not.toMatch(/\bprocess\./);
		expect(code).not.toMatch(/from\s+["'][./]*node\//);
	});
});

describe("purposeDefinition", () => {
	it("maps every purpose string of the grammar to its definition", () => {
		expect(purposeDefinition("wifi:any_net-1").name).toBe("wifi");
		expect(purposeDefinition("root_pw").path(5)).toBe("m/83696968'/707764'/20'/5'");
		expect(purposeDefinition("nostr").path(5)).toBe("m/44'/1237'/5'/0/0");
	});
});
