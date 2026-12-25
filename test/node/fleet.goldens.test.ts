/**
 * Golden vectors of `conwrt-bip85-v1`.
 *
 * The committed file must equal what the code produces today (regression
 * gate) AND what the generator emits (so it cannot be hand-edited). All
 * vectors come from published BIP-39 test mnemonics — see scripts/generate-fleet-goldens.ts.
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import goldens from "../goldens/fleet-conwrt-bip85-v1.json";
import { buildFleetGoldens } from "../../scripts/generate-fleet-goldens";
import { masterFromMnemonic } from "../../src/bip85";
import { deriveFleet, serializeFleetResponse } from "../../src/fleet/derive";
import { fleetMasterFromMnemonicText, isPublishedTestMnemonic } from "../../src/fleet/mnemonic";
import { parseFleetRequest, serializeFleetRequest } from "../../src/fleet/request";
import { BASE64_ALPHABET_RE, FORBIDDEN_SHELL_CHARACTERS } from "./helpers";

const GOLDENS_URL = new URL("../goldens/fleet-conwrt-bip85-v1.json", import.meta.url);

function masterFor(seedName: string) {
	const mnemonic = goldens.seeds[seedName as keyof typeof goldens.seeds].mnemonic;
	// Only the 24-word seed passes the fleet seed policy; the 12-word one is library-only.
	return seedName === "bip39-test-24" ? fleetMasterFromMnemonicText(mnemonic) : masterFromMnemonic(mnemonic);
}

describe("fleet goldens — the file", () => {
	it("is exactly what the generator produces (no hand edits)", () => {
		expect(`${buildFleetGoldens().json}`).toBe(readFileSync(GOLDENS_URL, "utf8"));
	});

	it("covers every purpose, two identifiers, a collision suffix, public_only, and only published test seeds", () => {
		expect(goldens.vectors).toHaveLength(8);
		for (const seed of Object.values(goldens.seeds)) {
			expect(isPublishedTestMnemonic(seed.mnemonic)).toBe(true);
		}
		const purposes = new Set<string>();
		for (const vector of goldens.vectors) {
			expect(vector.request.scheme).toBe("conwrt-bip85-v1");
			for (const purpose of vector.request.purposes) purposes.add(purpose);
			// JSON.stringify of the stored request is the exact request text, and it validates.
			expect(serializeFleetRequest(parseFleetRequest(JSON.stringify(vector.request)))).toBe(JSON.stringify(vector.request));
		}
		expect([...purposes].sort()).toEqual(["age", "nostr", "provision_key", "root_pw", "ssh_hostkey", "wg", "wg_psk", "wifi:fleet", "wifi:guest"]);
		expect(new Set(goldens.vectors.map((v) => v.request.id))).toEqual(
			new Set(["mac:020000000001", "mac:020000000002", "mac:020000000001#1"]),
		);
		expect(goldens.vectors.some((v) => v.request.public_only)).toBe(true);
	});
});

describe("fleet goldens — derivation", () => {
	for (const vector of goldens.vectors) {
		it(`${vector.seed} / ${vector.name}`, () => {
			const request = parseFleetRequest(JSON.stringify(vector.request));
			const { response, trace } = deriveFleet(masterFor(vector.seed), request);
			expect(serializeFleetResponse(response)).toBe(JSON.stringify(vector.response));
			expect(trace).toEqual(vector.trace);
		});
	}

	it("public_only responses carry NO value anywhere", () => {
		for (const vector of goldens.vectors.filter((v) => v.request.public_only)) {
			for (const value of Object.values(vector.response.values)) {
				expect(Object.keys(value).sort()).toEqual(["app", "path", "public"]);
			}
			// and nothing secret-shaped from the matching full response appears
			const full = goldens.vectors.find(
				(v) => v.seed === vector.seed && v.request.id === vector.request.id && !v.request.public_only && v.name === vector.name.replace("public-only", "all-purposes"),
			);
			expect(full).toBeDefined();
			const publicText = JSON.stringify(vector.response);
			for (const value of Object.values(full!.response.values)) {
				expect(publicText).not.toContain(value.value);
			}
		}
	});
});

describe("fleet goldens — shape of every value", () => {
	const full = goldens.vectors.find((v) => v.seed === "bip39-test-24" && v.name === "device-a-all-purposes")!;
	const values = full.response.values as unknown as Record<
		string,
		{ app: number | null; path: string; value: string; public: string | null }
	>;

	it("every purpose: app number and path are what the purpose table says, with the index of the trace", () => {
		const expected: Record<string, [number | null, RegExp]> = {
			root_pw: [707764, /^m\/83696968'\/707764'\/20'\/\d+'$/],
			"wifi:fleet": [128169, /^m\/83696968'\/128169'\/32'\/\d+'$/],
			wg: [128169, /^m\/83696968'\/128169'\/32'\/\d+'$/],
			wg_psk: [128169, /^m\/83696968'\/128169'\/32'\/\d+'$/],
			provision_key: [128169, /^m\/83696968'\/128169'\/32'\/\d+'$/],
			ssh_hostkey: [128169, /^m\/83696968'\/128169'\/32'\/\d+'$/],
			age: [128169, /^m\/83696968'\/128169'\/32'\/\d+'$/],
			nostr: [null, /^m\/44'\/1237'\/\d+'\/0\/0$/],
		};
		for (const [purpose, [app, path]] of Object.entries(expected)) {
			const value = values[purpose];
			expect(value.app, purpose).toBe(app);
			expect(value.path, purpose).toMatch(path);
			expect(value.path, purpose).toContain(`/${(full.trace as Record<string, { index: number }>)[purpose].index}'`);
		}
	});

	it("encodings", () => {
		expect(values.root_pw.value).toMatch(/^[A-Za-z0-9+/]{20}$/);
		expect(values["wifi:fleet"].value).toMatch(/^[0-9a-f]{64}$/);
		expect(values.provision_key.value).toMatch(/^[0-9a-f]{64}$/);
		expect(values.wg.value).toMatch(/^[A-Za-z0-9+/]{43}=$/);
		expect(values.wg.public).toMatch(/^[A-Za-z0-9+/]{43}=$/);
		expect(values.wg_psk.value).toMatch(/^[A-Za-z0-9+/]{43}=$/);
		expect(values.ssh_hostkey.value).toMatch(/^-----BEGIN OPENSSH PRIVATE KEY-----\n[\s\S]+\n-----END OPENSSH PRIVATE KEY-----\n$/);
		expect(values.ssh_hostkey.public).toMatch(/^ssh-ed25519 [A-Za-z0-9+/=]+$/);
		expect(values.nostr.value).toMatch(/^nsec1[023456789acdefghjklmnpqrstuvwxyz]{58}$/);
		expect(values.nostr.public).toMatch(/^npub1[023456789acdefghjklmnpqrstuvwxyz]{58}$/);
		expect(values.age.value).toMatch(/^AGE-SECRET-KEY-1[023456789ACDEFGHJKLMNPQRSTUVWXYZ]{58}$/);
		expect(values.age.public).toMatch(/^age1[023456789acdefghjklmnpqrstuvwxyz]{58}$/);
		// Purposes without a public half say so explicitly.
		expect(values.root_pw.public).toBeNull();
		expect(values["wifi:fleet"].public).toBeNull();
		expect(values.provision_key.public).toBeNull();
		expect(values.wg_psk.public).toBeNull();
	});

	it("the root password is the BIP-85 base64 alphabet and shell-safe", () => {
		expect(values.root_pw.value).toMatch(BASE64_ALPHABET_RE);
		for (const forbidden of FORBIDDEN_SHELL_CHARACTERS) expect(values.root_pw.value).not.toContain(forbidden);
	});

	it("the WireGuard key is the clamped form of the entropy, the PSK and the provision key are the raw bytes", () => {
		const trace = full.trace as unknown as Record<string, { entropyHex: string }>;
		const raw = Buffer.from(trace.wg.entropyHex, "hex");
		raw[0] &= 248;
		raw[31] &= 127;
		raw[31] |= 64;
		expect(values.wg.value).toBe(raw.toString("base64"));
		expect(values.wg_psk.value).toBe(Buffer.from(trace.wg_psk.entropyHex, "hex").toString("base64"));
		expect(values.provision_key.value).toBe(trace.provision_key.entropyHex);
		expect(values["wifi:fleet"].value).toBe(trace["wifi:fleet"].entropyHex);
	});
});
