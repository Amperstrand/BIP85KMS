/**
 * Golden vectors of `conwrt-bip85-v1`.
 *
 * The committed file must equal what the code produces today (regression
 * gate) AND what the generator emits (so it cannot be hand-edited). Every
 * vector comes from the ONE published BIP-39 test mnemonic — see
 * scripts/generate-fleet-goldens.ts.
 */
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import goldens from "../goldens/fleet-conwrt-bip85-v1.json";
import { buildFleetGoldens, ALL_PURPOSES } from "../../scripts/generate-fleet-goldens";
import { deriveFleet, serializeFleetResponse } from "../../src/fleet/derive";
import { FLEET_SCHEME, fleetIndex, fleetMasterFromSeedText, isPublishedTestMnemonic, PUBLISHED_TEST_MNEMONICS } from "../../src/fleet";
import { parseFleetRequest, serializeFleetRequest } from "../../src/fleet/request";
import { MasterKeySource } from "../../src/fleet/source";
import { BIP86_PUBLISHED_ROOT_XPRV, BASE64_ALPHABET_RE, FORBIDDEN_SHELL_CHARACTERS, TEST_MNEMONIC_12 } from "./helpers";

type Vector = (typeof goldens.vectors)[number];
type Value = { app: number | null; path: string; value?: string; public?: string | null };
type Trace = Record<string, { index: number; path: string; app: number | null; keyHex: string }>;

const GOLDENS_URL = new URL("../goldens/fleet-conwrt-bip85-v1.json", import.meta.url);

async function derive(vector: Vector): Promise<{ response: ReturnType<typeof JSON.stringify>; trace: unknown }> {
	const source = MasterKeySource.fromMnemonic(goldens.seed.mnemonic);
	try {
		// The trace is raw key material in hex: it exists only for callers that
		// ask — the golden vectors (public, from the published test mnemonic).
		const { response, trace } = await deriveFleet(source, parseFleetRequest(JSON.stringify(vector.request)), { trace: true });
		return { response: serializeFleetResponse(response), trace };
	} finally {
		source.close();
	}
}

describe("fleet goldens — the file", () => {
	it("is exactly what the generator produces (no hand edits)", async () => {
		expect((await buildFleetGoldens()).json).toBe(readFileSync(GOLDENS_URL, "utf8"));
	});

	it("is derived from ONE mnemonic, and that mnemonic is published test data", () => {
		expect(goldens.seed.name).toBe("bip39-zero-entropy-12");
		expect(goldens.seed.mnemonic).toBe(TEST_MNEMONIC_12);
		expect(goldens.seed.mnemonic.split(" ")).toHaveLength(12);
		expect(PUBLISHED_TEST_MNEMONICS).toContain(goldens.seed.mnemonic);
		expect(isPublishedTestMnemonic(goldens.seed.mnemonic)).toBe(true);
		// Its root key is the one BIP-86 publishes: nothing about this seed is private.
		expect(fleetMasterFromSeedText(goldens.seed.mnemonic).privateExtendedKey).toBe(BIP86_PUBLISHED_ROOT_XPRV);
		// 12 words are a legal fleet seed length, so the file is reproducible end to end
		// through `fleet derive --seed-file` (test/node/fleet.cli.test.ts does exactly that).
	});

	it("covers every purpose, two identifiers, a collision suffix and public_only", () => {
		expect(goldens.scheme).toBe(FLEET_SCHEME);
		expect(goldens.vectors).toHaveLength(4);
		const purposes = new Set<string>();
		for (const vector of goldens.vectors) {
			expect(vector.request.scheme).toBe(FLEET_SCHEME);
			for (const purpose of vector.request.purposes) purposes.add(purpose);
			// JSON.stringify of the stored request is the exact request text, and it validates.
			expect(serializeFleetRequest(parseFleetRequest(JSON.stringify(vector.request)))).toBe(JSON.stringify(vector.request));
		}
		expect([...purposes].sort()).toEqual(["age", "nostr", "provision_key", "root_pw", "ssh_hostkey", "wg", "wg_psk", "wifi:fleet", "wifi:guest"]);
		expect(new Set(goldens.vectors.map((v) => v.request.id))).toEqual(
			new Set(["mac:020000000001", "mac:020000000002", "mac:020000000001#1"]),
		);
		expect(goldens.vectors.filter((v) => v.request.public_only)).toHaveLength(1);
	});
});

describe("fleet goldens — derivation", () => {
	for (const vector of goldens.vectors) {
		it(`${vector.name}`, async () => {
			const { response, trace } = await derive(vector);
			expect(response).toBe(JSON.stringify(vector.response));
			expect(trace).toEqual(vector.trace);
		});
	}

	it("the index of every entry is what the unkeyed rule gives, and no two entries of one identifier share a path", async () => {
		for (const vector of goldens.vectors) {
			const { trace } = await derive(vector);
			const entries = trace as Trace;
			const paths = new Set<string>();
			for (const purpose of vector.request.purposes) {
				expect(entries[purpose].index).toBe(fleetIndex(purpose, vector.request.id));
				expect(entries[purpose].path).toContain(`/${fleetIndex(purpose, vector.request.id)}'`);
				paths.add(entries[purpose].path);
			}
			expect(paths.size).toBe(vector.request.purposes.length);
		}
	});

	it("public_only responses carry NO value anywhere, and are the public halves of the full response", async () => {
		for (const vector of goldens.vectors.filter((v) => v.request.public_only)) {
			const publicResponse = JSON.parse((await derive(vector)).response) as { values: Record<string, Value> };
			for (const value of Object.values(publicResponse.values)) expect(Object.keys(value).sort()).toEqual(["app", "path", "public"]);

			const full = goldens.vectors.find(
				(v) => v.request.id === vector.request.id && !v.request.public_only && v.name === vector.name.replace("public-only", "all-purposes"),
			)!;
			const fullResponse = JSON.parse((await derive(full)).response) as { values: Record<string, Value> };
			for (const [purpose, value] of Object.entries(fullResponse.values)) {
				expect(publicResponse.values[purpose].public).toBe(value.public);
				expect(publicResponse.values[purpose].path).toBe(value.path);
				expect(JSON.stringify(publicResponse)).not.toContain(value.value);
			}
		}
	});
});

describe("fleet goldens — shape of every value", () => {
	const full = goldens.vectors.find((v) => v.name === "device-a-all-purposes")!;
	// The JSON import types these as a union over the vectors; here every purpose is present.
	const values = full.response.values as unknown as Record<string, Value>;
	const trace = full.trace as unknown as Trace;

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
		expect(Object.keys(values)).toEqual([...ALL_PURPOSES]);
		for (const [purpose, [app, path]] of Object.entries(expected)) {
			expect(values[purpose].app, purpose).toBe(app);
			expect(values[purpose].path, purpose).toMatch(path);
			expect(values[purpose].path, purpose).toContain(`/${trace[purpose].index}'`);
			// Values come in request order, with exactly these keys.
			expect(Object.keys(values[purpose]).sort(), purpose).toEqual(["app", "path", "public", "value"]);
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
		for (const purpose of ["root_pw", "wifi:fleet", "provision_key", "wg_psk"]) expect(values[purpose].public).toBeNull();
	});

	it("the root password is the BIP-85 base64 alphabet and shell-safe", () => {
		expect(values.root_pw.value).toMatch(BASE64_ALPHABET_RE);
		for (const forbidden of FORBIDDEN_SHELL_CHARACTERS) expect(values.root_pw.value).not.toContain(forbidden);
		// PWD BASE64 is what the trace says it is: base64 of the 64 bytes, first 20 characters.
		expect(values.root_pw.value).toBe(Buffer.from(trace.root_pw.keyHex, "hex").toString("base64").slice(0, 20));
	});

	it("HEX purposes are the first 32 of the 64 bytes the source handed over", () => {
		for (const purpose of ["wifi:fleet", "provision_key", "wg", "wg_psk", "ssh_hostkey", "age"]) {
			expect(trace[purpose].keyHex, purpose).toMatch(/^[0-9a-f]{128}$/);
		}
		expect(values.provision_key.value).toBe(trace.provision_key.keyHex.slice(0, 64));
		expect(values["wifi:fleet"].value).toBe(trace["wifi:fleet"].keyHex.slice(0, 64));
		// The WireGuard key is the CLAMPED form of those 32 bytes; the PSK is the raw bytes.
		const raw = Buffer.from(trace.wg.keyHex.slice(0, 64), "hex");
		raw[0] &= 248;
		raw[31] &= 127;
		raw[31] |= 64;
		expect(values.wg.value).toBe(raw.toString("base64"));
		expect(values.wg_psk.value).toBe(Buffer.from(trace.wg_psk.keyHex.slice(0, 64), "hex").toString("base64"));
	});

	it("the Nostr entry's trace is the 32-byte NIP-06 key, not BIP-85 entropy", () => {
		expect(trace.nostr.app).toBeNull();
		expect(trace.nostr.keyHex).toMatch(/^[0-9a-f]{64}$/);
	});
});
