/**
 * The fleet scheme: grammar, the unkeyed index rule, and the purpose table.
 * The index rule is cross-checked against Node's own crypto, not against the
 * same noble function the implementation uses.
 */
import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
	collisionProbability,
	FLEET_FIXED_PURPOSES,
	FLEET_INDEX_SPACE,
	FleetError,
	fleetIndex,
	isFleetId,
	isFleetPurpose,
	purposeDefinition,
	purposeFamily,
	splitFleetId,
} from "../../src/fleet";
import { base64Encode } from "../../src/bip85/encoding";
import { FLEET_PURPOSES } from "../../src/fleet/purposes";
import { BASE85_RFC1924_ALPHABET, BASE64_ALPHABET, FORBIDDEN_SHELL_CHARACTERS } from "./helpers";

function nodeCryptoIndex(purpose: string, id: string): number {
	const digest = createHash("sha256")
		.update(`conwrt-bip85/index/v1${purpose}`, "utf8")
		.update(Uint8Array.of(0))
		.update(id, "utf8")
		.digest();
	return digest.readUInt32BE(0) & 0x7fffffff;
}

describe("grammar", () => {
	it.each([
		"mac:001122334455",
		"mac:000000000000",
		"mac:ffffffffffff",
		"mac:001122334455#1",
		"mac:001122334455#42",
	])("accepts identifier %s", (id) => {
		expect(isFleetId(id)).toBe(true);
	});

	it.each([
		"mac:00112233445A", // uppercase
		"mac:00112233445", // too short
		"mac:0011223344555", // too long
		"mac:00112233445g",
		"mac:00:11:22:33:44:55",
		"MAC:001122334455",
		"mac:001122334455#0", // suffix starts at 1
		"mac:001122334455#01", // no leading zeros
		"mac:001122334455#",
		"mac:001122334455#1#2",
		"mac:001122334455 ",
		" mac:001122334455",
		"mac:001122334455\n",
		// reserved for a later schema version:
		"serial:ABC123",
		"uuid:123e4567-e89b-12d3-a456-426614174000",
		"",
	])("rejects identifier %j", (id) => {
		expect(isFleetId(id)).toBe(false);
		expect(() => fleetIndex("root_pw", id)).toThrow(FleetError);
	});

	it.each([...FLEET_FIXED_PURPOSES, "wifi:fleet", "wifi:a", "wifi:0123456789abcdef", "wifi:my_net-2"])(
		"accepts purpose %s",
		(purpose) => {
			expect(isFleetPurpose(purpose)).toBe(true);
			expect(() => fleetIndex(purpose, "mac:001122334455")).not.toThrow();
		},
	);

	it.each([
		"wifi:", // empty network name
		"wifi:Fleet", // uppercase
		"wifi:0123456789abcdefg", // 17 characters
		"wifi:net.work", // dot
		"WIFI:fleet",
		"root_password",
		"root-pw",
		"ssh-hostkey",
		"age:",
		"",
		"root_pw ",
	])("rejects purpose %j", (purpose) => {
		expect(isFleetPurpose(purpose)).toBe(false);
		expect(() => fleetIndex(purpose, "mac:001122334455")).toThrow(/purpose/);
	});

	it("every fixed purpose has a definition; every wifi:<net> shares the wifi definition", () => {
		for (const purpose of FLEET_FIXED_PURPOSES) expect(purposeDefinition(purpose).name).toBe(purpose);
		expect(purposeDefinition("wifi:whatever")).toBe(purposeDefinition("wifi:other"));
		expect(purposeFamily("wifi:other")).toBe("wifi");
		expect(purposeFamily("wg")).toBe("wg");
		expect(FLEET_PURPOSES.map((definition) => definition.name).sort()).toEqual([...FLEET_FIXED_PURPOSES, "wifi"].sort());
	});

	it("splitFleetId separates the base from the collision suffix", () => {
		expect(splitFleetId("mac:001122334455")).toEqual({ base: "mac:001122334455", bump: null });
		expect(splitFleetId("mac:001122334455#7")).toEqual({ base: "mac:001122334455", bump: 7 });
	});
});

describe("index rule: idx = BE32(SHA-256('conwrt-bip85/index/v1' || purpose || 0x00 || id))[0..4] & 0x7FFFFFFF", () => {
	const ids = ["mac:020000000001", "mac:020000000002", "mac:020000000001#1", "mac:aabbccddeeff"];
	const purposes = [...FLEET_FIXED_PURPOSES, "wifi:fleet"];

	it("agrees with an independent computation (node:crypto) for every purpose and identifier", () => {
		for (const id of ids) {
			for (const purpose of purposes) {
				expect(fleetIndex(purpose, id), `${purpose} ${id}`).toBe(nodeCryptoIndex(purpose, id));
			}
		}
	});

	it("is deterministic and always a valid hardened index", () => {
		for (let i = 0; i < 200; i++) {
			const id = `mac:${i.toString(16).padStart(12, "0")}`;
			const index = fleetIndex("wg", id);
			expect(index).toBe(fleetIndex("wg", id));
			expect(Number.isInteger(index)).toBe(true);
			expect(index).toBeGreaterThanOrEqual(0);
			expect(index).toBeLessThan(FLEET_INDEX_SPACE);
		}
	});

	it("depends on every byte: purpose, identifier and the 0x00 separator", () => {
		expect(fleetIndex("root_pw", "mac:020000000001")).not.toBe(fleetIndex("wg", "mac:020000000001"));
		expect(fleetIndex("root_pw", "mac:020000000001")).not.toBe(fleetIndex("root_pw", "mac:020000000002"));
		expect(fleetIndex("wifi:fleet", "mac:020000000001")).not.toBe(fleetIndex("wifi:fleetx", "mac:020000000001"));
		// "wifi:a" + "bc" vs "wifi:ab" + "c": the separator keeps purpose and id apart.
		const a = createHash("sha256").update("conwrt-bip85/index/v1wifi:a\0bc").digest().readUInt32BE(0);
		const b = createHash("sha256").update("conwrt-bip85/index/v1wifi:ab\0c").digest().readUInt32BE(0);
		expect(a).not.toBe(b);
		// the suffix is part of the identifier that gets hashed
		expect(fleetIndex("root_pw", "mac:020000000001#1")).not.toBe(fleetIndex("root_pw", "mac:020000000001"));
	});
});

describe("collision arithmetic for 31 bits", () => {
	it("P ~ n(n-1)/2^32, exact to the birthday bound", () => {
		expect(collisionProbability(1)).toBe(0);
		expect(collisionProbability(2)).toBeCloseTo(1 / FLEET_INDEX_SPACE, 12);
		expect(collisionProbability(10)).toBeCloseTo(2.095e-8, 3);
		expect(collisionProbability(37)).toBeCloseTo(3.101e-7, 3);
		expect(collisionProbability(100)).toBeCloseTo(2.305e-6, 3);
		expect(collisionProbability(1000)).toBeCloseTo(2.326e-4, 3);
		expect(collisionProbability(10000)).toBeCloseTo(2.301e-2, 3);
	});
});

describe("purpose table — standards vs convention", () => {
	it("states the standard each purpose follows", () => {
		const standards = Object.fromEntries(FLEET_PURPOSES.map((d) => [d.name, d.standard]));
		expect(standards).toEqual({
			root_pw: "BIP-85",
			wifi: "BIP-85",
			provision_key: "BIP-85",
			wg: "BIP-85",
			wg_psk: "BIP-85",
			ssh_hostkey: "BIP-85",
			age: "BIP-85",
			nostr: "NIP-06",
		});
		for (const definition of FLEET_PURPOSES) {
			if (definition.standard === "BIP-85") expect(definition.app).toBeGreaterThan(0);
			else expect(definition.app).toBeNull();
		}
	});

	it("purposes on the same BIP-85 path shape share one index space", () => {
		const spaces = Object.fromEntries(FLEET_PURPOSES.map((d) => [d.name, d.space]));
		expect(new Set(Object.values(spaces)).size).toBe(3);
		expect(spaces.wifi).toBe(spaces.wg);
		expect(spaces.root_pw).not.toBe(spaces.wifi);
		expect(spaces.nostr).toBe("m/44'/1237'/{idx}'/0/0");
	});
});

describe("root password alphabet (BIP-85 PWD BASE64)", () => {
	it("is the RFC 4648 alphabet: none of the shell metacharacters can occur", () => {
		for (const forbidden of FORBIDDEN_SHELL_CHARACTERS) expect(BASE64_ALPHABET).not.toContain(forbidden);
		// 64 bytes encode to 88 characters with '=' padding from position 86, so
		// a slice of at most pwd_len = 86 characters never contains padding.
		const encoded = base64Encode(new Uint8Array(64));
		expect(encoded).toHaveLength(88);
		expect(encoded.indexOf("=")).toBe(86);
		expect(86).toBeLessThanOrEqual(encoded.indexOf("="));
		// The contrast the plan warned about: PWD BASE85 is NOT shell-safe.
		for (const forbidden of ["`", "$", "|", "{", "}", "~"]) expect(BASE85_RFC1924_ALPHABET).toContain(forbidden);
	});
});
