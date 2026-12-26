/**
 * Strict request validation: anything that is not exactly the schema is
 * refused, fail-closed, and no refusal echoes a request value.
 */
import { describe, expect, it } from "vitest";
import { FLEET_MAX_PURPOSES, FLEET_MAX_REQUEST_BYTES, FleetError, parseFleetRequest } from "../../src/fleet";

const VALID = {
	scheme: "conwrt-bip85-v1",
	id: "mac:001122334455",
	purposes: ["root_pw", "wifi:fleet", "ssh_hostkey"],
	public_only: false,
};

function refusal(input: string | Uint8Array | object): FleetError {
	try {
		parseFleetRequest(typeof input === "object" && !(input instanceof Uint8Array) ? JSON.stringify(input) : input);
	} catch (error) {
		expect(error).toBeInstanceOf(FleetError);
		return error as FleetError;
	}
	throw new Error("expected the request to be refused");
}

describe("accepted", () => {
	it("the canonical request", () => {
		expect(parseFleetRequest(JSON.stringify(VALID))).toEqual({
			scheme: "conwrt-bip85-v1",
			id: VALID.id,
			purposes: VALID.purposes,
			publicOnly: false,
		});
		expect(parseFleetRequest(JSON.stringify({ ...VALID, public_only: true })).publicOnly).toBe(true);
	});

	it("byte input (what stdin delivers) and a request with whitespace between tokens", () => {
		const text = `{\n  "scheme": "conwrt-bip85-v1",\n  "id": "mac:001122334455",\n  "purposes": ["nostr"],\n  "public_only": true\n}\n`;
		expect(parseFleetRequest(new TextEncoder().encode(text))).toEqual({
			scheme: "conwrt-bip85-v1",
			id: VALID.id,
			purposes: ["nostr"],
			publicOnly: true,
		});
	});

	it("all purposes at once, up to the limit", () => {
		const purposes = ["root_pw", "ssh_hostkey", "wg", "wg_psk", "nostr", "provision_key", "age", "wifi:fleet"];
		expect(() => parseFleetRequest(JSON.stringify({ ...VALID, purposes }))).not.toThrow();
		const many = Array.from({ length: FLEET_MAX_PURPOSES }, (_, i) => `wifi:net${i}`);
		expect(() => parseFleetRequest(JSON.stringify({ ...VALID, purposes: many }))).not.toThrow();
	});
});

describe("size and encoding limits", () => {
	it("refuses anything over 4096 bytes, counting bytes rather than characters", () => {
		const exactly = JSON.stringify({ ...VALID, purposes: [`wifi:${"a".repeat(1)}`] }).padEnd(FLEET_MAX_REQUEST_BYTES, " ");
		expect(() => parseFleetRequest(exactly)).not.toThrow();
		const tooLong = JSON.stringify({ ...VALID, id: `mac:001122334455#${"1".repeat(5000)}` });
		expect(refusal(tooLong).code).toBe("TOO_LARGE");
		// 2049 two-byte characters are 4098 bytes but only ~2050 characters.
		const multibyte = `${JSON.stringify(VALID).slice(0, -1)}, "x": "${"é".repeat(2049)}"}`;
		expect(multibyte.length).toBeLessThan(FLEET_MAX_REQUEST_BYTES);
		expect(refusal(multibyte).code).toBe("TOO_LARGE");
	});

	it("refuses empty input and invalid UTF-8", () => {
		expect(refusal(new Uint8Array(0)).code).toBe("EMPTY");
		expect(refusal(new Uint8Array([0xff, 0xfe, 0xfd])).code).toBe("NOT_UTF8");
	});

	it("refuses non-JSON and non-object JSON", () => {
		expect(refusal("{not json").code).toBe("NOT_JSON");
		expect(refusal("").code).toBe("EMPTY");
		for (const text of ["[]", "[VALID]", "null", "42", '"string"', "true"]) {
			expect(refusal(text.replace("VALID", JSON.stringify(VALID))).code, text).toBe("NOT_OBJECT");
		}
	});
});

describe("schema: exactly four keys, each present once", () => {
	it("unknown keys — named by position, never echoed, with a hint for typos", () => {
		const error = refusal({ ...VALID, getPrivateKey: true });
		expect(error.code).toBe("UNKNOWN_KEY");
		expect(error.message).toContain("unknown key #5");
		expect(error.message).not.toContain("getPrivateKey");
		expect(error.message).toContain("exactly scheme, id, purposes, public_only");
		// near-misses of the real keys get a suggestion (the suggestion is ours, not theirs)
		expect(refusal({ ...VALID, publc_only: true }).message).toContain('did you mean "public_only"?');
		expect(refusal({ ...VALID, Schema: 1 }).message).toContain('did you mean "scheme"?');
		expect(refusal({ ...VALID, mnemonic: "x" }).message).not.toContain("did you mean");
	});

	it("missing keys", () => {
		for (const key of ["scheme", "id", "purposes", "public_only"]) {
			const rest: Record<string, unknown> = { ...VALID };
			delete rest[key];
			const error = refusal(rest);
			expect(error.code, key).toBe("MISSING_KEY");
			expect(error.message, key).toContain(key);
		}
	});

	it("duplicate keys (JSON.parse would silently keep the last one)", () => {
		const text = `${JSON.stringify(VALID).slice(0, -1)}, "public_only": false }`;
		expect(refusal(text).code).toBe("DUPLICATE_KEY");
		expect(refusal(JSON.stringify(VALID).replace('"public_only":false', '"public_only":true,"public_only":false')).code).toBe(
			"DUPLICATE_KEY",
		);
	});

	it("a key written with a JSON escape is refused — an escaped spelling could hide a duplicate from the count", () => {
		const cases = {
			// "\u0069d" IS "id" to JSON.parse: with a plain "id" as well it kept the last one.
			"escaped id, then plain id": '{"\\u0069d":"mac:001122334455","id":"mac:001122334455","scheme":"conwrt-bip85-v1","purposes":["root_pw"],"public_only":false}',
			"plain id, then escaped id": '{"id":"mac:001122334455","\\u0069d":"mac:001122334455","scheme":"conwrt-bip85-v1","purposes":["root_pw"],"public_only":false}',
			"escaped public_only twice": JSON.stringify(VALID).replace(
				'"public_only":false',
				'"public_only":true,"public\\u005fonly":false',
			),
			// alone, it would have been a perfectly valid request
			"escaped scheme alone": JSON.stringify(VALID).replace('"scheme"', '"\\u0073cheme"'),
			"an escaped unknown key": `${JSON.stringify(VALID).slice(0, -1)}, "\\u0078": 1}`,
			"an escaped quote inside a key": `${JSON.stringify(VALID).slice(0, -1)}, "a\\"b": 1}`,
		};
		for (const [name, text] of Object.entries(cases)) {
			const error = refusal(text);
			expect(error.code, name).toBe("ESCAPED_KEY");
			// the refusal names the rule, never the request
			expect(error.message, name).not.toContain("u0069");
			expect(error.message, name).not.toContain("001122334455");
		}
		// … and JSON.parse alone accepts every one of them.
		for (const text of Object.values(cases)) expect(() => JSON.parse(text), text).not.toThrow();
	});

	it("an escape in a VALUE is not a key: the key count is about keys", () => {
		// an unknown key whose value holds an escaped quote followed by what looks like `": `
		const note = `${JSON.stringify(VALID).slice(0, -1)}, "note": "a \\" (not a key) x: 1"}`;
		expect(refusal(note).code).toBe("UNKNOWN_KEY");
		// a value that decodes to what looks like a key token never counts as a second "id"
		const hidden = `${JSON.stringify(VALID).slice(0, -1)}, "note": "\\"id\\":1"}`;
		expect(refusal(hidden).code).toBe("UNKNOWN_KEY");
		// a purpose string containing a key-looking token fails the purpose grammar, nothing else
		expect(refusal(JSON.stringify({ ...VALID, purposes: ['"id":1'] })).code).toBe("BAD_PURPOSES");
	});

	it.each(["bip85-v1", "conwrt-bip85-v2", "conwrt-bip85-v1 ", "", null, 1, {}, []])("foreign scheme %j", (scheme) => {
		expect(refusal({ ...VALID, scheme }).code).toBe("UNKNOWN_SCHEME");
	});
});

describe("fields", () => {
	it("id: the identifier grammar, including the reserved serial/uuid forms", () => {
		for (const id of ["", "001122334455", "mac:00112233445G", "mac:001122334455#0", "serial:1", "uuid:x", 1, null, ["mac:001122334455"]]) {
			const error = refusal({ ...VALID, id });
			expect(error.code, String(id)).toBe("BAD_ID");
			expect(error.message).toContain("mac:");
			expect(error.message).toContain("serial and uuid identifiers are reserved");
		}
	});

	it("purposes: non-empty array of purpose strings, no duplicates", () => {
		for (const purposes of [[], "root_pw", {}, null, [1], [null], ["root_pw", "bogus"], ["wifi:"], ["ROOT_PW"]]) {
			expect(refusal({ ...VALID, purposes }).code, JSON.stringify(purposes)).toBe("BAD_PURPOSES");
		}
		const tooMany = Array.from({ length: FLEET_MAX_PURPOSES + 1 }, (_, i) => `wifi:n${i}`);
		expect(refusal({ ...VALID, purposes: tooMany }).code).toBe("BAD_PURPOSES");
		const dup = refusal({ ...VALID, purposes: ["wg", "wg"] });
		expect(dup.code).toBe("DUPLICATE_PURPOSE");
		expect(dup.message).toContain("wg");
		// the error names the position, never the value
		const bad = refusal({ ...VALID, purposes: ["wg", "hunter2"] });
		expect(bad.message).toContain("purposes[1]");
		expect(bad.message).not.toContain("hunter2");
	});

	it("public_only must be an explicit boolean — no default to secrets", () => {
		for (const publicOnly of [0, 1, "false", "true", null, [], {}]) {
			expect(refusal({ ...VALID, public_only: publicOnly }).code, JSON.stringify(publicOnly)).toBe("BAD_PUBLIC_ONLY");
		}
	});
});

describe("error messages never echo request values", () => {
	it("a secret-looking value in any field is not reflected", () => {
		// A made-up canary that must never come back to the caller.
		const canary = ["zM4nG7qX", "CANARY-VALUE", "9f2b"].join(" ");
		const withCanaryKey: Record<string, unknown> = { ...VALID };
		withCanaryKey[canary] = canary;
		const errors = [
			refusal({ ...VALID, id: canary }),
			refusal({ ...VALID, purposes: [canary] }),
			refusal({ ...VALID, public_only: canary }),
			refusal({ ...VALID, scheme: canary }),
			refusal(withCanaryKey),
		];
		for (const error of errors) {
			expect(error.message).not.toContain(canary);
			expect(error.message).not.toContain("CANARY-VALUE");
			expect(error.message).not.toContain("\n");
		}
	});
});
