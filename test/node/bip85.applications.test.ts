/**
 * The BIP-85 application table as verified against the spec (v2.1.1), and the
 * refusal of everything the spec does not define.
 */
import { describe, expect, it } from "vitest";
import { HDKey } from "@scure/bip32";
import { deriveBip85Application, masterFromMnemonic } from "../../src/bip85";
import {
	BIP85_APPLICATIONS,
	BIP85_MAX_INDEX,
	BIP85_PURPOSE,
	Bip85Error,
	hardenedPathString,
	isRegisteredBip85Application,
	parseBip85Path,
	resolveBip85Path,
} from "../../src/bip85/applications";
import { bip85Entropy, bip85SpecTestEntropy } from "../../src/bip85/entropy";
import bip85Vectors from "../vectors/bip-0085-test-vectors.json";
import { TEST_MNEMONIC_12 } from "./helpers";

const master = masterFromMnemonic(TEST_MNEMONIC_12);

function errorOf(fn: () => unknown): Bip85Error {
	try {
		fn();
	} catch (error) {
		return error as Bip85Error;
	}
	throw new Error("expected a throw");
}

const REGISTERED = [39, 2, 32, 128169, 707764, 707785, 828365, 89101, 128002];

describe("BIP-85 application table (transcribed from the spec, v2.1.1)", () => {
	it("registers exactly the application numbers the spec registers, with their path formats", () => {
		expect(BIP85_APPLICATIONS.map((a) => [a.number, a.pathFormat, a.implemented])).toEqual([
			[39, "m/83696968'/39'/{language}'/{words}'/{index}'", true],
			[2, "m/83696968'/2'/{index}'", true],
			[32, "m/83696968'/32'/{index}'", true],
			[128169, "m/83696968'/128169'/{num_bytes}'/{index}'", true],
			[707764, "m/83696968'/707764'/{pwd_len}'/{index}'", true],
			[707785, "m/83696968'/707785'/{pwd_len}'/{index}'", true],
			[828365, "m/83696968'/828365'/{key_bits}'/{key_index}'[/{sub_key}']", false],
			[89101, "m/83696968'/89101'/{sides}'/{rolls}'/{index}'", true],
			[128002, "m/83696968'/128002'/{identity}'/{account_index}'", true],
		]);
		for (const app of BIP85_APPLICATIONS) {
			expect(isRegisteredBip85Application(app.number)).toBe(true);
			// Every parameter of every application is a hardened segment: at most 2^31 - 1.
			for (const rule of app.params) expect(rule.max).toBeLessThanOrEqual(BIP85_MAX_INDEX);
		}
	});

	// 0 = the spec's own raw test cases (not an application); 128 = ASCII "hd";
	// 67797668 = the retired private "semantic" base of the old implementation;
	// 83696968 = the purpose itself; everything else simply is not in the spec.
	it.each([0, 1, 3, 31, 33, 40, 128, 67780, 128168, 128170, 707763, 707786, 67797668, 83696968, 0x80000000, -1, 1.5, NaN])(
		"rejects unregistered application number %s with a clear error",
		(number) => {
			expect(isRegisteredBip85Application(number)).toBe(false);
			const error = errorOf(() => deriveBip85Application(master, number, [0]));
			expect(error).toBeInstanceOf(Bip85Error);
			expect(error.code).toBe("UNREGISTERED_APPLICATION");
			expect(error.message).toContain("not registered in the spec");
			expect(error.message).toContain("128169 (HEX)");
		},
	);

	it("names what 0 is, and that the old private numbers are not BIP-85", () => {
		expect(errorOf(() => resolveBip85Path(0, [0])).message).toContain("not an application");
		for (const number of [67797668, 707763, 707786]) {
			const error = errorOf(() => resolveBip85Path(number, [0]));
			expect(error.code).toBe("UNREGISTERED_APPLICATION");
			expect(error.message).toContain("private invention, not BIP-85");
		}
	});

	it("the registry equals the application numbers of the OFFICIAL VECTORS (minus the raw test cases) plus RSA", () => {
		const published = [...new Set(bip85Vectors.vectors.map((v) => v.app))].filter((app) => app !== 0);
		// RSA is registered in the spec but publishes no vectors.
		expect([...BIP85_APPLICATIONS.map((a) => a.number)].sort((x, y) => x - y)).toEqual([...published, 828365].sort((x, y) => x - y));
		// ...and the table lists them in the order the spec does.
		expect(BIP85_APPLICATIONS.map((a) => a.number)).toEqual(REGISTERED);
	});
});

describe("hardened paths only, under m/83696968'", () => {
	it("builds the spec's path for an application and renders every segment hardened", () => {
		expect(resolveBip85Path(128169, [32, 7])).toEqual([BIP85_PURPOSE, 128169, 32, 7]);
		expect(hardenedPathString([BIP85_PURPOSE, 128169, 32, 7])).toBe("m/83696968'/128169'/32'/7'");
		expect(parseBip85Path("m/83696968'/128169'/32'/7'")).toEqual({ app: 128169, params: [32, 7] });
	});

	it("cannot express the two-level path m/83696968'/{index}' — every application needs its parameters", () => {
		for (const app of REGISTERED) {
			const error = errorOf(() => resolveBip85Path(app, []));
			expect(error.code).toBe("BAD_PARAMS");
			expect(error.message).toContain("takes");
		}
		for (const path of ["m/83696968'", "m/83696968'/128169'", "m/83696968'/0'", "m/83696968'/1'"]) {
			expect(() => parseBip85Path(path), path).toThrow(Bip85Error);
		}
		// The legacy path is rejected by the public API in every form.
		expect(errorOf(() => bip85Entropy(master, 0, [0])).code).toBe("UNREGISTERED_APPLICATION");
		expect(errorOf(() => bip85Entropy(master, 1, [0])).code).toBe("UNREGISTERED_APPLICATION");
	});

	it.each([
		"m/83696968'/128169'/32'/0", // last segment not hardened
		"m/83696968/128169'/32'/0'", // purpose not hardened
		"m/83696968'/128169/32'/0'",
		"m/44'/128169'/32'/0'", // foreign purpose
		"m/0'/83696968'/128169'/32'/0'", // purpose not first
		"M/83696968'/128169'/32'/0'",
		"m/83696968'/128169'/32'/0''",
		"m/83696968'/128169'/32'/0/h",
		"m/83696968'/128169'/32'/4294967296'",
		"m/83696968'/0'/0'", // the raw test-case path is not an application path
	])("refuses path %s", (path) => {
		expect(() => parseBip85Path(path)).toThrow(Bip85Error);
	});

	it("wrong parameter counts are refused before any derivation", () => {
		expect(errorOf(() => resolveBip85Path(128169, [32, 0, 0])).code).toBe("BAD_PARAMS");
		expect(errorOf(() => resolveBip85Path(128169, [32])).code).toBe("BAD_PARAMS");
		expect(errorOf(() => resolveBip85Path(2, [0, 0])).code).toBe("BAD_PARAMS");
		expect(errorOf(() => resolveBip85Path(128002, [1])).code).toBe("BAD_PARAMS");
		expect(errorOf(() => resolveBip85Path(39, [0, 12])).code).toBe("BAD_PARAMS");
		expect(errorOf(() => resolveBip85Path(128169, [32, 0.5])).code).toBe("BAD_PARAMS");
		expect(errorOf(() => resolveBip85Path(128169, [32, -1])).code).toBe("BAD_PARAMS");
	});
});

describe("the spec's own raw test cases (m/83696968'/0'/{index}')", () => {
	it("are reachable only through the dedicated function, never as an application", () => {
		const e = bip85SpecTestEntropy(master, 0);
		expect(e.path).toBe("m/83696968'/0'/0'");
		expect(e.entropy).toHaveLength(64);
		expect(errorOf(() => bip85SpecTestEntropy(master, -1)).code).toBe("BAD_PARAMS");
		expect(errorOf(() => bip85SpecTestEntropy(master, 2 ** 31)).code).toBe("BAD_PARAMS");
	});
});

describe("parameter ranges exactly as the spec states them", () => {
	const ok = (app: number, params: number[]) => expect(() => resolveBip85Path(app, params)).not.toThrow();
	const bad = (app: number, params: number[]) => {
		const error = errorOf(() => resolveBip85Path(app, params));
		expect(error.code).toBe("BAD_PARAMS");
		return error;
	};

	it("HEX: 16 <= num_bytes <= 64", () => {
		ok(128169, [16, 0]);
		ok(128169, [64, BIP85_MAX_INDEX]);
		bad(128169, [15, 0]);
		bad(128169, [65, 0]);
	});

	it("PWD BASE64: 20 <= pwd_len <= 86", () => {
		ok(707764, [20, 0]);
		ok(707764, [86, 0]);
		bad(707764, [19, 0]);
		bad(707764, [87, 0]);
	});

	it("PWD BASE85: 10 <= pwd_len <= 80", () => {
		ok(707785, [10, 0]);
		ok(707785, [80, 0]);
		bad(707785, [9, 0]);
		bad(707785, [81, 0]);
	});

	it("BIP39: language 0..9, words in {12,15,18,21,24}", () => {
		for (const language of [0, 9]) for (const words of [12, 15, 18, 21, 24]) ok(39, [language, words, 0]);
		bad(39, [10, 12, 0]);
		bad(39, [0, 13, 0]);
		bad(39, [0, 16, 0]);
	});

	it("DICE: sides >= 2, rolls >= 1, all within a hardened segment", () => {
		ok(89101, [2, 1, 0]);
		ok(89101, [BIP85_MAX_INDEX, BIP85_MAX_INDEX, BIP85_MAX_INDEX]);
		bad(89101, [1, 1, 0]);
		bad(89101, [2, 0, 0]);
		bad(89101, [2, 1, BIP85_MAX_INDEX + 1]);
	});

	it("every index is at most 2^31 - 1", () => {
		expect(errorOf(() => bip85SpecTestEntropy(master, BIP85_MAX_INDEX + 1)).code).toBe("BAD_PARAMS");
		bad(2, [BIP85_MAX_INDEX + 1]);
		bad(32, [BIP85_MAX_INDEX + 1]);
		bad(707764, [20, BIP85_MAX_INDEX + 1]);
	});

	it("Nostr: identity and account_index are at least 1 — 0' is reserved and must be refused", () => {
		ok(128002, [1, 1]);
		for (const params of [[0, 1], [1, 0], [0, 0]]) {
			const error = errorOf(() => resolveBip85Path(128002, params));
			expect(error.code).toBe("RESERVED_INDEX");
			expect(error.message).toContain("reserved");
		}
		bad(128002, [BIP85_MAX_INDEX + 1, 1]);
	});
});

describe("RSA is registered but not implemented — a different error from 'unregistered'", () => {
	it("is a registered application number with its path format", () => {
		expect(isRegisteredBip85Application(828365)).toBe(true);
		expect(resolveBip85Path(828365, [4096, 0])).toEqual([BIP85_PURPOSE, 828365, 4096, 0]);
		// GPG sub keys append one more hardened segment.
		expect(resolveBip85Path(828365, [4096, 0, 2])).toEqual([BIP85_PURPOSE, 828365, 4096, 0, 2]);
		expect(errorOf(() => resolveBip85Path(828365, [4096, 0, 2, 3])).code).toBe("BAD_PARAMS");
	});

	it("derivation says NOT_IMPLEMENTED rather than pretending", () => {
		const error = errorOf(() => deriveBip85Application(master, 828365, [4096, 0]));
		expect(error.code).toBe("NOT_IMPLEMENTED");
		expect(error.message).toContain("RSA");
	});
});

describe("the master key must be private", () => {
	it("refuses to derive from a public-only HD key", () => {
		const publicOnly = HDKey.fromExtendedKey(master.publicExtendedKey);
		expect(publicOnly.privateKey).toBeNull();
		const error = errorOf(() => deriveBip85Application(publicOnly, 128169, [32, 0]));
		expect(error).toBeInstanceOf(Bip85Error);
		expect(error.code).toBe("NO_PRIVATE_KEY");
	});
});
