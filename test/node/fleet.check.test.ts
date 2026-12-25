/**
 * `fleet check`: the consumer-side collision test over identifiers only.
 *
 * The planted duplicates below were found by brute force over the index rule
 * (see the comment on each); each test first re-verifies the collision is
 * real, so a change in the index rule cannot leave these tests silently
 * testing nothing.
 */
import { describe, expect, it } from "vitest";
import {
	checkFleetIds,
	defaultCheckPurposes,
	FleetError,
	fleetIndex,
	validateCheckPurposes,
	validateFleetIdRecord,
} from "../../src/fleet";

const A = "mac:020000000001";
const B = "mac:020000000002";
const C = "mac:020000000003";
const ALL = defaultCheckPurposes(["fleet"]);

const records = (...list: unknown[]) => list.map((record, i) => validateFleetIdRecord(record, i + 1));

describe("registry records", () => {
	it("accepts plain identifiers, a recorded idx_bump, and the suffix form", () => {
		expect(validateFleetIdRecord({ id: A }, 1)).toEqual({ line: 1, recordedId: A, idxBump: null, id: A });
		expect(validateFleetIdRecord({ id: A, idx_bump: 1 }, 2)).toEqual({
			line: 2,
			recordedId: A,
			idxBump: 1,
			id: `${A}#1`,
		});
		expect(validateFleetIdRecord({ id: A, idx_bump: 0 }, 3)).toEqual({ line: 3, recordedId: A, idxBump: null, id: A });
		expect(validateFleetIdRecord({ id: `${A}#2` }, 4)).toEqual({ line: 4, recordedId: `${A}#2`, idxBump: null, id: `${A}#2` });
		// other registry fields are ignored
		expect(validateFleetIdRecord({ id: A, model: "example", ip: "192.0.2.1" }, 5).id).toBe(A);
	});

	it.each([
		[{}, "id"],
		[{ id: 5 }, "id"],
		[{ id: "mac:00112233445G" }, "id must be"],
		[{ id: A, idx_bump: -1 }, "idx_bump"],
		[{ id: A, idx_bump: 1.5 }, "idx_bump"],
		[{ id: A, idx_bump: "1" }, "idx_bump"],
		[{ id: `${A}#1`, idx_bump: 1 }, "not both"],
		[{ id: `${A}#3`, idx_bump: 2 }, "not both"],
		[["mac:020000000001"], "JSON object"],
		[null, "JSON object"],
	])("refuses %j (%s)", (record, fragment) => {
		expect(() => validateFleetIdRecord(record, 7)).toThrow(FleetError);
		expect(() => validateFleetIdRecord(record, 7)).toThrow(new RegExp(fragment));
		expect(() => validateFleetIdRecord(record, 7)).toThrow(/line 7/);
	});
});

describe("fleet check — a clean registry passes", () => {
	it("two identifiers, no collisions; wifi purposes are only checked when named", () => {
		const result = checkFleetIds(records({ id: A }, { id: B }), ALL);
		expect(result.ok).toBe(true);
		expect(result.identifiers).toBe(2);
		expect(result.entries).toBe(2 * ALL.length);
		expect(result.collisions).toEqual([]);
		expect(result.sharedSpaces).toEqual(["m/83696968'/128169'/32'/{idx}'"]);
		// The HEX family (wifi, provision_key, wg, wg_psk, ssh_hostkey, age) is the widest shared space: 2 identifiers x 6 purposes.
		const k = 2 * 6;
		expect(result.collisionProbability).toBeCloseTo(1 - Math.exp((-(k * (k - 1))) / 2 ** 32), 12);
	});

	it("a recorded idx_bump removes a planted collision", () => {
		const X = "mac:00000001105e";
		const Y = "mac:00000001c2b0";
		expect(fleetIndex("root_pw", X)).toBe(fleetIndex("root_pw", Y)); // the planted collision is real
		const dirty = checkFleetIds(records({ id: X }, { id: Y }), defaultCheckPurposes());
		expect(dirty.ok).toBe(false);
		const fixed = checkFleetIds(records({ id: X }, { id: Y, idx_bump: 1 }), defaultCheckPurposes());
		expect(fixed.ok).toBe(true);
		const fixedSuffixForm = checkFleetIds(records({ id: X }, { id: `${Y}#1` }), defaultCheckPurposes());
		expect(fixedSuffixForm.ok).toBe(true);
	});
});

describe("fleet check — fails closed on a planted duplicate", () => {
	it("same purpose: two identifiers share one root_pw index (found by brute force over mac:0000000000xx)", () => {
		const X = "mac:00000001105e";
		const Y = "mac:00000001c2b0";
		expect(fleetIndex("root_pw", X)).toBe(528090723);
		expect(fleetIndex("root_pw", Y)).toBe(528090723);
		const result = checkFleetIds(records({ id: X }, { id: Y }), defaultCheckPurposes());
		expect(result.ok).toBe(false);
		const collision = result.collisions.find((c) => c.older.purpose === "root_pw" && c.newer.purpose === "root_pw");
		expect(collision).toMatchObject({
			path: "m/83696968'/707764'/20'/528090723'",
			index: 528090723,
			samePurpose: true,
			older: { line: 1, id: X, purpose: "root_pw" },
			newer: { line: 2, id: Y, purpose: "root_pw" },
			suggestion: { id: Y, idxBump: 1 },
		});
	});

	it("the suggestion is the FIRST free suffix and really resolves the collision", () => {
		const X = "mac:00000001105e";
		const Y = "mac:00000001c2b0";
		const result = checkFleetIds(records({ id: X }, { id: Y }), defaultCheckPurposes());
		const { suggestion } = result.collisions[0];
		expect(suggestion).not.toBeNull();
		const resolved = checkFleetIds(records({ id: X }, { id: Y, idx_bump: suggestion!.idxBump }), defaultCheckPurposes());
		expect(resolved.ok).toBe(true);
		// a smaller suffix (none) is not free: that is the collision itself
		expect(suggestion!.idxBump).toBe(1);
	});

	it("the suggestion skips suffixes other registry entries already use", () => {
		const X = "mac:00000001105e";
		const Y = "mac:00000001c2b0";
		// Y#1 is taken by a third entry, so the fix for Y must avoid both X and
		// the registered Y#1 — its first free suffix is #2.
		const entries = records({ id: X }, { id: Y }, { id: Y, idx_bump: 1 });
		const result = checkFleetIds(entries, defaultCheckPurposes());
		expect(result.collisions).toHaveLength(1);
		expect(result.collisions[0]).toMatchObject({ newer: { line: 2, id: Y }, suggestion: { id: Y, idxBump: 2 } });
		expect(checkFleetIds(records({ id: X }, { id: Y, idx_bump: 2 }, { id: Y, idx_bump: 1 }), defaultCheckPurposes()).ok).toBe(true);
	});

	it("cross-purpose inside the shared HEX space: wifi:fleet of one identifier equals wg of another", () => {
		const W = "mac:00000001249a";
		const G = "mac:000000000e71";
		// The index both land on (an unkeyed hash value, not anything personal).
		const shared = 93_023_779;
		expect(fleetIndex("wifi:fleet", W)).toBe(shared);
		expect(fleetIndex("wg", G)).toBe(shared);
		const purposes = defaultCheckPurposes(["fleet"]);
		const result = checkFleetIds(records({ id: W }, { id: G }), purposes);
		expect(result.ok).toBe(false);
		expect(result.collisions).toHaveLength(1);
		expect(result.collisions[0]).toMatchObject({
			path: `m/83696968'/128169'/32'/${shared}'`,
			samePurpose: false,
			older: { line: 1, id: W, purpose: "wifi:fleet" },
			newer: { line: 2, id: G, purpose: "wg" },
			suggestion: { id: G, idxBump: 1 },
		});
		// without the wifi purpose named, that pair is not in scope
		expect(checkFleetIds(records({ id: W }, { id: G }), defaultCheckPurposes()).ok).toBe(true);
	});

	it("registry order decides which entry is the newer one to move", () => {
		const X = "mac:00000001105e";
		const Y = "mac:00000001c2b0";
		const reversed = checkFleetIds(records({ id: Y }, { id: X }), defaultCheckPurposes());
		expect(reversed.collisions[0]).toMatchObject({ older: { line: 1, id: Y }, newer: { line: 2, id: X }, suggestion: { id: X, idxBump: 1 } });
	});

	it("the same identifier listed twice is a registry error", () => {
		expect(() => checkFleetIds(records({ id: A }, { id: B }, { id: A }), defaultCheckPurposes())).toThrow(/listed twice.*lines 1 and 3/);
	});

	it("the same identifier with and without its suffix are two different identifiers", () => {
		const result = checkFleetIds(records({ id: A }, { id: `${A}#1` }), ALL);
		expect(result.identifiers).toBe(2);
	});
});

describe("purpose scope", () => {
	it("defaults to the fixed purposes; wifi purposes need their network names", () => {
		expect(defaultCheckPurposes()).toEqual(["root_pw", "ssh_hostkey", "wg", "wg_psk", "nostr", "provision_key", "age"]);
		expect(defaultCheckPurposes(["fleet", "guest"])).toEqual([
			...defaultCheckPurposes(),
			"wifi:fleet",
			"wifi:guest",
		]);
	});

	it("refuses an empty or invalid purpose set", () => {
		expect(() => validateCheckPurposes([])).toThrow(/no purposes/);
		expect(() => validateCheckPurposes(["wifi:Fleet"])).toThrow(/recognised purpose/);
		expect(() => checkFleetIds(records({ id: C }), [])).toThrow(FleetError);
	});
});
