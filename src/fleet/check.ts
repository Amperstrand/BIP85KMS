/**
 * `fleet check` — collision test over IDENTIFIERS ONLY.
 *
 * This is NOT part of derivation. Derivation is stateless and needs nothing
 * but the mnemonic; this check is a consumer-side safety net that reads a
 * registry export (identifiers, no secrets, no seed) and verifies that no two
 * entries would derive the same path. It fails closed: any duplicate is an
 * error, and the fix it suggests is the first free collision suffix for the
 * newer identifier.
 *
 * A collision is two (identifier, purpose) pairs with the same PATH, which
 * means the same bytes:
 *   - the same purpose for two identifiers (they would share that secret), or
 *   - different purposes that share a path shape — the HEX family
 *     (wifi, provision_key, wg, wg_psk, ssh_hostkey, age) all draw from
 *     m/83696968'/128169'/32'/{idx}', so identifier A's Wi-Fi PSK could equal
 *     identifier B's WireGuard key. rarer and less severe, but still one
 *     secret serving two roles, so it is refused too.
 *
 * IT FAILS CLOSED, ALWAYS. The index rule is unkeyed (scheme.ts), so this
 * check is the only defence against a collision — accidental or FORCED by
 * someone who can choose a registry identifier. A run that could not do its
 * job therefore never passes:
 *   - an empty registry throws EMPTY_REGISTRY (nothing was checked);
 *   - a purpose family that is not in `purposes` is reported in
 *     `unchecked` and makes `ok` false (`wifi:<net>` needs its network
 *     names; a fixed purpose left out is unchecked too).
 * `ok` is true only when every family was checked AND no collision was found.
 * And the purpose list must be explicit: the same purpose twice is refused
 * (validateCheckPurposes) — it would pair every identifier with itself.
 */

import { FLEET_FIXED_PURPOSES, FleetError, fleetIndex, isFleetId, isFleetPurpose, purposeFamily, splitFleetId } from "./scheme";
import { FLEET_PURPOSES, purposeDefinition } from "./purposes";

/** One identifier as a registry lists it (`--ids` JSON lines), before validation. */
export type FleetIdRecord = Record<string, unknown>;

/** One identifier after validation, in registry order. */
export interface FleetRegistryEntry {
	/** 1-based line in the registry order. */
	readonly line: number;
	/** The identifier exactly as recorded. */
	readonly recordedId: string;
	readonly idxBump: number | null;
	/** The identifier actually hashed: `id`, or `id#idxBump` when idxBump > 0. */
	readonly id: string;
}

export interface FleetCollision {
	readonly path: string;
	readonly index: number;
	readonly samePurpose: boolean;
	/** The older entry (earlier in registry order). */
	readonly older: { readonly line: number; readonly id: string; readonly purpose: string };
	/** The newer entry — the one to move to a suffix. */
	readonly newer: { readonly line: number; readonly id: string; readonly purpose: string };
	/** First free suffix for the newer identifier, or null if none was found. */
	readonly suggestion: { readonly id: string; readonly idxBump: number } | null;
}

export interface FleetCheckResult {
	/** True ONLY when every purpose family was checked and no collision was found. */
	readonly ok: boolean;
	/** Distinct identifiers checked. */
	readonly identifiers: number;
	/** Purposes checked for each identifier. */
	readonly purposes: readonly string[];
	/** identifiers x purposes. */
	readonly entries: number;
	/**
	 * Purpose families of the scheme that `purposes` did NOT cover (scheme
	 * order), e.g. `["wifi"]` when no network name was given. Whatever the
	 * collision search found, these went unchecked — so `ok` is false.
	 */
	readonly unchecked: readonly string[];
	/** Path shapes that hold more than one purpose. */
	readonly sharedSpaces: readonly string[];
	/** Worst-case probability of at least one collision, given the counts. */
	readonly collisionProbability: number;
	readonly collisions: readonly FleetCollision[];
}

const MAX_SUGGESTION_TRIES = 10_000;

/**
 * Validates one registry record. `idx_bump` is the collision counter as the
 * registry records it (0 or absent = no suffix). An identifier that already
 * carries a `#n` suffix must not also set idx_bump.
 */
export function validateFleetIdRecord(record: unknown, line: number): FleetRegistryEntry {
	if (typeof record !== "object" || record === null || Array.isArray(record)) {
		throw new FleetError("BAD_ID", `ids line ${line}: expected a JSON object`);
	}
	const { id, idx_bump } = record as FleetIdRecord;
	if (typeof id !== "string") {
		throw new FleetError("BAD_ID", `ids line ${line}: missing string field "id"`);
	}
	if (!isFleetId(id)) {
		throw new FleetError(
			"BAD_ID",
			`ids line ${line}: id must be "mac:<12 lowercase hex digits>", optionally followed by "#<n>" (n >= 1)`,
		);
	}
	const base = splitFleetId(id).base;
	let idxBump: number | null = null;
	if (idx_bump !== undefined && idx_bump !== null) {
		const bump = idx_bump;
		if (typeof bump !== "number" || !Number.isInteger(bump) || bump < 0) {
			throw new FleetError("BAD_ID", `ids line ${line}: idx_bump must be a non-negative integer`);
		}
		if (bump > 0 && id !== base) {
			throw new FleetError(
				"BAD_ID",
				`ids line ${line}: id already carries a "#n" suffix; record either the suffix or idx_bump, not both`,
			);
		}
		if (bump > 0) idxBump = bump;
	}
	return { line, recordedId: id, idxBump, id: idxBump ? `${base}#${idxBump}` : id };
}

function pathOf(purpose: string, id: string): string {
	return purposeDefinition(purpose).path(fleetIndex(purpose, id));
}

/** The default purpose set: every fixed purpose. `wifi:<net>` needs the network names. */
export function defaultCheckPurposes(wifiNets: readonly string[] = []): string[] {
	return [...FLEET_FIXED_PURPOSES, ...wifiNets.map((net) => `wifi:${net}`)];
}

/**
 * `purposes` must be recognised purposes, each listed ONCE. A purpose
 * listed twice — a Wi-Fi network named twice on the command line — pairs
 * every identifier WITH ITSELF: a "collision" per identifier, each with a
 * suffix as its "fix", and following that advice would move every key of
 * every device. Refused here, where a library caller meets it too.
 */
export function validateCheckPurposes(purposes: readonly string[]): void {
	if (purposes.length === 0) throw new FleetError("BAD_PURPOSE", "no purposes to check");
	const seen = new Set<string>();
	for (const purpose of purposes) {
		if (!isFleetPurpose(purpose)) throw new FleetError("BAD_PURPOSE", "not a recognised purpose");
		if (seen.has(purpose)) throw new FleetError("BAD_PURPOSE", `purpose ${purpose} is listed twice`);
		seen.add(purpose);
	}
}

/**
 * The purpose families of the scheme that `purposes` does not cover, in
 * scheme order. `wifi` is unchecked unless at least one `wifi:<net>` is
 * listed; a fixed purpose is unchecked unless it is listed by name.
 */
export function uncheckedFamilies(purposes: readonly string[]): string[] {
	const covered = new Set(purposes.map(purposeFamily));
	return FLEET_PURPOSES.filter((definition) => !covered.has(definition.name)).map((definition) => definition.name);
}

/** A purpose family as the purpose grammar spells it: the open family `wifi` is `wifi:<net>`. */
export function purposeFamilyLabel(family: string): string {
	return family === "wifi" ? "wifi:<net>" : family;
}

/**
 * Runs the collision test. `entries` must already be validated and in
 * registry order (the order decides which entry of a pair is "newer").
 *
 * Throws EMPTY_REGISTRY for an empty registry. The result's `ok` is false
 * whenever a collision was found OR a purpose family went unchecked
 * (`unchecked`).
 */
export function checkFleetIds(entries: readonly FleetRegistryEntry[], purposes: readonly string[]): FleetCheckResult {
	validateCheckPurposes(purposes);

	// An empty registry proves nothing. A failed or empty export must never
	// pass the gate that protects every identifier.
	if (entries.length === 0) {
		throw new FleetError("EMPTY_REGISTRY", "the registry export holds no identifiers: nothing was checked");
	}
	const unchecked = uncheckedFamilies(purposes);

	// The same identifier listed twice is a registry error, not a hash collision.
	const byId = new Map<string, number>();
	for (const entry of entries) {
		if (byId.has(entry.id)) {
			throw new FleetError(
				"BAD_ID",
				`identifier ${entry.id} is listed twice (lines ${byId.get(entry.id)} and ${entry.line}); every purpose would collide`,
			);
		}
		byId.set(entry.id, entry.line);
	}

	// path -> entries that derive it
	const byPath = new Map<string, { entry: FleetRegistryEntry; purpose: string }[]>();
	for (const entry of entries) {
		for (const purpose of purposes) {
			const path = pathOf(purpose, entry.id);
			const list = byPath.get(path) ?? [];
			list.push({ entry, purpose });
			byPath.set(path, list);
		}
	}

	const collisions: FleetCollision[] = [];
	const collisionPaths = new Set<string>();
	for (const [path, list] of byPath) {
		if (list.length < 2) continue;
		collisionPaths.add(path);
		for (let i = 0; i < list.length; i++) {
			for (let j = i + 1; j < list.length; j++) {
				const a = list[i];
				const b = list[j];
				const older = a.entry.line <= b.entry.line ? a : b;
				const newer = older === a ? b : a;
				collisions.push({
					path,
					index: fleetIndex(newer.purpose, newer.entry.id),
					samePurpose: older.purpose === newer.purpose,
					older: { line: older.entry.line, id: older.entry.id, purpose: older.purpose },
					newer: { line: newer.entry.line, id: newer.entry.id, purpose: newer.purpose },
					suggestion: firstFreeSuffix(newer.entry, purposes, byPath),
				});
			}
		}
	}
	collisions.sort((x, y) => x.newer.line - y.newer.line || x.older.line - y.older.line);

	// Which purposes share a path shape, and how many entries that space holds.
	const spaceOf = new Map<string, string[]>();
	for (const purpose of purposes) {
		const space = purposeDefinition(purpose).space;
		spaceOf.set(space, [...(spaceOf.get(space) ?? []), purpose]);
	}
	const sharedSpaces = [...spaceOf.entries()]
		.filter(([, members]) => members.length > 1)
		.map(([space]) => space);
	let k = 0;
	for (const members of spaceOf.values()) k = Math.max(k, members.length * entries.length);
	const probability = 1 - Math.exp((-k * (k - 1)) / (2 * 2 ** 31));

	return {
		ok: collisions.length === 0 && unchecked.length === 0,
		identifiers: entries.length,
		purposes,
		entries: entries.length * purposes.length,
		unchecked,
		sharedSpaces,
		collisionProbability: probability,
		collisions,
	};
}

function firstFreeSuffix(
	newer: FleetRegistryEntry,
	purposes: readonly string[],
	byPath: ReadonlyMap<string, unknown[]>,
): { id: string; idxBump: number } | null {
	const base = splitFleetId(newer.id).base;
	for (let bump = 1; bump <= MAX_SUGGESTION_TRIES; bump++) {
		const candidate = `${base}#${bump}`;
		// Free when no registered entry derives any of the candidate's paths. If
		// the candidate equals the newer identifier's own current form, its
		// paths include the colliding one, so that bump is correctly not free.
		const free = purposes.every((purpose) => !byPath.has(pathOf(purpose, candidate)));
		if (free) return { id: base, idxBump: bump };
	}
	return null;
}
