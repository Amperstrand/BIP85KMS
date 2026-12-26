/**
 * The conwrt fleet scheme `conwrt-bip85-v1`.
 *
 * THE IDEA — stateless derivation, no database of keys anywhere:
 *
 *     purpose + identifier  ──(index rule, unkeyed)──►  index  ──►  path  ──►  key
 *
 * The KMS holds ONE thing (the BIP-39 mnemonic) and stores nothing that it
 * derives: any key is recomputed from its purpose and identifier on demand.
 *
 * What is a STANDARD and what is this project's CONVENTION:
 *
 *   STANDARD   BIP-85 entropy at m/83696968'/{app}'/…            src/bip85/
 *   STANDARD   BIP-39 mnemonic -> BIP-32 master key               src/master.ts
 *   STANDARD   NIP-06 for Nostr keys                              src/keys/nip06.ts
 *   CONVENTION which BIP-85 application a purpose uses, how many
 *              bytes it takes and how they become a key type    src/fleet/purposes.ts
 *   CONVENTION identifier -> index (the rule below), the
 *              identifier grammar, the request/response schema  this file
 *
 * The index rule needs NO secret: anyone can compute the index of a
 * (purpose, identifier) pair, so consumers plan and check paths without ever
 * talking to the KMS. Only the step index -> key needs the mnemonic.
 */

import { sha256 } from "@noble/hashes/sha256";
import { concatBytes, utf8ToBytes } from "@noble/hashes/utils";

export const FLEET_SCHEME = "conwrt-bip85-v1";

/** Domain-separation prefix of the index rule. Changing it moves every key. */
export const FLEET_INDEX_DOMAIN = "conwrt-bip85/index/v1";

/** A request is one small JSON object; anything larger is refused unread. */
export const FLEET_MAX_REQUEST_BYTES = 4096;

/** Upper bound on purposes per request, to bound derivation work. */
export const FLEET_MAX_PURPOSES = 32;

/** Hardened index space per purpose: 2^31 values. */
export const FLEET_INDEX_SPACE = 2 ** 31;

/**
 * Identifier grammar: `mac:<12 lowercase hex digits>`, optionally with the
 * collision suffix `#<n>` (n >= 1, no leading zeros) exactly as a registry
 * records it. Serial and UUID identifiers are reserved for a later schema
 * version and are refused with a clear message.
 */
export const FLEET_ID_PATTERN = /^mac:[0-9a-f]{12}(?:#[1-9][0-9]*)?$/;

/** Wi-Fi network name inside the `wifi:<net>` purpose. */
export const FLEET_WIFI_NAME_PATTERN = /^[a-z0-9_-]{1,16}$/;

/** Wi-Fi purpose grammar: `wifi:<net>`. */
export const FLEET_WIFI_PURPOSE_PATTERN = /^wifi:([a-z0-9_-]{1,16})$/;

/** Purposes that need no parameter. */
export const FLEET_FIXED_PURPOSES = [
	"root_pw",
	"ssh_hostkey",
	"wg",
	"wg_psk",
	"nostr",
	"provision_key",
	"age",
] as const;

/** Purpose grammar: a fixed purpose, or `wifi:<net>`. */
export const FLEET_PURPOSE_PATTERN = new RegExp(
	`^(?:${[...FLEET_FIXED_PURPOSES, FLEET_WIFI_PURPOSE_PATTERN.source].join("|")})$`,
);

export type FleetErrorCode =
	| "BAD_PURPOSE"
	| "BAD_ID"
	| "EMPTY_REGISTRY"
	| "TOO_LARGE"
	| "EMPTY"
	| "NOT_UTF8"
	| "NOT_JSON"
	| "NOT_OBJECT"
	| "UNKNOWN_KEY"
	| "MISSING_KEY"
	| "DUPLICATE_KEY"
	| "ESCAPED_KEY"
	| "UNKNOWN_SCHEME"
	| "BAD_PURPOSES"
	| "DUPLICATE_PURPOSE"
	| "BAD_PUBLIC_ONLY"
	| "BAD_SEED"
	| "BAD_SOURCE"
	| "BAD_ROOT"
	| "ROOT_MISMATCH"
	| "INSECURE_SEED_FILE"
	| "SEED_FILE_UNREADABLE";

/** Errors of the fleet layer. `code` is stable and log-safe; see also request.ts. */
export class FleetError extends Error {
	readonly code: FleetErrorCode;
	constructor(code: FleetErrorCode, message: string) {
		super(message);
		this.name = "FleetError";
		this.code = code;
	}
}

export function isFleetId(id: unknown): id is string {
	return typeof id === "string" && FLEET_ID_PATTERN.test(id);
}

export function isFleetPurpose(purpose: unknown): purpose is string {
	return typeof purpose === "string" && FLEET_PURPOSE_PATTERN.test(purpose);
}

/** The identifier without its collision suffix, and the suffix if present. */
export function splitFleetId(id: string): { base: string; bump: number | null } {
	if (!isFleetId(id)) {
		throw new FleetError("BAD_ID", "not a valid fleet identifier");
	}
	const hash = id.indexOf("#");
	return hash === -1
		? { base: id, bump: null }
		: { base: id.slice(0, hash), bump: Number(id.slice(hash + 1)) };
}

/** The purpose family: `wifi` for every `wifi:<net>`, else the purpose itself. */
export function purposeFamily(purpose: string): string {
	return purpose.startsWith("wifi:") ? "wifi" : purpose;
}

/**
 * The index rule (CONVENTION, unkeyed):
 *
 *   idx = BE32(SHA-256("conwrt-bip85/index/v1" || purpose || 0x00 || id))[0..4] & 0x7FFFFFFF
 *
 * `purpose` and `id` are the exact strings from the grammar (the id INCLUDING
 * any `#n` suffix). The result is in [0, 2^31), the range of a hardened
 * BIP-32 index — which is also the range of a NIP-06 account index.
 *
 * Collision arithmetic. Idx is uniform over 2^31 values, so for n identifiers
 * under one purpose the probability that any two share an index is about
 *   n(n-1) / 2^32   (exact values, computed with collisionProbability below)
 *      n = 10: 2.1e-8    n = 100: 2.3e-6    n = 1000: 2.3e-4    n = 10000: 2.3e-2
 * Purposes that share a BIP-85 path shape (everything on HEX, 32 bytes) draw
 * from the SAME space, so count n * (number of such purposes in use). A
 * collision means two entries derive the same bytes: resolve it by moving the
 * newer identifier to `id#1` (then `#2`, ...) — see check.ts.
 *
 * THE RULE IS UNKEYED, SO A COLLISION CAN ALSO BE FORCED. Anyone can compute
 * the index of any (purpose, identifier) pair, so an adversary who can get an
 * identifier of their choosing into the registry can search for one that
 * lands on a target device's index (seconds on one core) and thereby share
 * that device's secret. The accidental odds above say nothing about that
 * case. `fleet check` (check.ts) is the ONLY defence: it must be run over the
 * COMPLETE registry — every identifier and every purpose family — before any
 * identifier is registered or provisioned, and it fails closed (exit 1) on a
 * collision, on an empty registry and whenever a purpose family went
 * unchecked.
 */
export function fleetIndex(purpose: string, id: string): number {
	if (!isFleetPurpose(purpose)) {
		throw new FleetError("BAD_PURPOSE", "not a recognised purpose");
	}
	if (!isFleetId(id)) {
		throw new FleetError("BAD_ID", "not a valid fleet identifier");
	}
	const digest = sha256(
		concatBytes(utf8ToBytes(`${FLEET_INDEX_DOMAIN}${purpose}`), Uint8Array.of(0x00), utf8ToBytes(id)),
	);
	const be32 = ((digest[0] << 24) | (digest[1] << 16) | (digest[2] << 8) | digest[3]) >>> 0;
	return be32 & 0x7fffffff;
}

/**
 * Exact birthday bound used in the README and by `fleet check` output:
 * P(>= 1 collision) = 1 - exp(-k(k-1) / (2 * 2^31)) for k entries.
 */
export function collisionProbability(entries: number): number {
	if (!Number.isFinite(entries) || entries < 0) {
		throw new Error("entries must be a non-negative finite number");
	}
	return 1 - Math.exp((-entries * (entries - 1)) / (2 * FLEET_INDEX_SPACE));
}
