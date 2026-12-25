/**
 * Stateless derivation of a validated request.
 *
 *   purpose + identifier ──► index ──► path ──► key
 *
 * Nothing is stored: the same (mnemonic, request) always yields the same
 * response, and the response is the only place a derived value ever exists.
 *
 * This function owns no secret. It asks a KeySource (src/fleet/source.ts) for
 * the bytes of each purpose and maps them to a key type — so a signer-backed
 * source can replace the seed file without a change here.
 *
 * Response (scheme `conwrt-bip85-v1`):
 *
 *   {"scheme":"conwrt-bip85-v1",
 *    "values":{"<purpose>":{"app":<n|null>,"path":"m/…","value":"…","public":"…"}}}
 *
 *   app    BIP-85 application number, or null when the purpose follows NIP-06
 *   path   the derivation path (reveals only the index, which is unkeyed)
 *   value  the secret; OMITTED entirely when public_only is true
 *   public the public half, or null when the purpose has none
 */

import type { KeySource } from "./source";
import { BIP85_ENTROPY_BYTES } from "../bip85/entropy";
import { bytesToHex } from "../bip85/encoding";
import { FLEET_SCHEME, FleetError, fleetIndex } from "./scheme";
import { purposeDefinition } from "./purposes";
import type { FleetRequest } from "./request";

export interface FleetValue {
	readonly app: number | null;
	readonly path: string;
	readonly value?: string;
	readonly public?: string | null;
}

export interface FleetResponse {
	readonly scheme: typeof FLEET_SCHEME;
	readonly values: Record<string, FleetValue>;
}

/** Per-purpose derivation facts for tests and goldens (never sent to callers). */
export interface FleetTraceEntry {
	readonly index: number;
	readonly path: string;
	readonly app: number | null;
	/** Hex of the bytes the source handed over (64 bytes of BIP-85 entropy, or the 32-byte NIP-06 key). */
	readonly keyHex: string;
}

export interface FleetDerivation {
	readonly response: FleetResponse;
	readonly trace: Readonly<Record<string, FleetTraceEntry>>;
}

/**
 * The key source is a trust boundary (a later one talks to hardware or a
 * network service), so what it returns is checked before it is used.
 */
function checkedBytes(bytes: unknown, expectedLength: number, purpose: string): Uint8Array {
	if (!(bytes instanceof Uint8Array) || bytes.length !== expectedLength) {
		throw new FleetError(
			"BAD_SOURCE",
			`key source returned ${bytes instanceof Uint8Array ? `${bytes.length} bytes` : typeof bytes} for purpose ${purpose}; expected ${expectedLength}`,
		);
	}
	return bytes;
}

/** Derives every purpose of a VALIDATED request. The caller owns `source` (and closes it). */
export async function deriveFleet(source: KeySource, request: FleetRequest): Promise<FleetDerivation> {
	const values: Record<string, FleetValue> = {};
	const trace: Record<string, FleetTraceEntry> = {};

	for (const purpose of request.purposes) {
		const definition = purposeDefinition(purpose);
		const index = fleetIndex(purpose, request.id);
		const path = definition.path(index);
		const bytes = checkedBytes(
			await definition.material(source, index),
			definition.app === null ? 32 : BIP85_ENTROPY_BYTES,
			purpose,
		);
		const key = definition.adapt(bytes);
		// `public` is always present (null when the purpose has no public half),
		// so consumers read one stable shape in both modes; `value` exists only
		// when secrets were asked for.
		values[purpose] = request.publicOnly
			? { app: definition.app, path, public: key.public }
			: { app: definition.app, path, value: key.value, public: key.public };
		trace[purpose] = { index, path, app: definition.app, keyHex: bytesToHex(bytes) };
	}

	return { response: { scheme: FLEET_SCHEME, values }, trace };
}

/** Compact single-line JSON for stdout. */
export function serializeFleetResponse(response: FleetResponse): string {
	return JSON.stringify(response);
}
