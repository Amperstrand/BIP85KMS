/**
 * Stateless derivation of a validated request.
 *
 *   purpose + identifier ──► index ──► path ──► key
 *
 * Nothing is stored: the same (mnemonic, request) always yields the same
 * response, and the response is the only place a derived value ever exists.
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

import { HDKey } from "@scure/bip32";
import { FLEET_SCHEME, fleetIndex } from "./scheme";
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
	readonly entropyHex: string | null;
}

export interface FleetDerivation {
	readonly response: FleetResponse;
	readonly trace: Readonly<Record<string, FleetTraceEntry>>;
}

export function deriveFleet(master: HDKey, request: FleetRequest): FleetDerivation {
	const values: Record<string, FleetValue> = {};
	const trace: Record<string, FleetTraceEntry> = {};

	for (const purpose of request.purposes) {
		const definition = purposeDefinition(purpose);
		const index = fleetIndex(purpose, request.id);
		const derived = definition.derive(master, index);
		// `public` is always present (null when the purpose has no public half),
		// so consumers read one stable shape in both modes; `value` exists only
		// when secrets were asked for.
		const entry: FleetValue = request.publicOnly
			? { app: derived.app, path: derived.path, public: derived.public }
			: { app: derived.app, path: derived.path, value: derived.value, public: derived.public };
		values[purpose] = entry;
		trace[purpose] = { index, path: derived.path, app: derived.app, entropyHex: derived.entropyHex };
	}

	return { response: { scheme: FLEET_SCHEME, values }, trace };
}

/** Compact single-line JSON for stdout / HTTP bodies. */
export function serializeFleetResponse(response: FleetResponse): string {
	return JSON.stringify(response);
}
