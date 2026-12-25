/**
 * Public API of fleet mode (`conwrt-bip85-v1`) — runtime-agnostic part.
 *
 * Everything here runs in Node, in a Cloudflare Worker and in the browser.
 * The pieces that touch files or stdio live in ./node/ (Node only).
 */

export {
	collisionProbability,
	FLEET_FIXED_PURPOSES,
	FLEET_ID_PATTERN,
	FLEET_INDEX_DOMAIN,
	FLEET_INDEX_SPACE,
	FLEET_MAX_PURPOSES,
	FLEET_MAX_REQUEST_BYTES,
	FLEET_PURPOSE_PATTERN,
	FLEET_SCHEME,
	FLEET_WIFI_NAME_PATTERN,
	FleetError,
	fleetIndex,
	isFleetId,
	isFleetPurpose,
	purposeFamily,
	splitFleetId,
} from "./scheme";
export type { FleetErrorCode } from "./scheme";
export { FLEET_PURPOSES, purposeDefinition } from "./purposes";
export type { DerivedPurpose, FleetPurposeName, PurposeDefinition } from "./purposes";
export { parseFleetRequest, serializeFleetRequest } from "./request";
export type { FleetRequest } from "./request";
export { deriveFleet, serializeFleetResponse } from "./derive";
export type { FleetDerivation, FleetResponse, FleetTraceEntry, FleetValue } from "./derive";
export { fleetMasterFromMnemonicText, FLEET_SEED_WORDS, isPublishedTestMnemonic } from "./mnemonic";
export {
	checkFleetIds,
	defaultCheckPurposes,
	validateCheckPurposes,
	validateFleetIdRecord,
} from "./check";
export type { FleetCheckResult, FleetCollision, FleetIdRecord, FleetRegistryEntry } from "./check";
