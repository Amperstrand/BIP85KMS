/**
 * Public API of fleet mode (`conwrt-bip85-v1`).
 *
 * scheme.ts, purposes.ts, request.ts, derive.ts, check.ts, mnemonic.ts and
 * source.ts hold no secret and import no Node module: they run wherever a
 * seed source lives. The pieces that touch files or stdio (the seed-file
 * source, `fleet serve`) live in ./node/ and are Node only.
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
export type { AdaptedKey, FleetPurposeName, PurposeDefinition } from "./purposes";
export { parseFleetRequest, serializeFleetRequest } from "./request";
export type { FleetRequest } from "./request";
export { deriveFleet, serializeFleetResponse } from "./derive";
export type { DeriveOptions, FleetDerivation, FleetDerivationWithTrace, FleetResponse, FleetTraceEntry, FleetValue } from "./derive";
export { FLEET_SEED_WORD_COUNTS, fleetMasterFromSeedText, isPublishedTestMnemonic, PUBLISHED_TEST_MNEMONICS } from "./mnemonic";
export { isKeySource, MasterKeySource } from "./source";
export type { KeySource } from "./source";
export { checkedRoot, EXPECTED_ROOT_PATTERN, masterFingerprint, normalizeRoot, ROOT_PATTERN } from "./root";
export {
	checkFleetIds,
	defaultCheckPurposes,
	purposeFamilyLabel,
	uncheckedFamilies,
	validateCheckPurposes,
	validateFleetIdRecord,
} from "./check";
export type { FleetCheckResult, FleetCollision, FleetIdRecord, FleetRegistryEntry } from "./check";
