#!/usr/bin/env tsx
/**
 * Generates test/goldens/fleet-conwrt-bip85-v1.json — the golden vectors of
 * the conwrt fleet scheme.
 *
 * EVERY vector here is derived from a mnemonic that is PUBLISHED TEST DATA
 * (the BIP-39 zero-entropy test vectors). Nothing in the golden file is a
 * secret: the point is that anyone can reproduce it, and that a test suite on
 * another stack (the Python reference, a conwrt client) can prove it derives
 * the same values. Never generate goldens from a real fleet seed.
 *
 *   npm run goldens:fleet          (rewrites the file)
 *
 * test/node/fleet.goldens.test.ts re-runs buildFleetGoldens() and asserts the
 * committed file is byte-identical, so the file cannot drift from the code.
 */
import { writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { HDKey, masterFromMnemonic } from "../src/bip85";
import { deriveFleet } from "../src/fleet/derive";
import { fleetMasterFromMnemonicText, FLEET_SEED_WORDS } from "../src/fleet/mnemonic";
import { parseFleetRequest } from "../src/fleet/request";
import { FLEET_SCHEME } from "../src/fleet/scheme";

/** BIP-39 / BIP-84 / BIP-86 test vector 1: 12 words, 128 bits of zero entropy. */
export const TEST_MNEMONIC_12 = Array(11).fill("abandon").concat("about").join(" ");
/** BIP-39 24-word test vector: 256 bits of zero entropy. */
export const TEST_MNEMONIC_24 = Array(FLEET_SEED_WORDS - 1).fill("abandon").concat("art").join(" ");

/** Every purpose the scheme defines, in a fixed order. */
export const ALL_PURPOSES = [
	"root_pw",
	"wifi:fleet",
	"wg",
	"wg_psk",
	"provision_key",
	"ssh_hostkey",
	"nostr",
	"age",
] as const;

/** Two identifiers of the locally-administered `02:00:00` block (never a real unit). */
export const DEVICE_A = "mac:020000000001";
export const DEVICE_B = "mac:020000000002";

interface GoldenRequest {
	scheme: typeof FLEET_SCHEME;
	id: string;
	purposes: string[];
	public_only: boolean;
}

const REQUESTS: { name: string; request: GoldenRequest }[] = [
	{ name: "device-a-all-purposes", request: { scheme: FLEET_SCHEME, id: DEVICE_A, purposes: [...ALL_PURPOSES], public_only: false } },
	{ name: "device-a-public-only", request: { scheme: FLEET_SCHEME, id: DEVICE_A, purposes: [...ALL_PURPOSES], public_only: true } },
	{ name: "device-b-all-purposes", request: { scheme: FLEET_SCHEME, id: DEVICE_B, purposes: [...ALL_PURPOSES], public_only: false } },
	{
		name: "device-a-collision-suffix-1",
		request: { scheme: FLEET_SCHEME, id: `${DEVICE_A}#1`, purposes: ["root_pw", "wifi:guest", "nostr"], public_only: false },
	},
];

export function buildFleetGoldens(): { json: string; count: number } {
	const seeds = {
		"bip39-test-12": {
			mnemonic: TEST_MNEMONIC_12,
			note: "The published 12-word BIP-39 test vector (`abandon … about`, 128 bits of zero entropy). 12 words do not satisfy the 24-word fleet seed policy, so these vectors are reproducible through the library only (deriveFleet on the master key), not through `fleet derive --seed-file`.",
		},
		"bip39-test-24": {
			mnemonic: TEST_MNEMONIC_24,
			note: "The published 24-word BIP-39 test vector (`abandon … art`, 256 bits of zero entropy). It satisfies the 24-word fleet seed policy, so these vectors are reproducible end to end: `bip85kms fleet derive --seed-file <0400 file holding it> --request …` and `fleet serve`.",
		},
	} as const;

	const vectors = [];
	for (const [seed, { mnemonic }] of Object.entries(seeds)) {
		// The 24-word seed goes through the policy loader, exactly as the CLI does.
		const master: HDKey = seed === "bip39-test-24" ? fleetMasterFromMnemonicText(mnemonic) : masterFromMnemonic(mnemonic);
		for (const { name, request } of REQUESTS) {
			const requestJson = JSON.stringify(request);
			const { response, trace } = deriveFleet(master, parseFleetRequest(requestJson));
			vectors.push({ name, seed, request: JSON.parse(requestJson), trace, response });
		}
	}

	const goldens = {
		_notice: {
			purpose:
				"Golden vectors of the conwrt fleet scheme, for regression tests and for other stacks (the Python reference, a conwrt client) to prove they derive identical values.",
			scheme: FLEET_SCHEME,
			not_a_secret:
				"Every value here is derived from a mnemonic that is PUBLISHED BIP-39 TEST DATA. Anyone can compute these. Never use these mnemonics, or any value in this file, on a real device.",
			generated_by: "scripts/generate-fleet-goldens.ts (npm run goldens:fleet) — do not edit by hand.",
			request: "The request as sent on stdin / to derive (JSON.stringify of this object is the exact request text).",
			trace: "Per purpose: the unkeyed index, the path, the BIP-85 application number (null for NIP-06) and the hex of the bytes fed to the key adapter (null for NIP-06).",
			response: "The exact response object; JSON.stringify of it is the exact stdout line.",
		},
		scheme: FLEET_SCHEME,
		seeds,
		vectors,
	};
	return { json: `${JSON.stringify(goldens, null, "\t")}\n`, count: vectors.length };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
	const target = new URL("../test/goldens/fleet-conwrt-bip85-v1.json", import.meta.url);
	const { json, count } = buildFleetGoldens();
	writeFileSync(target, json);
	console.error(`wrote ${count} golden vectors to ${target.pathname}`);
}
