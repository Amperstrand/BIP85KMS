#!/usr/bin/env tsx
/**
 * Generates test/goldens/fleet-conwrt-bip85-v1.json — the golden vectors of
 * the conwrt fleet scheme.
 *
 * EVERY vector here is derived from ONE mnemonic that is PUBLISHED TEST DATA:
 * the 12-word BIP-39 zero-entropy test vector (`abandon … about`), whose
 * root key is published in BIP-86. Nothing in the golden file is a secret:
 * the point is that anyone can reproduce it, and that a test suite on another
 * stack (the Python reference, a conwrt client) can prove it derives the same
 * values. Never generate goldens from a real fleet seed, and never add a
 * second seed: every golden comes from the one published test mnemonic.
 *
 *   npm run goldens:fleet          (rewrites the file)
 *
 * test/node/fleet.goldens.test.ts re-runs buildFleetGoldens() and asserts the
 * committed file is byte-identical, so the file cannot drift from the code.
 */
import { writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { deriveFleet } from "../src/fleet/derive";
import { parseFleetRequest } from "../src/fleet/request";
import { FLEET_SCHEME } from "../src/fleet/scheme";
import { MasterKeySource } from "../src/fleet/source";
import { TEST_MNEMONIC_12 } from "../test/node/helpers";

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

export async function buildFleetGoldens(): Promise<{ json: string; count: number }> {
	const source = MasterKeySource.fromMnemonic(TEST_MNEMONIC_12);
	const vectors = [];
	try {
		for (const { name, request } of REQUESTS) {
			const requestJson = JSON.stringify(request);
			// The trace is asked for explicitly: it is raw key material in hex,
			// and this generator runs only on the PUBLISHED test mnemonic.
			const { response, trace } = await deriveFleet(source, parseFleetRequest(requestJson), { trace: true });
			vectors.push({ name, request: JSON.parse(requestJson), trace, response });
		}
	} finally {
		source.close();
	}

	const goldens = {
		_notice: {
			purpose:
				"Golden vectors of the conwrt fleet scheme, for regression tests and for other stacks (the Python reference, a conwrt client) to prove they derive identical values.",
			scheme: FLEET_SCHEME,
			not_a_secret:
				"Every value here is derived from ONE mnemonic that is PUBLISHED BIP-39 TEST DATA (the 12-word zero-entropy vector). Anyone can compute these. Never use this mnemonic, or any value in this file, on a real device.",
			generated_by: "scripts/generate-fleet-goldens.ts (npm run goldens:fleet) — do not edit by hand.",
			request: "The request as sent on stdin / to derive (JSON.stringify of this object is the exact request text).",
			trace: "Per purpose: the unkeyed index, the path, the BIP-85 application number (null for NIP-06) and the hex of the bytes the key source handed over (64 bytes of BIP-85 entropy, or the 32-byte NIP-06 key).",
			response: "The exact response object; JSON.stringify of it is the exact stdout line.",
		},
		scheme: FLEET_SCHEME,
		seed: {
			name: "bip39-zero-entropy-12",
			mnemonic: TEST_MNEMONIC_12,
			note: "The published 12-word BIP-39 test vector (`abandon … about`, 128 bits of zero entropy). Its BIP-32 root key is published in BIP-86 (test vector 1). 12 words are a legal fleet seed length, so every vector is reproducible end to end: write this mnemonic to a 0400 file and run `bip85kms fleet derive --seed-file <file> --request …` or `fleet serve`.",
		},
		vectors,
	};
	return { json: `${JSON.stringify(goldens, null, "\t")}\n`, count: vectors.length };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
	const target = new URL("../test/goldens/fleet-conwrt-bip85-v1.json", import.meta.url);
	buildFleetGoldens().then(({ json, count }) => {
		writeFileSync(target, json);
		console.error(`wrote ${count} golden vectors (published test mnemonic only) to ${target.pathname}`);
	});
}
