/**
 * Vitest workspace: two projects, two runtimes.
 *
 *   worker  — runs inside the Cloudflare Workers runtime (workerd) via
 *             @cloudflare/vitest-pool-workers: the Worker entry point is
 *             exercised exactly as deployed.
 *   node    — plain Node: the standards-aligned core (official BIP-85 and
 *             NIP-06 vectors), fleet mode, the CLI, the seed-file rules.
 *
 * The core and fleet libraries are runtime-agnostic; anything that touches
 * files or stdio lives under src/fleet/node/ and is only imported here.
 */
import { defineWorkersProject } from "@cloudflare/vitest-pool-workers/config";
import { defineWorkspace } from "vitest/config";

// Published BIP-39 test data only — never a real seed.
const PUBLISHED_TEST_MNEMONIC_24 = Array(23).fill("abandon").concat("art").join(" ");

export default defineWorkspace([
	defineWorkersProject({
		test: {
			name: "worker",
			include: ["test/**/*.spec.ts"],
			poolOptions: {
				workers: {
					wrangler: { configPath: "./wrangler.jsonc" },
					miniflare: {
						bindings: {
							MNEMONIC_SECRET: PUBLISHED_TEST_MNEMONIC_24,
						},
					},
				},
			},
		},
	}),
	{
		test: {
			name: "node",
			include: ["test/node/**/*.test.ts"],
			environment: "node",
			// Key derivation (PBKDF2, curve arithmetic) is deliberately slow in places.
			testTimeout: 60_000,
		},
	},
]);
