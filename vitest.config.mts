/**
 * One test project, plain Node: the standards-aligned core (official BIP-85
 * and NIP-06 vectors), the key adapters, fleet mode, the CLI and the
 * seed-file rules.
 *
 * The independent check of the same vectors in another language is the
 * Python reference (python/test_reference.py, `npm run test:reference`).
 */
import { defineConfig } from "vitest/config";

export default defineConfig({
	test: {
		include: ["test/node/**/*.test.ts"],
		environment: "node",
		// Key derivation (PBKDF2, curve arithmetic) is deliberately slow in places.
		testTimeout: 60_000,
	},
});
