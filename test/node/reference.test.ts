/**
 * The independent check in another language: python/bip85_reference.py is a
 * standard-library-only implementation written from the standards (hashlib +
 * hmac, hardened CKD, X25519/Ed25519/secp256k1 arithmetic in pure Python). It
 * must reproduce every BIP-39 vector, every official BIP-85 vector and every
 * fleet golden that the TypeScript suite above asserts — so agreement between
 * the two is evidence, not a shared bug.
 *
 * CI also runs it as its own job (.github/workflows/ci.yml, python-reference).
 */
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const REPO = join(import.meta.dirname, "..", "..");
// -B never writes __pycache__; ENOENT is the only "absent" (a usage error still exits).
const pythonError = spawnSync("python3", ["-B", "--version"], { stdio: "ignore" }).error as NodeJS.ErrnoException | undefined;
const hasPython = pythonError?.code !== "ENOENT";

describe.skipIf(!hasPython)("Python reference (standard library only) — the independent check", () => {
	it("reproduces the BIP-39 vectors, every official BIP-85 vector and the fleet goldens", () => {
		const result = spawnSync("python3", ["-B", "python/bip85_reference.py", "--selftest"], {
			cwd: REPO,
			encoding: "utf8",
			timeout: 120_000,
		});
		expect(result.stderr).toBe("");
		expect(result.stdout).toBe(
			[
				"reference OK: BIP-39 — 24 vectors reproduced",
				"reference OK: BIP-85 — 15 vectors reproduced",
				"reference OK: fleet goldens — 4 vectors reproduced",
				"",
			].join("\n"),
		);
		expect(result.status).toBe(0);
	});

	it("passes its own unittest, which checks the same vectors vector by vector", () => {
		const result = spawnSync("python3", ["-B", "python/test_reference.py"], { cwd: REPO, encoding: "utf8", timeout: 120_000 });
		expect(result.stderr).toMatch(/\nOK\n$/);
		expect(result.status).toBe(0);
	});
});
