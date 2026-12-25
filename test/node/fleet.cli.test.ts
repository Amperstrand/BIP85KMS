/**
 * The CLI, the seed-file rules and `fleet serve` — in-process with injected
 * I/O for the fine-grained cases, and spawned end to end (through tsx, the
 * real argv/stdin/stdout/exit-code wiring) for the paths a human runs.
 *
 * All seeds here are PUBLISHED BIP-39 test mnemonics.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { Readable } from "node:stream";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import goldens from "../goldens/fleet-conwrt-bip85-v1.json";
import { main, readBoundedFile } from "../../src/cli";
import { FLEET_MAX_REQUEST_BYTES, FleetError } from "../../src/fleet";
import { fleetMasterFromMnemonicText } from "../../src/fleet/mnemonic";
import { MAX_SEED_FILE_BYTES, readSeedFile } from "../../src/fleet/node/seed-file";
import { serve } from "../../src/fleet/node/serve";
import { TEST_MNEMONIC_12, TEST_MNEMONIC_24 } from "./helpers";

const REQUEST = JSON.stringify({
	scheme: "conwrt-bip85-v1",
	id: "mac:020000000001",
	purposes: ["root_pw", "wifi:fleet", "wg", "nostr", "ssh_hostkey"],
	public_only: false,
});
const PUBLIC_REQUEST = JSON.stringify({ ...JSON.parse(REQUEST), public_only: true });

type GoldenResponse = { values: Record<string, { app: number | null; path: string; value?: string; public?: string | null }> };

/** The response the golden file holds for REQUEST (or PUBLIC_REQUEST), as one stdout line. */
function goldenLine(publicOnly = false): string {
	const name = publicOnly ? "device-a-public-only" : "device-a-all-purposes";
	const vector = goldens.vectors.find((v) => v.seed === "bip39-test-24" && v.name === name)!;
	const response = vector.response as unknown as GoldenResponse;
	const purposes: string[] = JSON.parse(publicOnly ? PUBLIC_REQUEST : REQUEST).purposes;
	// Response keys follow the REQUEST's order.
	const values = Object.fromEntries(purposes.map((p) => [p, response.values[p]]));
	return `${JSON.stringify({ scheme: "conwrt-bip85-v1", values })}\n`;
}

function makeIo(input: string | null = "", env: Record<string, string> = {}) {
	let out = "";
	let err = "";
	const stdin = input === null ? null : Readable.from([Buffer.from(input)]);
	const io = {
		stdin,
		stdinIsTTY: false,
		stdout: { write: (chunk: string) => void (out += chunk) },
		stderr: { write: (chunk: string) => void (err += chunk) },
		env,
		now: () => new Date("2026-12-25T17:30:00.000Z"),
	};
	return { io, out: () => out, err: () => err };
}

let dir = "";
let counter = 0;
/** A file in the test's private temp dir; every call gets a fresh name. */
function tmpFile(name: string, content: string, mode = 0o400): string {
	dir ||= mkdtempSync(join(tmpdir(), "bip85kms-cli-"));
	const path = join(dir, `${++counter}-${name}`);
	writeFileSync(path, content, { mode });
	chmodSync(path, mode);
	return path;
}
afterAll(() => {
	if (dir) rmSync(dir, { recursive: true, force: true });
});

const errorOf = (fn: () => unknown): FleetError => {
	try {
		fn();
	} catch (error) {
		return error as FleetError;
	}
	throw new Error("expected a refusal");
};

// --- seed file rules ---------------------------------------------------------

describe("seed file: a 0400 file owned by the current uid, nothing else", () => {
	it("reads a compliant file without any warning", () => {
		const warnings: string[] = [];
		const path = tmpFile("good.seed", `${TEST_MNEMONIC_24}\n`);
		expect(readSeedFile(path, { warn: (m) => warnings.push(m) })).toBe(`${TEST_MNEMONIC_24}\n`);
		expect(warnings).toEqual([]);
	});

	it.each([0o600, 0o644, 0o400 | 0o040, 0o400 | 0o004, 0o700, 0o477])("refuses mode %o", (mode) => {
		const path = tmpFile(`mode-${mode.toString(8)}.seed`, TEST_MNEMONIC_24, mode);
		const warnings: string[] = [];
		const error = errorOf(() => readSeedFile(path, { warn: (m) => warnings.push(m) }));
		expect(error.code).toBe("INSECURE_SEED_FILE");
		expect(error.message).toContain(`mode 0${mode.toString(8)}`);
		expect(error.message).toContain("chmod 0400");
		// and never a word of the seed
		expect(error.message).not.toContain("abandon");
		expect(warnings).toEqual([]);
	});

	it("refuses a directory, a symlink, a missing file and an oversized file", () => {
		const real = tmpFile("real.seed", TEST_MNEMONIC_24);
		const sub = join(dir, "sub");
		mkdirSync(sub);
		const link = `${real}.link`;
		symlinkSync(real, link);
		const cases: [string, RegExp][] = [
			[dir, /not a regular file/],
			[link, /it is a symlink/],
			[`${real}.missing`, /does not exist/],
			[tmpFile("big.seed", `${TEST_MNEMONIC_24}\n${"#".repeat(MAX_SEED_FILE_BYTES)}`), /larger than/],
		];
		for (const [path, fragment] of cases) {
			const error = errorOf(() => readSeedFile(path, { warn: () => {} }));
			expect(error.code, path).toMatch(/INSECURE_SEED_FILE|SEED_FILE_UNREADABLE/);
			expect(error.message, path).toMatch(fragment);
			expect(error.message).not.toContain("abandon");
		}
	});

	it("--allow-insecure-seed-file (tests only) relaxes the checks and ALWAYS warns", () => {
		const warnings: string[] = [];
		const warn = (m: string) => warnings.push(m);
		expect(readSeedFile(tmpFile("loose.seed", TEST_MNEMONIC_24, 0o644), { allowInsecure: true, warn })).toContain("abandon");
		expect(warnings.some((w) => w.includes("TESTS ONLY"))).toBe(true);
		expect(warnings.some((w) => w.includes("mode 0644"))).toBe(true);
		warnings.length = 0;
		readSeedFile(tmpFile("strict-ok.seed", TEST_MNEMONIC_24), { allowInsecure: true, warn });
		expect(warnings).toHaveLength(1); // the flag itself is still called out
	});
});

describe("fleet seed: exactly a 24-word English BIP-39 mnemonic", () => {
	it("accepts the published 24-word test vector", () => {
		expect(() => fleetMasterFromMnemonicText(TEST_MNEMONIC_24)).not.toThrow();
		expect(() => fleetMasterFromMnemonicText(`  ${TEST_MNEMONIC_24.replace(/ /g, "\n")}  `)).not.toThrow();
	});

	it.each([
		["", /0 words/],
		[TEST_MNEMONIC_12, /12 words/],
		[`${TEST_MNEMONIC_24} abandon`, /25 words/],
		[TEST_MNEMONIC_24.replace("art", "about"), /checksum/], // abandon...about is not a valid 24-word vector
		[TEST_MNEMONIC_24.replace("abandon", "notaword"), /checksum/],
		["abandon abandon artist ad", /got 4 words/],
	])("refuses %j", (text, fragment) => {
		const error = errorOf(() => fleetMasterFromMnemonicText(text));
		expect(error.code).toBe("BAD_SEED");
		expect(error.message).toMatch(fragment);
	});
});

// --- serve -------------------------------------------------------------------

describe("fleet serve (forced-command mode)", () => {
	const seed = tmpFile("serve.seed", TEST_MNEMONIC_24);

	it("one request in, one audit line + one response line out, exit 0", async () => {
		const { io, out, err } = makeIo(REQUEST, { SSH_KEY_FINGERPRINT: "SHA256:uNiVztjtCs4F9tXgt6fsQvLBXBF8G+aH+cBWDfvhYR0" });
		const result = await serve(seed, io);
		expect(result.exitCode).toBe(0);
		expect(out()).toBe(goldenLine());
		const lines = err().trimEnd().split("\n");
		expect(lines).toHaveLength(2);
		expect(lines[0]).toMatch(/^warning: the seed is a PUBLISHED BIP-39 test mnemonic/);
		expect(lines[1]).toBe(
			"bip85kms-fleet-audit v=1 ts=2026-12-25T17:30:00.000Z key=SHA256:uNiVztjtCs4F9tXgt6fsQvLBXBF8G+aH+cBWDfvhYR0 event=derive result=ok id=mac:020000000001 purposes=root_pw,wifi:fleet,wg,nostr,ssh_hostkey public_only=false",
		);
		// the audit line and the error stream carry no derived value
		const values = Object.values(JSON.parse(out()).values) as { value?: string; public?: string | null }[];
		for (const value of values) {
			if (value.value) expect(err()).not.toContain(value.value);
			expect(err()).not.toContain(value.public ?? "\u0000never");
		}
	});

	it("public_only: the response has no value key anywhere", async () => {
		const { io, out, err } = makeIo(PUBLIC_REQUEST);
		expect((await serve(seed, io)).exitCode).toBe(0);
		const response = JSON.parse(out());
		for (const value of Object.values(response.values) as object[]) {
			expect(Object.keys(value)).toEqual(["app", "path", "public"]);
		}
		expect(err()).toContain("public_only=true");
	});

	it("caller key fingerprint: present, absent, or rejected when malformed", async () => {
		expect((await serve(seed, makeIo(REQUEST, { SSH_KEY_FINGERPRINT: "SHA256:abc" }).io)).auditLine).toContain(" key=SHA256:abc ");
		expect((await serve(seed, makeIo(REQUEST).io)).auditLine).toContain(" key=- ");
		const injected = (await serve(seed, makeIo(REQUEST, { SSH_KEY_FINGERPRINT: "x\nbip85kms: forged audit line" }).io)).auditLine;
		expect(injected).toContain(" key=-invalid- ");
		expect(injected.split("\n")).toHaveLength(1);
	});

	const refusals: [name: string, input: string, message: RegExp, audit: Record<string, string>][] = [
		["empty stdin", "", /request is empty/, { reason: "empty" }],
		["not JSON", "{not json", /not valid JSON/, { reason: "not-json", id: "-", purposes: "-" }],
		["unknown key", `${REQUEST.slice(0, -1)}, "extra": 1}`, /unknown key #5/, { reason: "unknown-key", id: "id=mac:020000000001", purposes: "purposes=root_pw,wifi:fleet,wg,nostr,ssh_hostkey" }],
		["foreign scheme", REQUEST.replace("conwrt-bip85-v1", "conwrt-bip85-v2"), /scheme must be/, { reason: "unknown-scheme" }],
		["bad purpose", `{"scheme":"conwrt-bip85-v1","id":"mac:020000000001","purposes":["bogus"],"public_only":false}`, /purposes\[0\]/, { id: "id=mac:020000000001", purposes: "purposes=-" }],
		["bad id", `{"scheme":"conwrt-bip85-v1","id":"serial:1","purposes":["wg"],"public_only":false}`, /serial and uuid identifiers are reserved/, { id: "id=-", purposes: "purposes=wg" }],
		["oversized", `${REQUEST} ${"#".repeat(FLEET_MAX_REQUEST_BYTES)}`, /larger than 4096 bytes/, { reason: "too-large" }],
	];
	for (const [name, input, message, audit] of refusals) {
		it(`refuses: ${name} — exit 1, one-line error, audited without the request`, async () => {
			const { io, out, err } = makeIo(input);
			expect((await serve(seed, io)).exitCode).toBe(1);
			expect(out()).toBe("");
			// stderr: the published-test-seed warning, the audit line, the error line.
			const lines = err().trimEnd().split("\n");
			expect(lines).toHaveLength(3);
			expect(lines[0]).toMatch(/^warning: the seed is a PUBLISHED BIP-39 test mnemonic/);
			expect(lines[1]).toMatch(/^bip85kms-fleet-audit v=1 ts=2026-12-25T17:30:00\.000Z key=- event=derive result=refused /);
			for (const [field, fragment] of Object.entries(audit)) expect(lines[1]).toContain(fragment);
			expect(lines[2]).toMatch(/^bip85kms: error: /);
			expect(lines[2]).toMatch(message);
		});
	}

	it("refuses a terminal or closed stdin without prompting", async () => {
		const tty = makeIo(REQUEST);
		const result = await serve(seed, { ...tty.io, stdinIsTTY: true });
		expect(result.exitCode).toBe(1);
		expect(tty.err()).toMatch(/stdin is a terminal or closed/);
		const closed = makeIo(null);
		expect((await serve(seed, closed.io)).exitCode).toBe(1);
	});

	it("refuses a request whose stdin never reaches EOF", async () => {
		const harness = makeIo(null);
		harness.io.stdin = new Readable({ read() {} }); // never ends
		const started = Date.now();
		const result = await serve(seed, { ...harness.io, timeoutMs: 100 });
		expect(result.exitCode).toBe(1);
		expect(Date.now() - started).toBeGreaterThanOrEqual(90);
		expect(harness.err()).toMatch(/did not reach EOF within 100ms/);
		expect(harness.out()).toBe("");
	});

	it("checks the seed BEFORE reading stdin, so a misconfigured KMS fails fast", async () => {
		let touched = false;
		const harness = makeIo(null);
		const neverRead = new Readable({ read() { touched = true; } });
		const result = await serve(`${seed}.missing`, { ...harness.io, stdin: neverRead, timeoutMs: 10_000 });
		expect(result.exitCode).toBe(1);
		expect(touched).toBe(false);
		expect(harness.err()).toMatch(/result=refused reason=seed\n/);
		expect(harness.out()).toBe("");
	});

	it("refuses an insecure seed file even when the request is fine", async () => {
		const { io, out, err } = makeIo(REQUEST);
		expect((await serve(tmpFile("serve-loose.seed", TEST_MNEMONIC_24, 0o644), io)).exitCode).toBe(1);
		expect(out()).toBe("");
		expect(err()).toMatch(/insecure .*mode 0644/);
	});
});

// --- CLI, in process ---------------------------------------------------------

describe("cli (in-process)", () => {
	const seed = tmpFile("cli.seed", TEST_MNEMONIC_24);

	it("fleet index prints the index; --json adds standard, app and path — without any seed", async () => {
		const plain = makeIo();
		expect(await main(["fleet", "index", "--purpose", "wg", "--id", "mac:020000000001"], plain.io)).toBe(0);
		expect(plain.out()).toBe("2003710288\n");
		expect(plain.err()).toBe("");
		const json = makeIo();
		expect(await main(["fleet", "index", "--purpose=nostr", "--id=mac:020000000001", "--json"], json.io)).toBe(0);
		expect(JSON.parse(json.out())).toEqual({
			scheme: "conwrt-bip85-v1",
			purpose: "nostr",
			id: "mac:020000000001",
			index: 240637678,
			standard: "NIP-06",
			app: null,
			path: "m/44'/1237'/240637678'/0/0",
		});
	});

	it("fleet derive reads the request from a file or stdin and prints the golden response", async () => {
		const requestFile = tmpFile("request.json", REQUEST, 0o600);
		const fromFile = makeIo();
		expect(await main(["fleet", "derive", "--seed-file", seed, "--request", requestFile], fromFile.io)).toBe(0);
		expect(fromFile.out()).toBe(goldenLine());
		const fromStdin = makeIo(REQUEST);
		expect(await main(["fleet", "derive", "--seed-file", seed, "--request", "-"], fromStdin.io)).toBe(0);
		expect(fromStdin.out()).toBe(goldenLine());
		// exactly one line
		expect(fromStdin.out().trimEnd().split("\n")).toHaveLength(1);
	});

	it("usage errors exit 2; refusals exit 1; neither prints a value", async () => {
		const cases: [string[], number, RegExp][] = [
			[[], 2, /Usage:/],
			[["frobnicate"], 2, /unknown command/],
			[["fleet"], 2, /Usage:/],
			[["fleet", "derive"], 2, /--seed-file is required/],
			[["fleet", "index"], 2, /--purpose is required/],
			[["fleet", "index", "--purpose", "nope", "--id", "mac:020000000001"], 2, /not a recognised purpose/],
			[["fleet", "index", "--purpose", "wg", "--id", "serial:1"], 2, /serial and uuid identifiers are reserved/],
			[["fleet", "index", "--purpose", "wg", "--id", "mac:020000000001", "--bogus"], 2, /unknown argument/],
			[["fleet", "index", "--purpose", "wg", "--purpose", "nostr", "--id", "mac:020000000001"], 2, /given twice/],
			[["fleet", "derive", "--seed-file", seed, "--request", tmpFile("bad.json", '{"scheme":"x"}')], 1, /scheme must be/],
			[["fleet", "derive", "--seed-file", `${seed}.missing`, "--request", "-"], 1, /cannot read seed file/],
			[["fleet", "derive", "--seed-file", tmpFile("12.seed", TEST_MNEMONIC_12), "--request", tmpFile("ok.json", REQUEST)], 1, /12 words/],
			[["fleet", "derive", "--seed-file", tmpFile("loose.seed", TEST_MNEMONIC_24, 0o644), "--request", tmpFile("ok.json", REQUEST)], 1, /insecure .*mode 0644/],
		];
		for (const [argv, code, fragment] of cases) {
			const { io, out, err } = makeIo("");
			expect(await main(argv, io), argv.join(" ")).toBe(code);
			expect(out(), argv.join(" ")).toBe("");
			expect(err(), argv.join(" ")).toMatch(fragment);
			expect(err()).not.toMatch(/"value":/);
		}
	});

	it("fleet check: exit 1 on a planted duplicate, naming both identifiers and the purpose and the fix", async () => {
		const dirty = tmpFile(
			"ids-dirty.jsonl",
			'{"id": "mac:020000000001", "model": "example"}\n\n{"id": "mac:00000001105e"}\n{"id": "mac:00000001c2b0"}\n',
			0o600,
		);
		const bad = makeIo();
		expect(await main(["fleet", "check", "--ids", dirty], bad.io)).toBe(1);
		expect(bad.err()).toContain("collision on purpose root_pw: mac:00000001105e (line 2, root_pw) and mac:00000001c2b0 (line 3, root_pw) both derive m/83696968'/707764'/20'/528090723'");
		expect(bad.err()).toContain("fix: move the newer identifier to mac:00000001c2b0#1 (record idx_bump: 1)");
		expect(bad.err()).toContain("no --wifi-net given; wifi:<net> purposes were NOT checked");
		expect(JSON.parse(bad.out()).ok).toBe(false);

		const clean = tmpFile(
			"ids-clean.jsonl",
			'{"id": "mac:00000001105e"}\n{"id": "mac:00000001c2b0", "idx_bump": 1}\n',
			0o600,
		);
		const good = makeIo();
		expect(await main(["fleet", "check", "--ids", clean, "--wifi-net", "fleet,guest"], good.io)).toBe(0);
		expect(JSON.parse(good.out())).toMatchObject({ ok: true, identifiers: 2, collisions: 0 });
		expect(good.err()).toBe("");
		const json = makeIo(clean);
		expect(await main(["fleet", "check", "--ids", "-", "--json"], json.io)).toBe(0);
		expect(JSON.parse(json.out())).toMatchObject({ ok: true, entries: 14, sharedSpaces: ["m/83696968'/128169'/32'/{idx}'"] });
	});

	it("help states the standards, the convention, the stateless idea, and that check is not part of derivation", async () => {
		for (const argv of [[], ["help"], ["help", "fleet", "check"], ["fleet", "check", "--help"], ["fleet", "serve", "--help"]]) {
			const { io, out } = makeIo();
			const code = await main(argv, io);
			const text = out();
			if (argv.length === 0) {
				expect(code).toBe(2);
				continue;
			}
			expect(code).toBe(0);
			expect(text).toContain("BIP-85");
			expect(text).toContain("REGISTERED application numbers only");
			expect(text).toContain("NIP-06");
			expect(text).toContain("THIS PROJECT'S CONVENTION");
			expect(text).toContain("NO DATABASE OF KEYS");
		}
		const check = makeIo();
		await main(["help", "fleet", "check"], check.io);
		expect(check.out()).toContain("IDENTIFIERS ONLY");
		expect(check.out()).toContain("NOT part of derivation");
		const index = makeIo();
		await main(["help", "fleet", "index"], index.io);
		expect(index.out()).toContain("Needs NO seed");
	});

	it("readBoundedFile refuses a file over the bound", () => {
		const ok = tmpFile("bounded-ok", "x".repeat(10));
		const big = tmpFile("bounded-big", "x".repeat(11));
		expect(readBoundedFile(ok, 10)).toHaveLength(10);
		expect(() => readBoundedFile(big, 10)).toThrow(/larger than 10 bytes/);
	});
});

// --- CLI, spawned end to end -------------------------------------------------

const REPO = join(import.meta.dirname, "..", "..");
const TSX = join(REPO, "node_modules", ".bin", "tsx");

function runCli(args: string[], input?: string) {
	return spawnSync(TSX, ["src/cli.ts", ...args], { cwd: REPO, input, encoding: "utf8", timeout: 60_000 });
}

describe("cli (spawned through tsx: real argv, stdin, stdout, exit code)", () => {
	it("fleet index", () => {
		const result = runCli(["fleet", "index", "--purpose", "root_pw", "--id", "mac:020000000002"]);
		expect(result.status).toBe(0);
		expect(result.stdout).toBe("1779196156\n");
	});

	it("fleet derive reproduces the committed golden from a 0400 seed file", () => {
		const seed = tmpFile("spawn.seed", TEST_MNEMONIC_24);
		const request = tmpFile("spawn-request.json", REQUEST, 0o600);
		const result = runCli(["fleet", "derive", "--seed-file", seed, "--request", request]);
		expect(result.stderr).toMatch(/PUBLISHED BIP-39 test mnemonic/);
		expect(result.stdout).toBe(goldenLine());
		expect(result.status).toBe(0);
	});

	it("fleet serve over stdin, as a forced command would run it", () => {
		const seed = tmpFile("spawn-serve.seed", TEST_MNEMONIC_24);
		const result = runCli(["fleet", "serve", "--seed-file", seed], PUBLIC_REQUEST);
		expect(result.status).toBe(0);
		expect(result.stdout).toBe(goldenLine(true));
		const audit = result.stderr.split("\n").filter((line) => line.startsWith("bip85kms-fleet-audit"));
		expect(audit).toHaveLength(1);
		expect(audit[0]).toMatch(/ key=- event=derive result=ok .* public_only=true$/);
	});

	it("exits 2 on a usage error and 1 on a refusal", () => {
		expect(runCli(["fleet", "nope"]).status).toBe(2);
		expect(runCli(["fleet", "derive", "--seed-file", "/nonexistent/seed", "--request", "-"], REQUEST).status).toBe(1);
	});
});

describe("the help text itself", () => {
	it("root help lists every purpose with its standard and path", () => {
		const text = runCli(["help"]).stdout;
		for (const purpose of ["root_pw", "wifi:<net>", "provision_key", "wg", "wg_psk", "ssh_hostkey", "age", "nostr"]) {
			expect(text).toContain(`\n  ${purpose.padEnd(14)}`);
		}
		expect(text).toContain("m/44'/1237'/{idx}'/0/0");
		expect(text).toContain("NIP-06");
	});
});
