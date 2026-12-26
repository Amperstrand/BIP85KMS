/**
 * The CLI, the seed-file rules and `fleet serve` — in-process with injected
 * I/O for the fine-grained cases, and spawned end to end (through tsx, the
 * real argv/stdin/stdout/exit-code wiring) for the paths a human runs.
 *
 * All seeds here are PUBLISHED BIP-39 test mnemonics.
 */
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { Readable, Writable } from "node:stream";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { entropyToMnemonic } from "@scure/bip39";
import { wordlist as english } from "@scure/bip39/wordlists/english";
import goldens from "../goldens/fleet-conwrt-bip85-v1.json";
import { main, readBoundedFile } from "../../src/cli";
import { FLEET_MAX_REQUEST_BYTES, FleetError } from "../../src/fleet";
import { fleetMasterFromSeedText } from "../../src/fleet/mnemonic";
import { MAX_SEED_FILE_BYTES, openSeedFileSource, readSeedFile } from "../../src/fleet/node/seed-file-source";
import { callerAddress, callerKeyFingerprint, serve, type ServeIo } from "../../src/fleet/node/serve";
import type { KeySource } from "../../src/fleet/source";
import { TEST_MNEMONIC_12, TEST_MNEMONIC_24, TEST_ROOT_12, TEST_ROOT_24 } from "./helpers";

/** The published 12-word test mnemonic — the seed of every golden. */
const SEED = TEST_MNEMONIC_12;

const REQUEST = JSON.stringify({
	scheme: "conwrt-bip85-v1",
	id: "mac:020000000001",
	purposes: ["root_pw", "wifi:fleet", "wg", "nostr", "ssh_hostkey"],
	public_only: false,
});
const PUBLIC_REQUEST = JSON.stringify({ ...JSON.parse(REQUEST), public_only: true });

/** A registry export with a REAL root_pw collision: mac:00000001105e and mac:00000001c2b0 share index 528090723. */
const PLANTED = '{"id": "mac:020000000001", "model": "example"}\n\n{"id": "mac:00000001105e"}\n{"id": "mac:00000001c2b0"}\n';

type GoldenResponse = { values: Record<string, { app: number | null; path: string; value?: string; public?: string | null }> };

/** The response the golden file holds for REQUEST (or PUBLIC_REQUEST), as one stdout line. */
function goldenLine(publicOnly = false): string {
	const name = publicOnly ? "device-a-public-only" : "device-a-all-purposes";
	const vector = goldens.vectors.find((v) => v.name === name)!;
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
		stdout: { write: (chunk: string): void => void (out += chunk) },
		stderr: { write: (chunk: string): void => void (err += chunk) },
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
const tmpPath = (name: string): string => {
	dir ||= mkdtempSync(join(tmpdir(), "bip85kms-cli-"));
	return join(dir, `${++counter}-${name}`);
};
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

/** Opens the seed file exactly as the CLI does: warnings go to that CLI's stderr — through serve(), which watches every line written there. */
const openSeed =
	(path: string, io: ServeIo) =>
	(warn: (message: string) => void = (message) => void io.stderr.write(`${message}\n`)): KeySource =>
		openSeedFileSource(path, { warn });

// --- seed file rules ---------------------------------------------------------

describe("seed file: a 0400 file owned by the current uid, nothing else", () => {
	it("reads a compliant file without any warning", () => {
		const warnings: string[] = [];
		const path = tmpFile("good.seed", `${TEST_MNEMONIC_24}\n`);
		expect(readSeedFile(path, { warn: (m) => warnings.push(m) })).toBe(`${TEST_MNEMONIC_24}\n`);
		expect(warnings).toEqual([]);
	});

	it.each([0o600, 0o644, 0o400 | 0o040, 0o400 | 0o004, 0o700, 0o477])("refuses mode %o", (mode) => {
		const path = tmpFile(`mode-${mode.toString(8)}.seed`, SEED, mode);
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
		const real = tmpFile("real.seed", SEED);
		const sub = tmpPath("sub");
		mkdirSync(sub);
		const link = `${real}.link`;
		symlinkSync(real, link);
		const cases: [string, RegExp][] = [
			[sub, /not a regular file/],
			[link, /it is a symlink/],
			[`${real}.missing`, /does not exist/],
			[tmpFile("big.seed", `${SEED}\n${"#".repeat(MAX_SEED_FILE_BYTES)}`), /larger than/],
		];
		for (const [path, fragment] of cases) {
			const error = errorOf(() => readSeedFile(path, { warn: () => {} }));
			expect(error.code, path).toMatch(/INSECURE_SEED_FILE|SEED_FILE_UNREADABLE/);
			expect(error.message, path).toMatch(fragment);
			expect(error.message).not.toContain("abandon");
		}
	});

	it("--allow-insecure-seed-file (tests only) relaxes the checks and ALWAYS warns — but never turns a directory into a seed", () => {
		const warnings: string[] = [];
		const warn = (m: string) => warnings.push(m);
		expect(readSeedFile(tmpFile("loose.seed", SEED, 0o644), { allowInsecure: true, warn })).toContain("abandon");
		expect(warnings.some((w) => w.includes("TESTS ONLY"))).toBe(true);
		expect(warnings.some((w) => w.includes("mode 0644"))).toBe(true);
		warnings.length = 0;
		readSeedFile(tmpFile("strict-ok.seed", SEED), { allowInsecure: true, warn });
		expect(warnings).toHaveLength(1); // the flag itself is still called out
		const directory = tmpPath("dir");
		mkdirSync(directory);
		expect(errorOf(() => readSeedFile(directory, { allowInsecure: true, warn: () => {} })).code).toBe("SEED_FILE_UNREADABLE");
	});

	it("a DANGLING symlink with --allow-insecure-seed-file gets the same refusal as every other unreadable file", () => {
		const target = `${tmpPath("dangling-target")}.missing`;
		const link = `${target}.link`;
		symlinkSync(target, link);
		// without the flag it is what it is: a symlink
		expect(errorOf(() => readSeedFile(link, { warn: () => {} })).message).toMatch(/it is a symlink/);
		// with the flag the link is followed, and the missing TARGET is the reason — not a raw ENOENT
		const warnings: string[] = [];
		const error = errorOf(() => readSeedFile(link, { allowInsecure: true, warn: (m) => warnings.push(m) }));
		expect(error.code).toBe("SEED_FILE_UNREADABLE");
		expect(error.message).toBe(`cannot read seed file ${JSON.stringify(link)}: it does not exist`);
		expect(error.message).not.toMatch(/ENOENT|no such file/);
		expect(warnings.some((w) => w.includes("is a symlink (allowed by --allow-insecure-seed-file)"))).toBe(true);
	});
});

describe("fleet seed: a 12, 15, 18, 21 or 24-word English BIP-39 mnemonic", () => {
	it("accepts the published 12- and 24-word test vectors, whatever the whitespace", () => {
		for (const mnemonic of [TEST_MNEMONIC_12, TEST_MNEMONIC_24]) {
			expect(() => fleetMasterFromSeedText(mnemonic)).not.toThrow();
			expect(() => fleetMasterFromSeedText(`  ${mnemonic.replace(/ /g, "\n")}  `)).not.toThrow();
		}
		// 15 words: the BIP-39 mnemonic of 160 bits of 0x80
		expect(() => fleetMasterFromSeedText(entropyToMnemonic(new Uint8Array(20).fill(0x80), [...english]))).not.toThrow();
	});

	it.each([
		["", /got 0 words/],
		[`${TEST_MNEMONIC_12} abandon`, /got 13 words/],
		[TEST_MNEMONIC_24.replace("art", "about"), /checksum/], // abandon...about is not a valid 24-word vector
		[TEST_MNEMONIC_24.replace("abandon", "notaword"), /checksum/],
		["abandon abandon artist ad", /got 4 words/],
	])("refuses %j", (text, fragment) => {
		const error = errorOf(() => fleetMasterFromSeedText(text));
		expect(error.code).toBe("BAD_SEED");
		expect(error.message).toMatch(fragment);
	});
});

// --- caller identity -----------------------------------------------------------

describe("what serve learns about the caller from sshd", () => {
	// `ssh-keygen -h` exits non-zero on usage errors, so only a missing binary counts as absent.
	const sshKeygenError = spawnSync("ssh-keygen", ["-h"], { stdio: "ignore" }).error as NodeJS.ErrnoException | undefined;

	/** A fresh ed25519 key pair made by the real ssh-keygen; -> { pub, fingerprint } as `ssh-keygen -lf` prints it. */
	function makeClientKey(): { publicKeyLine: string; fingerprint: string } {
		dir ||= mkdtempSync(join(tmpdir(), "bip85kms-cli-"));
		const path = join(dir, `${++counter}-client`);
		execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "bip85kms-test", "-f", path]);
		const publicKeyLine = readFileSync(`${path}.pub`, "utf8").trim();
		const fingerprint = execFileSync("ssh-keygen", ["-l", "-f", `${path}.pub`], { encoding: "utf8" }).trim().split(/\s+/)[1];
		return { publicKeyLine, fingerprint };
	}

	it.skipIf(sshKeygenError?.code === "ENOENT")(
		"key fingerprint: computed from the key in the SSH_USER_AUTH file, exactly as ssh-keygen -lf prints it",
		() => {
			const client = makeClientKey();
			const [type, blob] = client.publicKeyLine.split(" ");
			// The format OpenSSH writes (session.c `prepare_auth_info_file`, auth2.c
			// `auth2_update_session_info`): `method[/submethod] key-type base64-key` — the KEY, not a fingerprint.
			const single = tmpFile("auth_info", `publickey ${type} ${blob}\n`, 0o600);
			expect(callerKeyFingerprint({ SSH_USER_AUTH: single })).toBe(client.fingerprint);
			expect(client.fingerprint).toMatch(/^SHA256:[A-Za-z0-9+/]{43}$/);
			// With a second factor the public-key line still names the key.
			const twoFactor = tmpFile("auth_info_2fa", `publickey ${type} ${blob}\npassword\n`, 0o600);
			expect(callerKeyFingerprint({ SSH_USER_AUTH: twoFactor })).toBe(client.fingerprint);
			// A comment on the key does not matter.
			const commented = tmpFile("auth_info_comment", `publickey ${type} ${blob} some comment\n`, 0o600);
			expect(callerKeyFingerprint({ SSH_USER_AUTH: commented })).toBe(client.fingerprint);
			// Nothing else in the file is taken for a key.
			const other = tmpFile("auth_info_other", "none\nhostbased ssh-rsa AAAB3 host\npassword\n", 0o600);
			expect(callerKeyFingerprint({ SSH_USER_AUTH: other })).toBe("-");
		},
	);

	it("key fingerprint: an explicit fingerprint token is accepted; absent, malformed or foreign files give -", () => {
		const fp = "SHA256:uNiVztjtCs4F9tXgt6fsQvLBXBF8G+aH+cBWDfvhYR0";
		expect(callerKeyFingerprint({ SSH_USER_AUTH: tmpFile("auth_info_fp", `publickey ssh-ed25519 ${fp}\n`, 0o600) })).toBe(fp);
		expect(callerKeyFingerprint({ SSH_USER_AUTH: tmpFile("auth_info_md5", "publickey ssh-rsa md5:a0:b0:c0:d0:e0:f0:01:11:21:31:41:51:61:71:81:91\n", 0o600) })).toBe(
			"MD5:a0:b0:c0:d0:e0:f0:01:11:21:31:41:51:61:71:81:91",
		);
		expect(callerKeyFingerprint({})).toBe("-");
		expect(callerKeyFingerprint({ SSH_USER_AUTH: "relative/path" })).toBe("-");
		const directory = tmpPath("authdir");
		mkdirSync(directory);
		const injected = tmpFile("auth_info_injected", "publickey ssh-ed25519 !!!!\nbip85kms: forged audit line\n", 0o600);
		for (const bad of [`${injected}.missing`, directory, injected, tmpFile("auth_info_huge", "x".repeat(5000), 0o600)]) {
			expect(callerKeyFingerprint({ SSH_USER_AUTH: bad })).toBe("-");
		}
		// Whatever the file holds, the result is a fingerprint or "-": one token, never a line.
		const junk = tmpFile("auth_info_junk", "publickey ssh-ed25519 AAAA\nforged\n", 0o600);
		expect(callerKeyFingerprint({ SSH_USER_AUTH: junk })).toMatch(/^SHA256:[A-Za-z0-9+/]{43}$/);
	});

	it("client address: from SSH_CONNECTION, else -", () => {
		expect(callerAddress({ SSH_CONNECTION: "192.0.2.10 51234 192.0.2.1 22" })).toBe("192.0.2.10:51234");
		expect(callerAddress({ SSH_CONNECTION: "2001:db8::10 51234 2001:db8::1 22" })).toBe("2001:db8::10:51234");
		expect(callerAddress({})).toBe("-");
		expect(callerAddress({ SSH_CONNECTION: "evil\nbip85kms: forged 1 2 3" })).toBe("-");
		expect(callerAddress({ SSH_CONNECTION: "192.0.2.10 notaport 192.0.2.1 22" })).toBe("-");
	});
});

// --- serve -------------------------------------------------------------------

describe("fleet serve (forced-command mode)", () => {
	const seed = tmpFile("serve.seed", SEED);
	const TEST_SEED_WARNING = "warning: the seed is a PUBLISHED BIP-39 test mnemonic";

	it("one request in, one audit line + one response line out, exit 0", async () => {
		const { io, out, err } = makeIo(REQUEST, { SSH_CONNECTION: "192.0.2.10 51234 192.0.2.1 22" });
		const result = await serve(openSeed(seed, io), io);
		expect(result.exitCode).toBe(0);
		expect(out()).toBe(goldenLine());
		const lines = err().trimEnd().split("\n");
		expect(lines).toHaveLength(2);
		expect(lines[0]).toMatch(new RegExp(`^${TEST_SEED_WARNING}`));
		expect(lines[1]).toBe(
			`bip85kms-fleet-audit v=1 ts=2026-12-25T17:30:00.000Z key=- from=192.0.2.10:51234 root=${TEST_ROOT_12} event=derive result=ok source=seed-file id=mac:020000000001 purposes=root_pw,wifi:fleet,wg,nostr,ssh_hostkey public_only=false`,
		);
		expect(result.auditLine).toBe(lines[1]);
		// the audit line and the error stream carry no derived value
		const values = Object.values(JSON.parse(out()).values) as { value?: string; public?: string | null }[];
		for (const value of values) {
			if (value.value) expect(err()).not.toContain(value.value);
			expect(err()).not.toContain(value.public ?? "\u0000never");
		}
	});

	it("public_only: the response has no value key anywhere", async () => {
		const { io, out, err } = makeIo(PUBLIC_REQUEST);
		expect((await serve(openSeed(seed, io), io)).exitCode).toBe(0);
		const response = JSON.parse(out());
		for (const value of Object.values(response.values) as object[]) {
			expect(Object.keys(value)).toEqual(["app", "path", "public"]);
		}
		expect(err()).toContain("public_only=true");
	});

	it("the caller's key fingerprint is in the audit line when sshd supplied SSH_USER_AUTH", async () => {
		const fp = "SHA256:uNiVztjtCs4F9tXgt6fsQvLBXBF8G+aH+cBWDfvhYR0";
		const file = tmpFile("serve-auth-info", `publickey ssh-ed25519 ${fp}\n`, 0o600);
		const harness = makeIo(REQUEST, { SSH_USER_AUTH: file });
		const line = (await serve(openSeed(seed, harness.io), harness.io)).auditLine;
		expect(line).toContain(` key=${fp} `);
		expect(line.split("\n")).toHaveLength(1);
	});

	it("--audit-file: the audit line goes to the file, appended, and NOT to stderr", async () => {
		const audit = tmpFile("audit.log", "previous line\n", 0o600);
		const { io, out, err } = makeIo(REQUEST);
		const result = await serve(openSeed(seed, io), io, { auditFile: audit });
		expect(result.exitCode).toBe(0);
		expect(out()).toBe(goldenLine());
		expect(err().trimEnd().split("\n")).toEqual([expect.stringMatching(new RegExp(`^${TEST_SEED_WARNING}`))]);
		expect(readFileSync(audit, "utf8")).toBe(
			`previous line\n${result.auditLine}\n`,
		);
		// A refused request is audited there too.
		const badRequest = makeIo("{not json", { SSH_CONNECTION: "192.0.2.10 51234 192.0.2.1 22" });
		const refused = await serve(openSeed(seed, badRequest.io), badRequest.io, { auditFile: audit });
		expect(refused.exitCode).toBe(1);
		const lines = readFileSync(audit, "utf8").trimEnd().split("\n");
		expect(lines).toHaveLength(3);
		expect(lines[2]).toMatch(
			new RegExp(`^bip85kms-fleet-audit v=\\d ts=\\S+ key=- from=192\\.0\\.2\\.10:51234 root=${TEST_ROOT_12} event=derive result=refused reason=not-json source=seed-file id=- purposes=- public_only=-$`),
		);
	});

	it("--audit-file: creates the file 0600 when missing", async () => {
		const audit = tmpPath("audit-new.log");
		const { io } = makeIo(REQUEST);
		expect((await serve(openSeed(seed, io), io, { auditFile: audit })).exitCode).toBe(0);
		expect(readFileSync(audit, "utf8")).toMatch(/^bip85kms-fleet-audit .*result=ok.*\n$/);
		expect(readFileSync(audit, "utf8")).not.toContain('"value"');
		expect(statSync(audit).mode & 0o777).toBe(0o600);
	});

	it("--audit-file: a PRE-EXISTING file that group or other can read is refused — it is an inventory of what was requested", async () => {
		for (const mode of [0o644, 0o664, 0o604, 0o666, 0o777, 0o4644]) {
			const octal = `0${(mode & 0o777).toString(8)}`;
			const audit = tmpFile(`audit-${octal}.log`, "previous line\n", mode);
			const { io, out, err } = makeIo(REQUEST);
			expect((await serve(openSeed(seed, io), io, { auditFile: audit })).exitCode, octal).toBe(1);
			expect(out(), octal).toBe("");
			expect(err(), octal).toContain(`cannot open audit file ${JSON.stringify(audit)} (it is mode ${octal}: group or other can read an inventory of what was requested — chmod 0600 it); refusing to serve unaudited\n`);
			// nothing was appended, and the operator's file was not changed behind their back
			expect(readFileSync(audit, "utf8"), octal).toBe("previous line\n");
			expect(statSync(audit).mode & 0o777, octal).toBe(mode & 0o777);
		}
		// owner-only modes pass; and the fix is exactly one chmod
		for (const mode of [0o600, 0o700]) {
			const audit = tmpFile(`audit-ok-${mode.toString(8)}.log`, "", 0o644);
			chmodSync(audit, mode);
			const { io } = makeIo(REQUEST);
			expect((await serve(openSeed(seed, io), io, { auditFile: audit })).exitCode).toBe(0);
		}
	});

	it.each([
		["a directory", () => {
			const d = tmpPath("auditdir");
			mkdirSync(d);
			return d;
		}],
		["a dangling path", () => `${tmpPath("audit-missing-dir")}/audit.log`],
		["a symlink", () => {
			const target = tmpFile("audit-target", "", 0o600);
			const link = `${target}.link`;
			symlinkSync(target, link);
			return link;
		}],
	])("refuses to serve when the audit file cannot be opened (%s): unaudited is not an option", async (_, makePath) => {
		const { io, out, err } = makeIo(REQUEST);
		const result = await serve(openSeed(seed, io), io, { auditFile: makePath() });
		expect(result.exitCode).toBe(1);
		expect(out()).toBe("");
		expect(err()).toMatch(/cannot open audit file .*refusing to serve unaudited/);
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
			expect((await serve(openSeed(seed, io), io)).exitCode).toBe(1);
			expect(out()).toBe("");
			// stderr: the published-test-seed warning, the audit line, the error line.
			const lines = err().trimEnd().split("\n");
			expect(lines).toHaveLength(3);
			expect(lines[0]).toMatch(new RegExp(`^${TEST_SEED_WARNING}`));
			expect(lines[1]).toMatch(new RegExp(`^bip85kms-fleet-audit v=1 ts=2026-12-25T17:30:00\\.000Z key=- from=- root=${TEST_ROOT_12} event=derive result=refused `));
			for (const [field, fragment] of Object.entries(audit)) expect(lines[1]).toContain(fragment);
			expect(lines[2]).toMatch(/^bip85kms: error: /);
			expect(lines[2]).toMatch(message);
			expect(err()).not.toMatch(/"value":/);
		});
	}

	it("a refusal never echoes what the caller sent", async () => {
		const secretLooking = JSON.stringify({
			scheme: "conwrt-bip85-v1",
			id: "mac:020000000001",
			purposes: ["root_pw"],
			public_only: false,
			mnemonic: "hush hush hush",
		});
		const { io, err } = makeIo(secretLooking);
		expect((await serve(openSeed(seed, io), io)).exitCode).toBe(1);
		expect(err()).not.toContain("hush");
	});

	it("refuses a terminal or closed stdin without prompting", async () => {
		const tty = makeIo(REQUEST);
		const result = await serve(openSeed(seed, tty.io), { ...tty.io, stdinIsTTY: true });
		expect(result.exitCode).toBe(1);
		expect(tty.err()).toMatch(/stdin is a terminal or closed/);
		const closed = makeIo(null);
		expect((await serve(openSeed(seed, closed.io), closed.io)).exitCode).toBe(1);
	});

	it("refuses a request whose stdin never reaches EOF", async () => {
		const harness = makeIo(null);
		harness.io.stdin = new Readable({ read() {} }); // never ends
		const started = Date.now();
		const result = await serve(openSeed(seed, harness.io), { ...harness.io, timeoutMs: 100 });
		expect(result.exitCode).toBe(1);
		expect(Date.now() - started).toBeGreaterThanOrEqual(90);
		expect(harness.err()).toMatch(/did not reach EOF within 100ms/);
		expect(harness.out()).toBe("");
	});

	it("checks the seed BEFORE reading stdin, so a misconfigured KMS fails fast", async () => {
		let touched = false;
		const harness = makeIo(null);
		const neverRead = new Readable({
			read() {
				touched = true;
			},
		});
		const result = await serve(openSeed(`${seed}.missing`, harness.io), { ...harness.io, stdin: neverRead, timeoutMs: 10_000 });
		expect(result.exitCode).toBe(1);
		expect(touched).toBe(false);
		expect(harness.err()).toMatch(/result=refused reason=seed-file-unreadable\n/);
		expect(harness.out()).toBe("");
	});

	it("refuses an insecure seed file even when the request is fine", async () => {
		const { io, out, err } = makeIo(REQUEST);
		expect((await serve(openSeed(tmpFile("serve-loose.seed", SEED, 0o644), io), io)).exitCode).toBe(1);
		expect(out()).toBe("");
		expect(err()).toMatch(/insecure .*mode 0644/);
	});

	it("every audit line carries root=<the seed's master fingerprint>; root=- means nothing was derived", async () => {
		const served = makeIo(REQUEST);
		(await serve(openSeed(seed, served.io), served.io)).auditLine;
		expect(served.err()).toContain(` key=- from=- root=${TEST_ROOT_12} event=derive result=ok source=seed-file `);
		// a refused request: the root is still the seed's — WHICH seed answered is the point
		const refusedRequest = makeIo("{not json");
		await serve(openSeed(seed, refusedRequest.io), refusedRequest.io);
		expect(refusedRequest.err()).toContain(` key=- from=- root=${TEST_ROOT_12} event=derive result=refused reason=not-json `);
		// a terminal stdin: the seed is opened FIRST, so its root is known even though no request ever arrived
		const tty = makeIo(REQUEST);
		await serve(openSeed(seed, tty.io), { ...tty.io, stdinIsTTY: true });
		expect(tty.err()).toContain(` root=${TEST_ROOT_12} event=derive result=refused reason=stdin-unavailable source=seed-file\n`);
		// no key source at all: root=- says nothing could have been derived
		const missing = makeIo(REQUEST);
		await serve(openSeed(`${seed}.missing`, missing.io), missing.io);
		expect(missing.err()).toContain(` key=- from=- root=- event=derive result=refused reason=seed-file-unreadable\n`);
		expect(missing.err()).not.toContain(TEST_ROOT_12);
		// the fingerprint is public: it never brings a value with it into the audit stream
		expect(served.err()).not.toContain('"value"');
		expect(served.err()).not.toContain(JSON.parse(served.out()).values.root_pw.value);
	});

	it("--expect-root: the fleet's fingerprint serves normally; another seed is refused BEFORE stdin is read or anything is derived", async () => {
		const right = makeIo(REQUEST);
		expect((await serve(openSeed(seed, right.io), right.io, { expectRoot: TEST_ROOT_12 })).exitCode).toBe(0);
		expect(right.out()).toBe(goldenLine());

		// The 24-word published test mnemonic: a DIFFERENT seed with a valid checksum — exactly what a wrong file or a mistyped word looks like.
		const otherSeed = tmpFile("serve-other.seed", TEST_MNEMONIC_24);
		let touched = false;
		const wrong = makeIo(null);
		const neverRead = new Readable({
			read() {
				touched = true;
			},
		});
		const result = await serve(openSeed(otherSeed, wrong.io), { ...wrong.io, stdin: neverRead, timeoutMs: 10_000 }, { expectRoot: TEST_ROOT_12 });
		expect(result.exitCode).toBe(1);
		expect(touched).toBe(false);
		expect(wrong.out()).toBe("");
		// stderr: the published-test-seed warning, ONE audit line naming the seed found, the error naming both fingerprints.
		const lines = wrong.err().trimEnd().split("\n");
		expect(lines).toHaveLength(3);
		expect(lines[0]).toMatch(new RegExp(`^${TEST_SEED_WARNING}`));
		expect(lines[1]).toBe(
			`bip85kms-fleet-audit v=1 ts=2026-12-25T17:30:00.000Z key=- from=- root=${TEST_ROOT_24} event=derive result=refused reason=root-mismatch source=seed-file`,
		);
		expect(lines[2]).toBe(
			`bip85kms: error: the seed is not the expected fleet seed: its BIP-32 master fingerprint is ${TEST_ROOT_24}, but --expect-root pins ${TEST_ROOT_12}; nothing was derived`,
		);
		expect(wrong.err()).not.toContain("abandon");
	});

	it("--expect-root as serve() takes it must be normalised: a pin that is not 8 lower-case hex is a refusal, never a silent match or miss", async () => {
		for (const pin of ["73C5DA0A", "73c5da0", "73c5da0aa", "deadbeef!", ""]) {
			const { io, out, err } = makeIo(REQUEST);
			expect((await serve(openSeed(seed, io), io, { expectRoot: pin })).exitCode, JSON.stringify(pin)).toBe(1);
			expect(out(), JSON.stringify(pin)).toBe("");
			// refused before the seed is even opened: root=-
			expect(err(), JSON.stringify(pin)).toContain(` from=- root=- event=derive result=refused reason=bad-root\n`);
			expect(err(), JSON.stringify(pin)).toMatch(/--expect-root must be exactly 8 hex digits/);
		}
	});

	it("a response that cannot be delivered (closed stdout) never yields a second audit line", async () => {
		const harness = makeIo(REQUEST);
		let auditLines = 0;
		const io = {
			...harness.io,
			stderr: {
				write: (chunk: string): void => {
					if (chunk.startsWith("bip85kms-fleet-audit")) auditLines += 1;
					harness.io.stderr.write(chunk);
				},
			},
			stdout: {
				write: (): never => {
					const error = new Error("write EPIPE") as NodeJS.ErrnoException;
					error.code = "EPIPE";
					throw error;
				},
			},
		};
		const result = await serve(openSeed(seed, io), io);
		expect(result.exitCode).toBe(1);
		expect(auditLines).toBe(1);
		expect(harness.err()).toMatch(/result=ok /);
		expect(harness.err()).toMatch(/cannot write the response \(EPIPE\)/);
	});

	it("a response whose stdout fails ASYNCHRONOUSLY — a real stream's `error` event — is handled, not crashed", async () => {
		const harness = makeIo(REQUEST);
		let auditLines = 0;
		const stdout = new Writable({
			write(_chunk, _encoding, callback) {
				const error = new Error("write EPIPE") as NodeJS.ErrnoException;
				error.code = "EPIPE";
				// As a real pipe does: the write callback reports it, and Node then emits `error` on a LATER tick — an uncaught exception unless someone listens.
				callback(error);
			},
		});
		const io = {
			...harness.io,
			stderr: {
				write: (chunk: string): void => {
					if (chunk.startsWith("bip85kms-fleet-audit")) auditLines += 1;
					harness.io.stderr.write(chunk);
				},
			},
			stdout,
		};
		const result = await serve(openSeed(seed, io), io);
		expect(result.exitCode).toBe(1);
		expect(result.auditLine).toBe("");
		expect(auditLines).toBe(1);
		const lines = harness.err().trimEnd().split("\n");
		expect(lines.filter((line) => line.startsWith("bip85kms-fleet-audit"))).toHaveLength(1);
		expect(lines.at(-1)).toBe("bip85kms: error: cannot write the response (EPIPE)");
		// one line, no stack trace, and never a value
		expect(lines).toHaveLength(3);
		expect(harness.err()).not.toMatch(/\n\s+at |Unhandled|Error: write EPIPE/);
		for (const value of Object.values(JSON.parse(goldenLine()).values) as { value?: string }[]) {
			if (value.value) expect(harness.err()).not.toContain(value.value);
		}
	});

	it("a real stream that takes the response serves normally (the delivery is awaited, not assumed)", async () => {
		const harness = makeIo(REQUEST);
		const chunks: string[] = [];
		const stdout = new Writable({
			write(chunk, _encoding, callback) {
				// asynchronous, as a pipe to sshd is
				setImmediate(() => {
					chunks.push(chunk.toString());
					callback();
				});
			},
		});
		const io = { ...harness.io, stdout };
		const result = await serve(openSeed(seed, io), io);
		expect(result.exitCode).toBe(0);
		// serve() returned only once stdout had the response
		expect(chunks.join("")).toBe(goldenLine());
		expect(harness.err()).not.toContain("cannot write");
	});

	it("closes the key source after the request, successful or not", async () => {
		const inner = openSeedFileSource(seed, { warn: () => {} });
		let closed = 0;
		const source: KeySource = {
			kind: "fake",
			rootFingerprint: inner.rootFingerprint,
			bip85Entropy: (app, params) => inner.bip85Entropy(app, params),
			nip06SecretKey: (account) => inner.nip06SecretKey(account),
			close: () => {
				closed += 1;
				inner.close();
			},
		};
		expect((await serve(() => source, makeIo(REQUEST).io)).exitCode).toBe(0);
		expect(closed).toBe(1);
		expect((await serve(() => source, makeIo("{not json").io)).exitCode).toBe(1);
		expect(closed).toBe(2);
	});
});

// --- CLI, in process ---------------------------------------------------------

describe("cli (in-process)", () => {
	const seed = tmpFile("cli.seed", SEED);
	const TEST_SEED_WARNING = "warning: the seed is a PUBLISHED BIP-39 test mnemonic";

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

	it("fleet derive accepts every legal seed length and refuses the rest", async () => {
		const requestFile = tmpFile("ok.json", REQUEST, 0o600);
		for (const words of [15, 18, 21, 24]) {
			// The BIP-39 mnemonic of 160/192/224/256 bits of 0x80 — none of them a published test mnemonic.
			const mnemonic = entropyToMnemonic(new Uint8Array((words * 4) / 3).fill(0x80), [...english]);
			const { io, out, err } = makeIo();
			expect(await main(["fleet", "derive", "--seed-file", tmpFile(`${words}.seed`, mnemonic), "--request", requestFile], io), `${words} words`).toBe(0);
			expect(out()).toMatch(/^\{"scheme":"conwrt-bip85-v1","values":\{"root_pw":/);
			// None of these is the published test mnemonic: no test-seed warning.
			expect(err()).toBe("");
		}
		const { io, out, err } = makeIo();
		expect(await main(["fleet", "derive", "--seed-file", tmpFile("13.seed", `${SEED} abandon`), "--request", requestFile], io)).toBe(1);
		expect(out()).toBe("");
		expect(err()).toMatch(/got 13 words/);
	});

	it("fleet root prints the seed's master fingerprint (public) and derives nothing", async () => {
		const plain = makeIo();
		expect(await main(["fleet", "root", "--seed-file", seed], plain.io)).toBe(0);
		expect(plain.out()).toBe(`${TEST_ROOT_12}\n`);
		const json = makeIo();
		expect(await main(["fleet", "root", "--seed-file", seed, "--json"], json.io)).toBe(0);
		expect(JSON.parse(json.out())).toEqual({ scheme: "conwrt-bip85-v1", root: TEST_ROOT_12, words: 12 });
		// the only stderr is the published-test-seed warning; no value and no mnemonic anywhere
		expect(plain.err()).toMatch(new RegExp(`^${TEST_SEED_WARNING}`));
		expect(`${plain.out()}${json.out()}${json.err()}`).not.toMatch(/"value"|abandon/);
	});

	it("--expect-root: fleet root and fleet derive refuse another seed before reading anything; the fleet's seed derives the golden; a malformed pin is a usage error", async () => {
		const other = tmpFile("cli-other.seed", TEST_MNEMONIC_24);
		const mismatchMessage = `its BIP-32 master fingerprint is ${TEST_ROOT_24}, but --expect-root pins ${TEST_ROOT_12}`;
		// fleet root
		const mismatch = makeIo();
		expect(await main(["fleet", "root", "--seed-file", other, "--expect-root", TEST_ROOT_12], mismatch.io)).toBe(1);
		expect(mismatch.out()).toBe("");
		expect(mismatch.err()).toContain(mismatchMessage);
		expect(mismatch.err()).not.toContain("abandon");
		const match = makeIo();
		// either case is accepted on the command line and normalised to the lower-case form
		expect(await main(["fleet", "root", "--seed-file", other, "--expect-root", TEST_ROOT_24.toUpperCase()], match.io)).toBe(0);
		expect(match.out()).toBe(`${TEST_ROOT_24}\n`);
		// fleet derive: refused before the REQUEST is read (stdin never touched)
		let touched = false;
		const derive = makeIo(null);
		derive.io.stdin = new Readable({
			read() {
				touched = true;
			},
		});
		expect(await main(["fleet", "derive", "--seed-file", other, "--request", "-", "--expect-root", TEST_ROOT_12], derive.io)).toBe(1);
		expect(touched).toBe(false);
		expect(derive.out()).toBe("");
		expect(derive.err()).toContain(mismatchMessage);
		expect(derive.err()).toContain("nothing was derived");
		const ok = makeIo(REQUEST);
		expect(await main(["fleet", "derive", "--seed-file", seed, "--request", "-", "--expect-root", TEST_ROOT_12], ok.io)).toBe(0);
		expect(ok.out()).toBe(goldenLine());
		// a pin that is not 8 hex digits cannot be compared: usage error, nothing read
		for (const pin of ["73c5da0", "73c5da0aa", "not-a-fingerprint", "0x73c5da0a", "73c5da0 "]) {
			const requestFile = tmpFile("pin-request.json", REQUEST, 0o600);
			const deriveUsage = makeIo();
			expect(await main(["fleet", "derive", "--seed-file", other, "--request", requestFile, "--expect-root", pin], deriveUsage.io), JSON.stringify(pin)).toBe(2);
			expect(deriveUsage.err(), JSON.stringify(pin)).toMatch(/usage error: --expect-root must be exactly 8 hex digits/);
			const serveUsage = makeIo("");
			expect(await main(["fleet", "serve", "--seed-file", seed, "--expect-root", pin], serveUsage.io), JSON.stringify(pin)).toBe(2);
			const rootUsage = makeIo();
			expect(await main(["fleet", "root", "--seed-file", seed, "--expect-root", pin], rootUsage.io), JSON.stringify(pin)).toBe(2);
			expect(`${deriveUsage.out()}${serveUsage.out()}${rootUsage.out()}`).toBe("");
		}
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
			[["fleet", "check", "--ids", tmpFile("ids-clean.jsonl", '{"id": "mac:020000000001"}\n', 0o600), "--wifi-net", "Fleet"], 2, /usage error: --wifi-net "Fleet": a network name is/],
			[["fleet", "derive", "--seed-file", seed, "--request", tmpFile("bad.json", '{"scheme":"x"}')], 1, /scheme must be/],
			[["fleet", "derive", "--seed-file", `${seed}.missing`, "--request", "-"], 1, /cannot read seed file/],
			[["fleet", "derive", "--seed-file", tmpFile("loose.seed", SEED, 0o644), "--request", tmpFile("ok2.json", REQUEST)], 1, /insecure .*mode 0644/],
			[["fleet", "serve", "--seed-file", `${seed}.missing`], 1, /cannot read seed file/],
		];
		for (const [argv, code, fragment] of cases) {
			const { io, out, err } = makeIo("");
			expect(await main(argv, io), argv.join(" ")).toBe(code);
			expect(out(), argv.join(" ")).toBe("");
			expect(err(), argv.join(" ")).toMatch(fragment);
			expect(err()).not.toMatch(/"value":/);
		}
	});

	const CLEAN = '{"id": "mac:00000001105e"}\n{"id": "mac:00000001c2b0", "idx_bump": 1}\n';

	it("fleet check: the normal path is unchanged — a clean registry with every network named exits 0 in silence", async () => {
		const clean = tmpFile("ids-clean.jsonl", CLEAN, 0o600);
		const good = makeIo();
		expect(await main(["fleet", "check", "--ids", clean, "--wifi-net", "fleet,guest"], good.io)).toBe(0);
		expect(JSON.parse(good.out())).toMatchObject({ ok: true, identifiers: 2, collisions: 0, unchecked: [] });
		expect(good.err()).toBe("");
		// from stdin, --json: the full result, still nothing on stderr
		const json = makeIo(CLEAN);
		expect(await main(["fleet", "check", "--ids", "-", "--json", "--wifi-net", "fleet,guest"], json.io)).toBe(0);
		expect(JSON.parse(json.out())).toMatchObject({ ok: true, entries: 18, unchecked: [], collisions: [] });
		expect(json.err()).toBe("");
	});

	it("fleet check: an empty registry exits 1 — an empty or failed export passes nothing", async () => {
		for (const [name, text] of [
			["an empty file", ""],
			["blank lines only", "\n\n  \n"],
		] as const) {
			const empty = tmpFile("ids-empty.jsonl", text, 0o600);
			for (const argv of [
				["fleet", "check", "--ids", empty, "--wifi-net", "fleet"],
				["fleet", "check", "--ids", empty, "--wifi-net", "fleet", "--json"],
			]) {
				const { io, out, err } = makeIo();
				expect(await main(argv, io), `${name}: ${argv.join(" ")}`).toBe(1);
				expect(out(), name).toBe("");
				expect(err(), name).toMatch(/^bip85kms: error: the registry export holds no identifiers: nothing was checked\n$/);
			}
		}
		// empty stdin is an empty registry too
		const { io, out, err } = makeIo("");
		expect(await main(["fleet", "check", "--ids", "-", "--wifi-net", "fleet"], io)).toBe(1);
		expect(out()).toBe("");
		expect(err()).toMatch(/holds no identifiers/);
	});

	it("fleet check: no --wifi-net while wifi purposes exist exits 1 and names them, with the reason", async () => {
		const clean = tmpFile("ids-clean.jsonl", CLEAN, 0o600);
		const plain = makeIo();
		expect(await main(["fleet", "check", "--ids", clean], plain.io)).toBe(1);
		// the summary is still printed — with the verdict and the gap
		expect(JSON.parse(plain.out())).toMatchObject({ ok: false, identifiers: 2, unchecked: ["wifi"], collisions: 0 });
		expect(plain.err()).toContain("NOT checked: wifi:<net> (no --wifi-net was given)");
		expect(plain.err()).toContain("the collision test covered root_pw, ssh_hostkey, wg, wg_psk, nostr, provision_key, age only");
		expect(plain.err()).toMatch(/register an identifier only on a fleet check that exits 0\n$/);
		// the machine-readable summaries say the same
		const summary = makeIo();
		expect(await main(["fleet", "check", "--ids", clean], summary.io)).toBe(1);
		expect(JSON.parse(summary.out())).toMatchObject({ ok: false, identifiers: 2, unchecked: ["wifi"], collisions: 0 });
		const full = makeIo();
		expect(await main(["fleet", "check", "--ids", clean, "--json"], full.io)).toBe(1);
		expect(JSON.parse(full.out())).toMatchObject({ ok: false, unchecked: ["wifi"], collisions: [] });
		// naming one network covers the family: the same registry now passes
		const named = makeIo();
		expect(await main(["fleet", "check", "--ids", clean, "--wifi-net", "fleet"], named.io)).toBe(0);
		expect(named.err()).toBe("");
	});

	it("fleet check: exit 1 on a planted duplicate, naming both identifiers and the purpose and the fix", async () => {
		const dirty = tmpFile("ids-dirty.jsonl", PLANTED, 0o600);
		const bad = makeIo();
		expect(await main(["fleet", "check", "--ids", dirty, "--wifi-net", "fleet"], bad.io)).toBe(1);
		// Line numbers are physical lines of the registry export.
		expect(bad.err()).toContain(
			"collision on purpose root_pw: mac:00000001105e (line 3, root_pw) and mac:00000001c2b0 (line 4, root_pw) both derive m/83696968'/707764'/20'/528090723'",
		);
		expect(bad.err()).toContain("fix: move the newer identifier to mac:00000001c2b0#1 (record idx_bump: 1)");
		expect(bad.err()).not.toContain("NOT checked"); // every family was covered: the collision is the only reason
		expect(JSON.parse(bad.out())).toMatchObject({ ok: false, unchecked: [] });
		expect(JSON.parse(bad.out()).collisions).toBe(1);
		// without the networks named the same registry reports BOTH reasons
		const both = makeIo();
		expect(await main(["fleet", "check", "--ids", dirty], both.io)).toBe(1);
		expect(both.err()).toContain("collision on purpose root_pw: mac:00000001105e");
		expect(both.err()).toContain("NOT checked: wifi:<net> (no --wifi-net was given)");
		expect(JSON.parse(both.out())).toMatchObject({ ok: false, unchecked: ["wifi"] });
	});

	it("fleet check: a Wi-Fi network named twice is a usage error — the collision test does not run, so nothing 'collides with itself'", async () => {
		const dirty = tmpFile("ids-planted.jsonl", PLANTED, 0o600);
		// However the repeat is spelled, it names the network and stops there.
		for (const [argv, twice] of [
			[["--wifi-net", "fleet", "--wifi-net", "fleet"], "fleet"],
			[["--wifi-net", "fleet,guest", "--wifi-net", "guest"], "guest"],
			[["--wifi-net", "fleet, fleet"], "fleet"],
		] as const) {
			const { io, out, err } = makeIo();
			expect(await main(["fleet", "check", "--ids", dirty, ...argv], io), argv.join(" ")).toBe(2);
			expect(out(), argv.join(" ")).toBe("");
			// One usage error, the help pointer, and NOT a collision report: before this was a usage error
			// the doubled `wifi:<net>` purpose paired every identifier with itself and advised a bump for each.
			expect(err(), argv.join(" ")).toBe(
				`bip85kms: usage error: --wifi-net names "${twice}" twice: name every Wi-Fi network once\nrun "bip85kms help" for usage\n`,
			);
		}
		// It is an argument error, settled before anything is read: not even a missing registry is reported.
		const unread = makeIo();
		expect(await main(["fleet", "check", "--ids", `${dirty}.missing`, "--wifi-net", "fleet", "--wifi-net", "fleet"], unread.io)).toBe(2);
		expect(unread.err()).not.toMatch(/cannot read/);
		// Each network named once, the same registry reports the REAL collision — still exit 1, with the fix.
		const real = makeIo();
		expect(await main(["fleet", "check", "--ids", dirty, "--wifi-net", "fleet,guest"], real.io)).toBe(1);
		expect(real.err()).toContain("collision on purpose root_pw: mac:00000001105e (line 3, root_pw) and mac:00000001c2b0 (line 4, root_pw)");
		expect(real.err()).toContain("fix: move the newer identifier to mac:00000001c2b0#1 (record idx_bump: 1)");
		expect(real.err()).not.toMatch(/usage error/);
	});

	it("help states the standards, the convention, the stateless idea, the seed lengths and that check is not part of derivation", async () => {
		for (const argv of [[], ["help"], ["help", "fleet", "check"], ["fleet", "check", "--help"], ["fleet", "serve", "--help"], ["fleet", "derive", "--help"]]) {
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
			expect(text).toContain("12, 15, 18, 21 or 24");
		}
		const check = makeIo();
		await main(["help", "fleet", "check"], check.io);
		expect(check.out()).toContain("IDENTIFIERS ONLY");
		expect(check.out()).toContain("NOT part of derivation");
		// the help says the check is the only defence, and when it exits 1
		expect(check.out()).toContain("the only defence");
		expect(check.out()).toContain("the registry holds no identifier");
		expect(check.out()).toContain('"unchecked": ["wifi"]');
		expect(check.out()).toContain("register nothing unless it exits 0");
		const index = makeIo();
		await main(["help", "fleet", "index"], index.io);
		expect(index.out()).toContain("Needs NO seed");
		const root = makeIo();
		await main(["help", "fleet", "root"], root.io);
		expect(root.out()).toContain("WELL-FORMED, not that it is the right");
		expect(root.out()).toContain("Derives nothing and reads no stdin");
		for (const argv of [["help", "fleet", "derive"], ["help", "fleet", "serve"], ["help", "fleet", "root"]]) {
			const { io, out } = makeIo();
			await main(argv, io);
			expect(out(), argv.join(" ")).toContain("--expect-root");
		}
		const serveHelp = makeIo();
		await main(["help", "fleet", "serve"], serveHelp.io);
		// The forced command is documented with an ABSOLUTE path: sshd's own PATH need not hold /usr/local/bin.
		expect(serveHelp.out()).toContain('restrict,command="/usr/local/bin/bip85kms fleet serve --expect-root <fingerprint>" ssh-ed25519 <client key>');
		expect(serveHelp.out()).not.toContain('command="bip85kms fleet serve');
		expect(serveHelp.out()).toContain("ITS OWN PATH");
		expect(serveHelp.out()).toContain("ExposeAuthInfo");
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

/**
 * Runs the CLI as a client that is GONE would leave it: the read end of
 * `closed` is destroyed on this side before the child writes. Reports what
 * the other streams carried, and whether the child died of an uncaught
 * exception: NODE_OPTIONS makes Node write a diagnostic report into
 * `reports` if it does — with stderr dead, that file is the only place a
 * crash shows.
 */
async function runCliWithClosedPipe(args: string[], closed: readonly ("stdout" | "stderr")[], reports: string, input?: string) {
	const env = { ...process.env, NODE_OPTIONS: `${process.env.NODE_OPTIONS ?? ""} --report-uncaught-exception --report-directory=${reports}`.trim() };
	const child =
		input === undefined
			? spawn(TSX, ["src/cli.ts", ...args], { cwd: REPO, stdio: ["ignore", "pipe", "pipe"], env })
			: spawn(TSX, ["src/cli.ts", ...args], { cwd: REPO, stdio: ["pipe", "pipe", "pipe"], env });
	let stdout = "";
	let stderr = "";
	child.stdout.setEncoding("utf8");
	child.stdout.on("data", (chunk: string) => {
		stdout += chunk;
	});
	child.stderr.setEncoding("utf8");
	child.stderr.on("data", (chunk: string) => {
		stderr += chunk;
	});
	// The client goes away BEFORE the child writes.
	for (const stream of closed) child[stream].destroy();
	if (input !== undefined) child.stdin?.end(input);
	const status = await new Promise<number | null>((resolve) => child.on("close", resolve));
	return { status, stdout, stderr, crashed: readdirSync(reports).length > 0 };
}

describe("cli (spawned through tsx: real argv, stdin, stdout, exit code)", () => {
	it("fleet index", () => {
		const result = runCli(["fleet", "index", "--purpose", "root_pw", "--id", "mac:020000000002"]);
		expect(result.status).toBe(0);
		expect(result.stdout).toBe("1779196156\n");
	});

	it("fleet derive reproduces the committed golden from a 0400 seed file holding the published 12-word test mnemonic", () => {
		const seed = tmpFile("spawn.seed", SEED);
		const request = tmpFile("spawn-request.json", REQUEST, 0o600);
		const result = runCli(["fleet", "derive", "--seed-file", seed, "--request", request]);
		expect(result.stderr).toMatch(/PUBLISHED BIP-39 test mnemonic/);
		expect(result.stdout).toBe(goldenLine());
		expect(result.status).toBe(0);
	});

	it("fleet serve over stdin, as a forced command would run it", () => {
		const seed = tmpFile("spawn-serve.seed", SEED);
		const result = runCli(["fleet", "serve", "--seed-file", seed], PUBLIC_REQUEST);
		expect(result.status).toBe(0);
		expect(result.stdout).toBe(goldenLine(true));
		const audit = result.stderr.split("\n").filter((line) => line.startsWith("bip85kms-fleet-audit"));
		expect(audit).toHaveLength(1);
		expect(audit[0]).toMatch(new RegExp(` key=- from=- root=${TEST_ROOT_12} event=derive result=ok source=seed-file .* public_only=true$`));
	});

	it("fleet root end to end, and a serve pinned with --expect-root", () => {
		const seed = tmpFile("spawn-pin.seed", SEED);
		const root = runCli(["fleet", "root", "--seed-file", seed]);
		expect(root.status).toBe(0);
		expect(root.stdout).toBe(`${TEST_ROOT_12}\n`);
		const pinned = runCli(["fleet", "serve", "--seed-file", seed, "--expect-root", TEST_ROOT_12], PUBLIC_REQUEST);
		expect(pinned.status).toBe(0);
		expect(pinned.stdout).toBe(goldenLine(true));
		expect(pinned.stderr.split("\n").filter((line) => line.startsWith("bip85kms-fleet-audit"))).toHaveLength(1);
		// the pin of ANOTHER seed (here: the 24-word published test mnemonic's): no response, one audit line, exit 1
		const wrongPin = runCli(["fleet", "serve", "--seed-file", seed, "--expect-root", TEST_ROOT_24], PUBLIC_REQUEST);
		expect(wrongPin.status).toBe(1);
		expect(wrongPin.stdout).toBe("");
		const audit = wrongPin.stderr.split("\n").filter((line) => line.startsWith("bip85kms-fleet-audit"));
		expect(audit).toHaveLength(1);
		expect(audit[0]).toContain(` root=${TEST_ROOT_12} event=derive result=refused reason=root-mismatch source=seed-file`);
		expect(wrongPin.stderr).toContain(`its BIP-32 master fingerprint is ${TEST_ROOT_12}, but --expect-root pins ${TEST_ROOT_24}`);
	});

	it("exits 2 on a usage error and 1 on a refusal", () => {
		expect(runCli(["fleet", "nope"]).status).toBe(2);
		expect(runCli(["fleet", "derive", "--seed-file", "/nonexistent/seed", "--request", "-"], REQUEST).status).toBe(1);
	});

	it("an undeliverable response in a real process (the client's pipe closes first): exit 1, one audit line, one line, no stack trace", async () => {
		const seed = tmpFile("spawn-epipe.seed", SEED);
		const child = spawn(TSX, ["src/cli.ts", "fleet", "serve", "--seed-file", seed], { cwd: REPO, stdio: ["pipe", "pipe", "pipe"] });
		let stderr = "";
		child.stderr.setEncoding("utf8");
		child.stderr.on("data", (chunk: string) => {
			stderr += chunk;
		});
		// The client goes away BEFORE the response is written: close the read end of its pipe now.
		child.stdout.destroy();
		child.stdin.end(REQUEST);
		const status = await new Promise<number | null>((resolve) => child.on("close", resolve));
		expect(status).toBe(1);
		const lines = stderr.trimEnd().split("\n");
		// the published-test-seed warning, exactly ONE audit line, exactly ONE error line
		expect(lines).toHaveLength(3);
		expect(lines[0]).toMatch(/^warning: the seed is a PUBLISHED BIP-39 test mnemonic/);
		expect(lines[1]).toMatch(new RegExp(`^bip85kms-fleet-audit v=1 .* root=${TEST_ROOT_12} event=derive result=ok source=seed-file `));
		expect(lines[2]).toBe("bip85kms: error: cannot write the response (EPIPE)");
		// … and NOT what an unhandled `error` event prints
		expect(stderr).not.toMatch(/Unhandled|throw er|^\s+at /m);
		for (const value of Object.values(JSON.parse(goldenLine()).values) as { value?: string }[]) {
			if (value.value) expect(stderr).not.toContain(value.value);
		}
	});

	it("another command writing to a closed stdout: one line and exit 1, no stack trace", async () => {
		const child = spawn(TSX, ["src/cli.ts", "fleet", "index", "--purpose", "root_pw", "--id", "mac:020000000002"], {
			cwd: REPO,
			stdio: ["ignore", "pipe", "pipe"],
		});
		let stderr = "";
		child.stderr.setEncoding("utf8");
		child.stderr.on("data", (chunk: string) => {
			stderr += chunk;
		});
		child.stdout.destroy();
		const status = await new Promise<number | null>((resolve) => child.on("close", resolve));
		expect(status).toBe(1);
		expect(stderr.trimEnd()).toBe("bip85kms: error: cannot write to stdout (EPIPE); the output is incomplete");
	});

	/** A fresh directory for Node's diagnostic reports (see runCliWithClosedPipe). */
	const reportsDir = (): string => {
		const reports = tmpPath("reports");
		mkdirSync(reports);
		return reports;
	};

	it("`fleet serve --help` to a closed stdout: one line and exit 1 like every other command — not an unhandled-error report", async () => {
		for (const flag of ["--help", "-h"]) {
			const run = await runCliWithClosedPipe(["fleet", "serve", flag], ["stdout"], reportsDir());
			expect(run.crashed, flag).toBe(false);
			expect(run.status, flag).toBe(1);
			expect(run.stderr.trimEnd(), flag).toBe("bip85kms: error: cannot write to stdout (EPIPE); the output is incomplete");
			expect(run.stdout, flag).toBe("");
		}
	});

	it("a stderr nobody reads any more (the client is gone) does not kill the command: exit 1, stdout holds ONLY the fingerprint — no diagnostic line in the data stream — and no crash", async () => {
		const seed = tmpFile("spawn-stderr-gone.seed", SEED);
		const run = await runCliWithClosedPipe(["fleet", "root", "--seed-file", seed], ["stderr"], reportsDir());
		// The fingerprint, and nothing else: the published-test-seed warning was lost with stderr,
		// and a report on stdout would be read as data by anything that parses it.
		expect(run.crashed).toBe(false);
		expect(run.status).toBe(1);
		expect(run.stdout).toBe(`${TEST_ROOT_12}\n`);
		expect(run.stderr).toBe("");
	});

	it("the same for `fleet derive`: stdout holds ONLY the response — a diagnostic line would be read as data; exit 1 carries the failed write", async () => {
		const seed = tmpFile("spawn-stderr-gone-derive.seed", SEED);
		const run = await runCliWithClosedPipe(["fleet", "derive", "--seed-file", seed, "--request", "-"], ["stderr"], reportsDir(), REQUEST);
		expect(run.crashed).toBe(false);
		expect(run.status).toBe(1);
		expect(run.stdout).toBe(goldenLine());
		expect(run.stderr).toBe("");
	});

	it("both pipes gone: exit 1 without a crash — the report of the failed stdout write survives the dead stderr", async () => {
		const run = await runCliWithClosedPipe(["fleet", "index", "--purpose", "root_pw", "--id", "mac:020000000002"], ["stdout", "stderr"], reportsDir());
		expect(run.crashed).toBe(false);
		expect(run.status).toBe(1);
		expect(run.stdout).toBe("");
		expect(run.stderr).toBe("");
	});

	it("fleet check exits 1 on an empty registry and when no Wi-Fi network is named; 0 only when it could check everything", () => {
		const clean = tmpFile("spawn-ids.jsonl", '{"id": "mac:020000000001"}\n', 0o600);
		const empty = runCli(["fleet", "check", "--ids", tmpFile("spawn-ids-empty.jsonl", "\n", 0o600), "--wifi-net", "fleet"]);
		expect(empty.status).toBe(1);
		expect(empty.stdout).toBe("");
		expect(empty.stderr).toMatch(/holds no identifiers: nothing was checked/);
		const unnamed = runCli(["fleet", "check", "--ids", clean]);
		expect(unnamed.status).toBe(1);
		expect(unnamed.stderr).toContain("NOT checked: wifi:<net> (no --wifi-net was given)");
		const named = runCli(["fleet", "check", "--ids", clean, "--wifi-net", "fleet"]);
		expect(named.status).toBe(0);
		expect(JSON.parse(named.stdout)).toMatchObject({ ok: true, unchecked: [] });
		expect(named.stderr).toBe("");
	});

	it("fleet check: a network named twice exits 2 with nothing on stdout; a real collision still exits 1 and is named", () => {
		const dirty = tmpFile("spawn-ids-planted.jsonl", PLANTED, 0o600);
		const twice = runCli(["fleet", "check", "--ids", dirty, "--wifi-net", "fleet", "--wifi-net", "fleet"]);
		expect(twice.status).toBe(2);
		expect(twice.stdout).toBe("");
		expect(twice.stderr).toBe('bip85kms: usage error: --wifi-net names "fleet" twice: name every Wi-Fi network once\nrun "bip85kms help" for usage\n');
		const once = runCli(["fleet", "check", "--ids", dirty, "--wifi-net", "fleet"]);
		expect(once.status).toBe(1);
		expect(once.stderr).toContain("collision on purpose root_pw: mac:00000001105e (line 3, root_pw)");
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
