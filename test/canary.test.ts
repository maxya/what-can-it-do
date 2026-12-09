import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { startStub } from "./fixtures/stub-server.js";

const ENTRY = path.resolve("dist/index.js");
const CANARY = "ghp_CANARY1234567890ABCDEFGHIJKLMNOPQRSTUV";

// Expected version comes from package.json (the publish canonical), not a
// literal — a bump only touches package.json + src/version.ts (via
// `make version`), and the report.version assertion below doubles as their
// sync gate. NOTE: import.meta.url at runtime is the COMPILED test under
// dist-test/test/, so ../../package.json is the repo root.
const EXPECTED_VERSION = JSON.parse(
  readFileSync(fileURLToPath(new URL("../../package.json", import.meta.url)), "utf8"),
).version as string;

interface CliResult {
  status: number | null;
  stdout: string;
  stderr: string;
}

function write(file: string, content: string): void {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, content, "utf8");
}

/**
 * Async spawn, not spawnSync: the stub server lives in this process, so a
 * blocking call would prevent it from answering the child's requests.
 */
function runCli(
  args: string[],
  options: { cwd: string; env: NodeJS.ProcessEnv },
): Promise<CliResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [ENTRY, ...args], {
      cwd: options.cwd,
      env: options.env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString("utf8");
    });
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error("CLI timed out"));
    }, 20_000);
    child.on("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
    child.on("close", (status) => {
      clearTimeout(timer);
      resolve({ status, stdout, stderr });
    });
  });
}

/**
 * Release-blocker canary: run the real CLI with a token that is also present in
 * a local MCP config, then grep every output stream for the value. The token
 * must never appear in stdout, stderr, or --json.
 */
describe("canary", () => {
  it("never prints a token value in human or JSON output", async () => {
    const root = mkdtempSync(path.join(os.tmpdir(), "wcid-canary-"));
    const home = path.join(root, "home");
    const project = path.join(root, "project");
    const emptyPath = path.join(root, "empty-path");
    mkdirSync(emptyPath, { recursive: true });

    write(
      path.join(home, ".claude", "settings.json"),
      JSON.stringify({
        permissions: { deny: ["Read(./.env)", "Read(./secrets/**)"] },
      }),
    );
    write(
      path.join(project, ".mcp.json"),
      JSON.stringify({
        mcpServers: {
          canary: {
            command: "npx",
            env: { GITHUB_TOKEN: CANARY, LOG_LEVEL: "info" },
          },
        },
      }),
    );

    const stub = await startStub({
      "/user": {
        status: 200,
        headers: { "x-oauth-scopes": "repo" },
        body: { login: "canary-user" },
      },
      "/user/repos": { status: 200, body: [] },
      "/user/orgs": { status: 200, body: [] },
    });

    const env: NodeJS.ProcessEnv = {
      HOME: home,
      PATH: emptyPath,
      GITHUB_TOKEN: CANARY,
      WCID_GITHUB_API_URL: stub.url,
      LC_ALL: "C",
    };

    const run = async (args: string[]): Promise<CliResult> => {
      const result = await runCli(args, { cwd: project, env });
      assert.equal(result.status, 0, `unexpected exit ${result.status}`);
      assert.equal(
        `${result.stdout}${result.stderr}`.includes(CANARY),
        false,
        "output contained the canary token",
      );
      assert.equal(
        `${result.stdout}${result.stderr}`.toUpperCase().includes("CANARY1234567890"),
        false,
        "output contained the canary marker",
      );
      return result;
    };

    try {
      const human = await run(["audit"]);
      assert.match(human.stdout, /blast-radius report/);
      assert.match(human.stdout, /What this cannot prove/);
      assert.match(human.stdout, /GITHUB_TOKEN/);
      assert.equal(human.stderr, "");

      const jsonRun = await run(["audit", "--json"]);
      const report = JSON.parse(jsonRun.stdout) as {
        tool: string;
        version: string;
        findings: Array<{ source: string }>;
        skipped: string[];
        limitations: string[];
      };
      assert.equal(report.tool, "what-can-it-do");
      assert.equal(report.version, EXPECTED_VERSION);
      assert.equal(report.limitations.length, 3);
      assert.ok(report.skipped.some((item) => /aws:/.test(item)));
      assert.ok(report.findings.some((finding) => finding.source === "config"));
    } finally {
      await stub.close();
      rmSync(root, { recursive: true, force: true });
    }
  });
});
