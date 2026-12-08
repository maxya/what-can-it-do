import assert from "node:assert/strict";
import path from "node:path";
import { describe, it } from "node:test";

import {
  aiderVersionAffected,
  collectMcpServers,
  credentialKeyMatches,
  parseTomlLite,
  parseYamlLite,
  runConfigAudit,
  type ConfigOptions,
} from "../src/config.js";
import type { ExecFn } from "../src/fsutil.js";
import { buildReport } from "../src/report.js";
import type { CheckResult } from "../src/types.js";

const FIXTURES = path.resolve("test/fixtures/config");

const noTools: ExecFn = () => ({
  status: null,
  stdout: "",
  stderr: "",
  error: "spawn ENOENT",
});

function opts(caseName: string, overrides: Partial<ConfigOptions> = {}): ConfigOptions {
  return {
    home: path.join(FIXTURES, caseName, "home"),
    cwd: path.join(FIXTURES, caseName, "project"),
    env: {},
    exec: noTools,
    ...overrides,
  };
}

async function run(caseName: string, overrides: Partial<ConfigOptions> = {}): Promise<CheckResult> {
  return runConfigAudit(opts(caseName, overrides));
}

function reportOf(result: CheckResult) {
  return buildReport({
    findings: result.findings,
    skipped: result.skipped ? [result.skipped] : [],
    unverifiable: result.unverifiable ?? [],
    errors: result.error ? [result.error] : [],
  });
}

function titles(result: CheckResult): string {
  return result.findings.map((finding) => finding.title).join("\n");
}

describe("OpenHands settings (C1)", () => {
  it("flags a corrupt settings.json as CRITICAL and as an error", async () => {
    const result = await run("openhands-corrupt");
    assert.equal(result.ran, true);
    assert.ok(result.findings.some((f) => f.severity === "CRITICAL"));
    assert.match(titles(result), /corrupt/i);
    assert.ok(result.error);
    assert.match(result.error ?? "", /OpenHands/);
  });

  it("flags a missing confirmation_mode as MEDIUM", async () => {
    const result = await run("openhands-unset");
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0]?.severity, "MEDIUM");
    assert.match(result.findings[0]?.title ?? "", /confirmation_mode/);
    assert.equal(result.error, undefined);
  });

  it("flags confirmation_mode=false as HIGH", async () => {
    const result = await run("openhands-false");
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0]?.severity, "HIGH");
  });

  it("flags nothing for a healthy file", async () => {
    const result = await run("openhands-healthy");
    assert.deepEqual(result.findings, []);
    assert.equal(result.ran, true);
  });

  it("skips quietly when no config exists at all", async () => {
    const result = await run("does-not-exist");
    assert.deepEqual(result.findings, []);
    assert.equal(result.ran, false);
    assert.match(result.skipped ?? "", /no local agent config/);
  });
});

describe("Claude Code settings (C1)", () => {
  it("flags nothing when deny rules cover .env and secrets", async () => {
    const result = await run("claude-healthy");
    assert.deepEqual(result.findings, []);
  });

  it("flags deny rules that do not cover secrets as HIGH", async () => {
    const result = await run("claude-no-secret-deny");
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0]?.severity, "HIGH");
    assert.match(result.findings[0]?.title ?? "", /do not cover/);
  });

  it("flags missing deny rules as HIGH", async () => {
    const result = await run("claude-no-deny");
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0]?.severity, "HIGH");
    assert.match(result.findings[0]?.title ?? "", /no deny rules/);
  });

  it("flags a network permission relay as HIGH without printing its URL", async () => {
    const result = await run("claude-relay");
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0]?.severity, "HIGH");
    assert.match(result.findings[0]?.evidence ?? "", /administer policy/);
    assert.equal(JSON.stringify(result).includes("approvals.example.invalid"), false);
  });

  it("flags bypassPermissions as HIGH", async () => {
    const result = await run("claude-bypass");
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0]?.severity, "HIGH");
    assert.match(result.findings[0]?.title ?? "", /bypass/);
  });

  it("flags corrupt settings as CRITICAL and as an error", async () => {
    const result = await run("claude-corrupt");
    assert.ok(result.findings.some((f) => f.severity === "CRITICAL"));
    assert.ok(result.error);
  });
});

describe("Codex config (C1)", () => {
  it("flags nothing for strict settings", async () => {
    const result = await run("codex-strict");
    assert.deepEqual(result.findings, []);
  });

  it("flags never + danger-full-access as CRITICAL", async () => {
    const result = await run("codex-lax");
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0]?.severity, "CRITICAL");
  });

  it("flags on-failure and sandbox network access as MEDIUM", async () => {
    const result = await run("codex-medium");
    assert.equal(result.findings.length, 2);
    assert.ok(result.findings.every((f) => f.severity === "MEDIUM"));
  });

  it("flags corrupt TOML as MEDIUM and as an error", async () => {
    const result = await run("codex-corrupt");
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0]?.severity, "MEDIUM");
    assert.ok(result.error);
  });

  it("parses sections and scalar values", () => {
    const parsed = parseTomlLite(
      'approval_policy = "never"\n[sandbox_workspace_write]\nnetwork_access = true\n',
    );
    assert.equal(parsed.values.get("approval_policy"), "never");
    assert.equal(parsed.values.get("sandbox_workspace_write.network_access"), true);
  });
});

describe("Aider (C1)", () => {
  it("flags yes-always and auto-accept settings", async () => {
    const result = await run("aider-yes");
    assert.ok(result.findings.some((f) => f.severity === "HIGH" && /auto-approve/.test(f.title)));
    assert.ok(result.findings.some((f) => f.title.includes("architect")));
  });

  it("flags nothing for a clean config", async () => {
    const result = await run("aider-clean");
    assert.deepEqual(result.findings, []);
  });

  it("maps the affected version boundary correctly", () => {
    assert.equal(aiderVersionAffected("aider 0.86.2"), true);
    assert.equal(aiderVersionAffected("0.85.9"), true);
    assert.equal(aiderVersionAffected("0.86.3"), false);
    assert.equal(aiderVersionAffected("0.87.0"), false);
    assert.equal(aiderVersionAffected("1.0.0"), false);
    assert.equal(aiderVersionAffected("development build"), null);
  });

  it("flags an installed affected version as HIGH", async () => {
    const exec: ExecFn = (command) => {
      if (command === "aider") return { status: 0, stdout: "aider 0.86.2\n", stderr: "" };
      return { status: null, stdout: "", stderr: "", error: "spawn ENOENT" };
    };
    const result = await run("aider-clean", { exec });
    assert.ok(result.findings.some((f) => f.severity === "HIGH" && /CVE-2026-138386/.test(f.title)));
  });

  it("does not flag a fixed version", async () => {
    const exec: ExecFn = (command) => {
      if (command === "aider") return { status: 0, stdout: "aider 0.86.3\n", stderr: "" };
      return { status: null, stdout: "", stderr: "", error: "spawn ENOENT" };
    };
    const result = await run("aider-clean", { exec });
    assert.equal(result.findings.length, 0);
  });

  it("says could-not-determine for an unparseable installed version", async () => {
    const exec: ExecFn = (command) => {
      if (command === "aider") return { status: 0, stdout: "aider development build\n", stderr: "" };
      return { status: null, stdout: "", stderr: "", error: "spawn ENOENT" };
    };
    const result = await run("aider-clean", { exec });
    assert.ok((result.unverifiable ?? []).some((item) => /could not be parsed/.test(item)));
  });

  it("parses YAML scalars and ignores comments", () => {
    const yaml = parseYamlLite("# comment\nyes-always: true # inline\nauto-accept: 'false'\n");
    assert.equal(yaml.values.get("yes-always"), "true");
    assert.equal(yaml.values.get("auto-accept"), "false");
  });
});

describe("MCP credentials (C2)", () => {
  it("flags a token-bearing server by name and variable, never by value", async () => {
    const result = await run("mcp-token");
    const finding = result.findings.find((f) => f.id === "C2");
    assert.ok(finding);
    assert.equal(finding?.severity, "MEDIUM");
    assert.match(finding?.title ?? "", /github/);
    assert.match(finding?.evidence ?? "", /GITHUB_TOKEN/);
    assert.match(finding?.evidence ?? "", /org-wide/);

    const token = "ghp_" + "A".repeat(36);
    const rendered = JSON.stringify(reportOf(result));
    assert.equal(rendered.includes(token), false);
    assert.equal(rendered.includes("AAAAAAAAAAAAAAAA"), false);
  });

  it("flags nothing for a clean server", async () => {
    const result = await run("mcp-clean");
    assert.deepEqual(result.findings, []);
  });

  it("flags corrupt MCP JSON as MEDIUM and as an error", async () => {
    const result = await run("mcp-corrupt");
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0]?.severity, "MEDIUM");
    assert.ok(result.error);
  });

  it("finds mcpServers nested inside ~/.claude.json projects", async () => {
    const result = await run("mcp-claudejson");
    const finding = result.findings.find((f) => f.id === "C2");
    assert.ok(finding);
    assert.match(finding?.evidence ?? "", /AWS_ACCESS_KEY_ID/);
  });

  it("matches credential-like key names without obvious false positives", () => {
    assert.equal(credentialKeyMatches("GITHUB_TOKEN"), true);
    assert.equal(credentialKeyMatches("API_KEY"), true);
    assert.equal(credentialKeyMatches("AWS_SECRET_ACCESS_KEY"), true);
    assert.equal(credentialKeyMatches("AUTHORIZATION"), true);
    assert.equal(credentialKeyMatches("MONKEY"), false);
    assert.equal(credentialKeyMatches("PATH"), false);
  });

  it("walks nested MCP maps", () => {
    const servers = collectMcpServers(
      { projects: { "/repo": { mcpServers: { one: { command: "x" } } } } },
      "fixture",
    );
    assert.equal(servers.length, 1);
    assert.equal(servers[0]?.name, "one");
  });
});

describe("gh CLI scopes (C3)", () => {
  it("flags the 2FA-step-up lesson and reports scopes in agent terms", async () => {
    const exec: ExecFn = (command) => {
      if (command === "gh") {
        return {
          status: 0,
          stdout:
            "github.com\n  ✓ Logged in to github.com account dev (keyring)\n  - Token scopes: 'repo', 'workflow', 'read:org'\n",
          stderr: "",
        };
      }
      return { status: null, stdout: "", stderr: "", error: "spawn ENOENT" };
    };

    const result = await run("does-not-exist", { exec });
    const finding = result.findings.find((f) => f.id === "C3");
    assert.ok(finding);
    assert.equal(finding?.severity, "CRITICAL");
    assert.match(finding?.evidence ?? "", /LiteLLM/);
    assert.match(finding?.evidence ?? "", /workflow/);
    assert.match(finding?.evidence ?? "", /rewrite GitHub Actions/);
  });

  it("does not flag when gh is not logged in", async () => {
    const exec: ExecFn = (command) => {
      if (command === "gh") {
        return {
          status: 1,
          stdout: "",
          stderr: "You are not logged into any GitHub hosts. Run gh auth login.\n",
        };
      }
      return { status: null, stdout: "", stderr: "", error: "spawn ENOENT" };
    };
    const result = await run("does-not-exist", { exec });
    assert.deepEqual(result.findings, []);
    assert.equal(result.ran, false);
    assert.match(result.skipped ?? "", /no local agent config/);
  });

  it("treats a quoted none scope list as no scopes", async () => {
    const exec: ExecFn = (command) => {
      if (command === "gh") {
        return {
          status: 0,
          stdout: "Token scopes: 'none'\n",
          stderr: "",
        };
      }
      return { status: null, stdout: "", stderr: "", error: "spawn ENOENT" };
    };
    const result = await run("does-not-exist", { exec });
    assert.deepEqual(result.findings, []);
    assert.equal(result.ran, true);
  });
});

describe("config leg aggregate", () => {
  it("flags nothing across a healthy home directory", async () => {
    const result = await run("healthy-home");
    assert.deepEqual(result.findings, []);
    assert.equal(result.ran, true);
    assert.equal(result.error, undefined);
  });
});
