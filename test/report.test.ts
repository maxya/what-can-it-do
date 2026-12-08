import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

import { parseArgs } from "../src/args.js";
import { exitCodeFor, runAudit } from "../src/index.js";
import {
  buildReport,
  renderHuman,
  renderJson,
  sortFindings,
  summarize,
} from "../src/report.js";
import { redact } from "../src/secrets.js";
import type { AuditOutcome, CheckResult, Finding } from "../src/types.js";
import { TOOL_NAME, VERSION } from "../src/version.js";

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: "G3",
    severity: "MEDIUM",
    title: "A finding",
    evidence: "Some evidence",
    fix: "A fix",
    source: "github",
    ...overrides,
  };
}

describe("report ordering and summary", () => {
  it("always renders CRITICAL before HIGH before MEDIUM before LOW", () => {
    const findings = [
      finding({ title: "low", severity: "LOW" }),
      finding({ title: "medium", severity: "MEDIUM" }),
      finding({ title: "critical", severity: "CRITICAL" }),
      finding({ title: "high", severity: "HIGH" }),
    ];

    const sorted = sortFindings(findings);
    assert.deepEqual(
      sorted.map((f) => f.title),
      ["critical", "high", "medium", "low"],
    );

    const report = buildReport({
      findings,
      skipped: [],
      unverifiable: [],
      errors: [],
    });
    assert.deepEqual(
      report.findings.map((f) => f.title),
      ["critical", "high", "medium", "low"],
    );

    const human = renderHuman(report);
    const positions = ["[CRITICAL] critical", "[HIGH] high", "[MEDIUM] medium", "[LOW] low"].map(
      (needle) => human.indexOf(needle),
    );
    assert.ok(positions.every((p) => p >= 0), "all tiers appear");
    assert.deepEqual([...positions].sort((a, b) => a - b), positions);
  });

  it("counts severities and unverifiable results", () => {
    const summary = summarize(
      [
        finding({ severity: "CRITICAL" }),
        finding({ severity: "HIGH" }),
        finding({ severity: "HIGH" }),
        finding({ severity: "LOW" }),
      ],
      3,
    );
    assert.deepEqual(summary, {
      critical: 1,
      high: 2,
      medium: 0,
      low: 1,
      unverifiable: 3,
    });
  });

  it("collapses embedded newlines so a crafted name cannot inject report lines", () => {
    const report = buildReport({
      findings: [finding({ title: "safe\n[CRITICAL] injected" })],
      skipped: [],
      unverifiable: [],
      errors: [],
    });
    const human = renderHuman(report);
    assert.equal(human.includes("\n[CRITICAL] injected"), false);
    assert.match(human, /\[MEDIUM\] safe \[CRITICAL\] injected/);
  });
});

describe("JSON report", () => {
  it("parses, matches the findings, and includes the frozen schema fields", () => {
    const outcome: AuditOutcome = {
      findings: [finding({ id: "G1", severity: "HIGH", title: "A scope" })],
      skipped: ["aws: no credentials"],
      unverifiable: ["github: protection check"],
      errors: [],
    };
    const report = buildReport(outcome, "2026-12-08T00:00:00.000Z");
    const parsed = JSON.parse(renderJson(report)) as Record<string, unknown>;

    assert.equal(parsed.tool, TOOL_NAME);
    assert.equal(parsed.version, VERSION);
    assert.equal(parsed.generatedAt, "2026-12-08T00:00:00.000Z");
    assert.deepEqual(parsed.summary, {
      critical: 0,
      high: 1,
      medium: 0,
      low: 0,
      unverifiable: 1,
    });
    assert.equal(Array.isArray(parsed.findings), true);
    assert.equal((parsed.findings as Finding[])[0]?.id, "G1");
    assert.deepEqual(parsed.skipped, ["aws: no credentials"]);
    assert.equal(Array.isArray(parsed.limitations), true);
    assert.equal((parsed.limitations as string[]).length, 3);
  });

  it("includes the limitations in the human report too", () => {
    const report = buildReport({
      findings: [],
      skipped: [],
      unverifiable: [],
      errors: [],
    });
    const human = renderHuman(report);
    assert.match(human, /What this cannot prove/);
    assert.match(human, /checks what the token CAN do, not what the agent WILL do/);
    assert.match(human, /fine-grained permissions/i);
    assert.match(human, /AWS simulation is an approximation/);
  });
});

describe("redaction", () => {
  it("removes GitHub, AWS, bearer, URL, and assignment secrets", () => {
    const github = "ghp_" + "A".repeat(36);
    const aws = "AKIA" + "B".repeat(16);
    const text = [
      `token ${github}`,
      `key ${aws}`,
      "Authorization: Bearer abcdefghijklmnop",
      "https://user:hunter2@example.com/path",
      "https://example.com/?access_token=supersecret",
      "AWS_SECRET_ACCESS_KEY=abcdefghijklmnopqrstuvwxyz",
      "-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----",
    ].join("\n");

    const redacted = redact(text);
    for (const secret of [
      github,
      aws,
      "abcdefghijklmnop",
      "hunter2",
      "supersecret",
      "abcdefghijklmnopqrstuvwxyz",
      "MIIabc",
    ]) {
      assert.equal(redacted.includes(secret), false, `leaked ${secret}`);
    }
    assert.match(redacted, /\[REDACTED/);
  });

  it("redacts secrets in every renderer", () => {
    const github = "ghp_" + "C".repeat(36);
    const report = buildReport({
      findings: [
        finding({
          title: `Token ${github}`,
          evidence: `Saw ${github}`,
          fix: `Rotate ${github}`,
        }),
      ],
      skipped: [`leg failed with ${github}`],
      unverifiable: [],
      errors: [],
    });

    const outputs = [renderHuman(report), renderJson(report)];
    for (const output of outputs) {
      assert.equal(output.includes(github), false);
    }
  });
});

describe("CLI arguments", () => {
  it("prints version only for the exact top-level flag", () => {
    assert.deepEqual(parseArgs(["--version"]), { ok: true, mode: "version" });
  });

  it("rejects no command, unknown commands, and unknown flags", () => {
    assert.equal(parseArgs([]).ok, false);
    assert.equal(parseArgs(["nope"]).ok, false);
    assert.equal(parseArgs(["audit", "--bogus"]).ok, false);
    assert.equal(parseArgs(["audit", "--version"]).ok, false);
  });

  it("defaults to all legs and unions multiple --*-only flags", () => {
    assert.deepEqual(parseArgs(["audit"]), {
      ok: true,
      mode: "audit",
      options: { json: false, legs: [] },
    });
    assert.deepEqual(parseArgs(["audit", "--json", "--aws-only", "--config-only"]), {
      ok: true,
      mode: "audit",
      options: { json: true, legs: ["aws", "config"] },
    });
  });
});

describe("version constant", () => {
  it("matches package.json", () => {
    const pkg = JSON.parse(readFileSync("package.json", "utf8")) as {
      name: string;
      version: string;
    };
    assert.equal(pkg.name, TOOL_NAME);
    assert.equal(pkg.version, VERSION);
  });
});

function check(overrides: Partial<CheckResult> = {}): CheckResult {
  return { findings: [], ran: true, ...overrides };
}

describe("audit aggregation and exit codes", () => {
  it("returns 0 for no findings or LOW findings only", async () => {
    const result = await runAudit({
      legs: ["github", "aws", "config"],
      env: {},
      cwd: "/tmp",
      home: "/tmp",
      runners: {
        github: async () => check({ findings: [finding({ severity: "LOW" })] }),
        aws: async () => check({ ran: false, skipped: "no AWS credentials found" }),
        config: async () => check(),
      },
    });
    assert.equal(result.exitCode, 0);
    assert.match(result.report.skipped.join("\n"), /aws: no AWS credentials found/);
  });

  it("returns 1 for HIGH and CRITICAL findings", async () => {
    const result = await runAudit({
      legs: ["config"],
      env: {},
      cwd: "/tmp",
      home: "/tmp",
      runners: {
        config: async () =>
          check({
            findings: [
              finding({ severity: "MEDIUM" }),
              finding({ severity: "HIGH" }),
              finding({ severity: "CRITICAL" }),
            ],
          }),
      },
    });
    assert.equal(result.exitCode, 1);
    assert.equal(result.report.findings[0]?.severity, "CRITICAL");
  });

  it("returns 2 when a leg errors, even if it also has findings", async () => {
    const result = await runAudit({
      legs: ["config"],
      env: {},
      cwd: "/tmp",
      home: "/tmp",
      runners: {
        config: async () =>
          check({
            findings: [finding({ severity: "CRITICAL" })],
            error: "OpenHands settings corrupt",
          }),
      },
    });
    assert.equal(result.exitCode, 2);
    assert.match(result.outcome.errors.join("\n"), /OpenHands settings corrupt/);
  });

  it("returns 2 when no selected leg found usable input", async () => {
    const result = await runAudit({
      legs: ["github", "aws", "config"],
      env: {},
      cwd: "/tmp",
      home: "/tmp",
      runners: {
        github: async () => check({ ran: false, skipped: "no GitHub token" }),
        aws: async () => check({ ran: false, skipped: "no AWS credentials" }),
        config: async () => check({ ran: false, skipped: "no config" }),
      },
    });
    assert.equal(result.exitCode, 2);
    assert.match(result.outcome.errors.join("\n"), /no credentials or local agent config/);
  });

  it("caps the exit code at 0 when another leg ran and has no findings", async () => {
    const result = await runAudit({
      legs: ["github", "aws"],
      env: {},
      cwd: "/tmp",
      home: "/tmp",
      runners: {
        github: async () => check(),
        aws: async () => check({ ran: false, skipped: "no AWS credentials" }),
      },
    });
    assert.equal(result.exitCode, 0);
  });

  it("is a pure precedence rule: errors > failing findings > clean", () => {
    assert.equal(exitCodeFor({ findings: [], errors: ["boom"] }), 2);
    assert.equal(exitCodeFor({ findings: [finding({ severity: "CRITICAL" })], errors: [] }), 1);
    assert.equal(exitCodeFor({ findings: [finding({ severity: "LOW" })], errors: [] }), 0);
  });
});
