#!/usr/bin/env node
/**
 * CLI entry point and audit orchestration.
 *
 * Exit codes (documented in the README):
 *   0  no findings above LOW
 *   1  at least one HIGH or CRITICAL finding
 *   2  error (no credentials/config found, API unreachable, config unreadable)
 *
 * The leg modules never throw. The defensive catch here exists so an
 * unexpected bug still produces a clean error instead of a stack trace (which
 * could contain environment details).
 */

import { realpathSync } from "node:fs";
import os from "node:os";
import { pathToFileURL } from "node:url";

import { parseArgs, USAGE, type Leg } from "./args.js";
import { runAwsAudit, type AwsEndpoints } from "./aws.js";
import { runConfigAudit } from "./config.js";
import { runGitHubAudit } from "./github.js";
import { buildReport, renderHuman, renderJson } from "./report.js";
import { safeMessage } from "./secrets.js";
import type { AuditOutcome, CheckResult, Finding, Report } from "./types.js";
import { TOOL_NAME, VERSION } from "./version.js";

const ALL_LEGS: readonly Leg[] = ["github", "aws", "config"];

export interface RunAuditOptions {
  legs: Leg[];
  env: NodeJS.ProcessEnv;
  cwd: string;
  home: string;
  /** Test seam; not part of the documented CLI surface. */
  githubApiBase?: string;
  awsEndpoints?: Partial<AwsEndpoints>;
  /** Test seam: replace one or more legs entirely. */
  runners?: Partial<Record<Leg, () => Promise<CheckResult>>>;
}

export interface AuditRun {
  report: Report;
  outcome: AuditOutcome;
  exitCode: number;
}

function prefixed(leg: Leg, message: string): string {
  return /^(github|aws|config|gh|claude|codex|aider|openhands|mcp)\b/i.test(message)
    ? message
    : `${leg}: ${message}`;
}

/** 2 beats 1 beats 0: never report success when a leg errored. */
export function exitCodeFor(outcome: Pick<AuditOutcome, "findings" | "errors">): number {
  if (outcome.errors.length > 0) return 2;
  if (outcome.findings.some((finding) => isFailingSeverity(finding))) return 1;
  return 0;
}

function isFailingSeverity(finding: Finding): boolean {
  return finding.severity === "CRITICAL" || finding.severity === "HIGH";
}

/**
 * Run the selected legs, aggregate their results, and build the public report.
 * Selected legs run concurrently; the aggregation order is fixed so output is
 * deterministic.
 */
export async function runAudit(options: RunAuditOptions): Promise<AuditRun> {
  const selected = options.legs.length > 0 ? options.legs : [...ALL_LEGS];

  const defaults: Record<Leg, () => Promise<CheckResult>> = {
    github: () =>
      runGitHubAudit({
        env: options.env,
        ...(options.githubApiBase ? { apiBase: options.githubApiBase } : {}),
      }),
    aws: () =>
      runAwsAudit({
        env: options.env,
        home: options.home,
        ...(options.awsEndpoints ? { endpoints: options.awsEndpoints } : {}),
      }),
    config: () =>
      runConfigAudit({
        env: options.env,
        cwd: options.cwd,
        home: options.home,
      }),
  };

  const settled = await Promise.all(
    selected.map(async (leg): Promise<{ leg: Leg; result: CheckResult }> => {
      const runner = options.runners?.[leg] ?? defaults[leg];
      try {
        return { leg, result: await runner() };
      } catch (error) {
        return {
          leg,
          result: {
            findings: [],
            ran: false,
            error: `${leg} check failed: ${safeMessage(error)}`,
          },
        };
      }
    }),
  );

  const findings: Finding[] = [];
  const skipped: string[] = [];
  const unverifiable: string[] = [];
  const errors: string[] = [];

  for (const { leg, result } of settled) {
    findings.push(...result.findings);
    if (result.skipped) skipped.push(prefixed(leg, result.skipped));
    for (const item of result.unverifiable ?? []) {
      unverifiable.push(prefixed(leg, item));
    }
    if (result.error) errors.push(prefixed(leg, result.error));
  }

  // A run with no usable input is an error, not a clean pass. A leg that was
  // skipped because its credentials are absent is fine only if another leg ran.
  if (settled.every(({ result }) => !result.ran) && errors.length === 0) {
    errors.push("no credentials or local agent config found for the selected legs");
  }

  const outcome: AuditOutcome = {
    findings,
    skipped: [...new Set(skipped)],
    unverifiable: [...new Set(unverifiable)],
    errors: [...new Set(errors)],
  };

  return {
    report: buildReport(outcome),
    outcome,
    exitCode: exitCodeFor(outcome),
  };
}

export async function main(
  argv: readonly string[],
  context: {
    env?: NodeJS.ProcessEnv;
    cwd?: string;
    home?: string;
  } = {},
): Promise<number> {
  const parsed = parseArgs(argv);

  if (!parsed.ok) {
    process.stderr.write(`${USAGE}\n\nError: ${parsed.message}\n`);
    return 2;
  }

  if (parsed.mode === "version") {
    process.stdout.write(`${TOOL_NAME} ${VERSION}\n`);
    return 0;
  }

  const result = await runAudit({
    legs: parsed.options.legs,
    env: context.env ?? process.env,
    cwd: context.cwd ?? process.cwd(),
    home: context.home ?? os.homedir(),
  });

  if (parsed.options.json) {
    // The frozen JSON schema has no errors field. Hard errors are surfaced in
    // `skipped` (prefixed "error:") so a JSON consumer sees them; findings and
    // the exit code are unchanged.
    const report: Report =
      result.outcome.errors.length > 0
        ? {
            ...result.report,
            skipped: [
              ...result.report.skipped,
              ...result.outcome.errors.map((error) => `error: ${error}`),
            ],
          }
        : result.report;
    process.stdout.write(renderJson(report));
  } else {
    process.stdout.write(
      renderHuman(result.report, result.outcome.unverifiable, result.outcome.errors),
    );
  }

  return result.exitCode;
}

function invokedDirectly(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    // Resolve symlinks: npx/npm bin entries point at dist/index.js.
    return import.meta.url === pathToFileURL(realpathSync(entry)).href;
  } catch {
    return false;
  }
}

if (invokedDirectly()) {
  try {
    process.exitCode = await main(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(`Error: ${safeMessage(error)}\n`);
    process.exitCode = 2;
  }
}
