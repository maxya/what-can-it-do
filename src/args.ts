/**
 * Argument parsing for the deliberately small v1 CLI surface:
 *
 *   what-can-it-do audit [--json] [--github-only] [--aws-only] [--config-only]
 *   what-can-it-do --version
 *
 * Unknown commands or flags are usage errors (exit 2). Parsing is pure: it
 * never writes to stdout/stderr and never reads the environment.
 */

export type Leg = "github" | "aws" | "config";

export interface AuditOptions {
  json: boolean;
  /** Empty means "run all three legs". Multiple --*-only flags are a union. */
  legs: Leg[];
}

export type ParseResult =
  | { ok: true; mode: "version" }
  | { ok: true; mode: "audit"; options: AuditOptions }
  | { ok: false; message: string };

export const USAGE = `what-can-it-do — blast-radius report for your coding agent

Usage:
  what-can-it-do audit [--json] [--github-only] [--aws-only] [--config-only]
  what-can-it-do --version

What audit checks (read-only):
  GitHub  token scopes, repo reach, branch protection, org admin
  AWS     identity, IAM simulation, wildcard/admin policies
  Config  fail-open approval gates, MCP credentials, gh CLI token scopes

Exit codes:
  0  no findings above LOW
  1  at least one HIGH or CRITICAL finding
  2  error (no credentials/config found, API unreachable, config unreadable)

Nothing is stored or changed. The only network calls are the GitHub and AWS
APIs you ask it to probe.`;

const LEG_FLAGS: Record<string, Leg> = {
  "--github-only": "github",
  "--aws-only": "aws",
  "--config-only": "config",
};

/**
 * Parse process arguments (without the node binary and script path).
 * `--version` is only accepted as the sole argument, matching the documented
 * surface exactly.
 */
export function parseArgs(argv: readonly string[]): ParseResult {
  if (argv.length === 0) {
    return { ok: false, message: "no command given" };
  }

  if (argv.length === 1 && argv[0] === "--version") {
    return { ok: true, mode: "version" };
  }

  if (argv[0] !== "audit") {
    return { ok: false, message: `unknown command: ${argv[0]}` };
  }

  let json = false;
  const legs = new Set<Leg>();

  for (const arg of argv.slice(1)) {
    if (arg === "--json") {
      json = true;
      continue;
    }

    const leg = LEG_FLAGS[arg];
    if (leg) {
      legs.add(leg);
      continue;
    }

    return { ok: false, message: `unknown flag: ${arg}` };
  }

  return {
    ok: true,
    mode: "audit",
    options: { json, legs: [...legs] },
  };
}
