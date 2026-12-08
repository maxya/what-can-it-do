/** Shared data model for checks, findings, and the rendered report. */

/** Single source of truth for the CLI name/version (kept in sync with package.json). */
export const TOOL_NAME = "what-can-it-do";
export const VERSION = "0.1.0";

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
export type Source = "github" | "aws" | "config";

export interface Finding {
  /** Check identifier from the spec: G1–G4, A1–A2, C1–C3. */
  id: string;
  severity: Severity;
  title: string;
  /** Which token/config/API response produced this. Never contains a token value. */
  evidence: string;
  /** The smallest useful fix. */
  fix: string;
  source: Source;
}

/**
 * Every check returns one of these and never throws. The CLI aggregates them.
 *
 * - `ran`: the check had enough input (credentials/config) to do real work.
 * - `skipped`: why the whole leg did not run (for example, no AWS credentials).
 * - `unverifiable`: individual results that could not be determined (403, 429,
 *   an unreadable policy). These are reported, never silently treated as passes.
 * - `error`: a hard operational failure (API unreachable, credentials rejected).
 *   An error forces exit code 2. A corrupt config file is a finding *and* an
 *   error, because the exit-code table treats an unreadable config as an error.
 */
export interface CheckResult {
  findings: Finding[];
  ran: boolean;
  skipped?: string;
  unverifiable?: string[];
  error?: string;
}

export interface Summary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  unverifiable: number;
}

/** Shape written by `--json`; field names are frozen for 0.1.0. */
export interface Report {
  tool: string;
  version: string;
  generatedAt: string;
  summary: Summary;
  findings: Finding[];
  skipped: string[];
  limitations: string[];
}

/** Internal aggregate used to build the public Report. */
export interface AuditOutcome {
  findings: Finding[];
  skipped: string[];
  unverifiable: string[];
  errors: string[];
}

/** The closing honesty section required by the guide and README. */
export const LIMITATIONS: readonly string[] = [
  "This checks what the token CAN do, not what the agent WILL do.",
  'Fine-grained permissions need a target repo to resolve; some results are "could not determine".',
  "AWS simulation is an approximation, not proof.",
];
