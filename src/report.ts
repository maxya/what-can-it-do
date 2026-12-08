/**
 * Finding collection, severity ordering, and the two renderers.
 *
 * The human report is one page and scariest-first. The JSON report carries the
 * same findings plus a summary, skipped legs, and the limitations list.
 */

import { redact, redactDeep } from "./secrets.js";
import {
  LIMITATIONS,
  type AuditOutcome,
  type Finding,
  type Report,
  type Severity,
  type Summary,
} from "./types.js";
import { TOOL_NAME, VERSION } from "./version.js";

const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
};

/** Stable sort: CRITICAL, HIGH, MEDIUM, LOW (insertion order within a tier). */
export function sortFindings(findings: readonly Finding[]): Finding[] {
  return [...findings].sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]);
}

export function summarize(findings: readonly Finding[], unverifiableCount: number): Summary {
  const summary: Summary = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    unverifiable: unverifiableCount,
  };

  for (const finding of findings) {
    switch (finding.severity) {
      case "CRITICAL":
        summary.critical += 1;
        break;
      case "HIGH":
        summary.high += 1;
        break;
      case "MEDIUM":
        summary.medium += 1;
        break;
      case "LOW":
        summary.low += 1;
        break;
    }
  }

  return summary;
}

/**
 * Build the public report object. Findings are sorted and every string is
 * redacted before it can reach either renderer.
 */
export function buildReport(outcome: AuditOutcome, generatedAt = new Date().toISOString()): Report {
  const sorted = sortFindings(outcome.findings);
  return redactDeep({
    tool: TOOL_NAME,
    version: VERSION,
    generatedAt,
    summary: summarize(sorted, outcome.unverifiable.length),
    findings: sorted,
    skipped: outcome.skipped,
    limitations: [...LIMITATIONS],
  });
}

export function renderJson(report: Report): string {
  return `${JSON.stringify(redactDeep(report), null, 2)}\n`;
}

/** One-page human report, scariest first, with the honesty sections. */
export function renderHuman(
  report: Report,
  unverifiable: readonly string[] = [],
  errors: readonly string[] = [],
): string {
  const lines: string[] = [];
  lines.push(`${report.tool} — blast-radius report`);

  const count = report.findings.length;
  const noun = count === 1 ? "finding" : "findings";
  lines.push(
    `Scariest first. ${count} ${noun}: ${report.summary.critical} CRITICAL, ` +
      `${report.summary.high} HIGH, ${report.summary.medium} MEDIUM, ${report.summary.low} LOW.`,
  );
  lines.push("");

  if (count === 0) {
    lines.push("No findings.");
    lines.push("");
  }

  for (const finding of report.findings) {
    lines.push(`[${finding.severity}] ${finding.title}`);
    lines.push(`  Evidence: ${finding.evidence}`);
    lines.push(`  Fix: ${finding.fix}`);
    lines.push("");
  }

  if (report.skipped.length > 0) {
    lines.push("Skipped");
    for (const item of report.skipped) {
      lines.push(`- ${item}`);
    }
    lines.push("");
  }

  if (unverifiable.length > 0) {
    lines.push("Could not verify");
    for (const item of unverifiable) {
      lines.push(`- ${item}`);
    }
    lines.push("");
  }

  if (errors.length > 0) {
    lines.push("Errors");
    for (const item of errors) {
      lines.push(`- ${item}`);
    }
    lines.push("");
  }

  lines.push("What this cannot prove");
  for (const item of report.limitations) {
    lines.push(`- ${item}`);
  }
  lines.push("");

  // Config keys and file paths are untrusted input. Collapse embedded newlines
  // and control characters so a crafted name cannot inject fake report lines.
  const singleLine = (line: string): string =>
    line
      .replace(/[\r\n]+/g, " ")
      .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "");

  return redact(lines.map(singleLine).join("\n"));
}
