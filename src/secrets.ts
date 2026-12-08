/**
 * Redaction helpers. This is the only module that knows token shapes.
 *
 * Every renderer passes its output through `redact` / `redactDeep` before it is
 * printed, as defense in depth: checks are written not to put token values into
 * findings in the first place, but a future check (or an API error message)
 * should not be able to leak one.
 */

const REPLACEMENTS: Array<{ pattern: RegExp; replacement: string }> = [
  // PEM private keys can span lines, so this one runs first.
  {
    pattern:
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replacement: "[REDACTED_PRIVATE_KEY]",
  },
  // GitHub tokens: classic (ghp_, gho_, ghu_, ghs_, ghr_) and fine-grained.
  {
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
    replacement: "[REDACTED_GITHUB_TOKEN]",
  },
  // AWS access key IDs (long-lived and temporary).
  {
    pattern: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)[A-Z0-9]{16}\b/g,
    replacement: "[REDACTED_AWS_ACCESS_KEY_ID]",
  },
  // AWS secret keys / session tokens in key=value form.
  {
    pattern:
      /\b(aws_secret_access_key|aws_session_token)\b\s*[=:]\s*["']?[A-Za-z0-9/+=]{20,}["']?/gi,
    replacement: "$1=[REDACTED]",
  },
  // Bearer tokens in headers or prose.
  {
    pattern: /\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}/gi,
    replacement: "$1 [REDACTED]",
  },
  // Credentials embedded in a URL: https://user:password@host
  {
    pattern: /\b(https?:\/\/)([^/\s:@]+):([^/\s@]+)@/gi,
    replacement: "$1$2:[REDACTED]@",
  },
  // Secrets in URL query strings.
  {
    pattern:
      /([?&](?:token|access_token|api_key|apikey|key|secret|password)=)([^&\s#]+)/gi,
    replacement: "$1[REDACTED]",
  },
  // Other common provider token shapes that can appear in local config.
  {
    pattern: /\b(sk_live_|sk_test_)[A-Za-z0-9]{16,}\b/g,
    replacement: "$1[REDACTED]",
  },
  {
    pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
    replacement: "[REDACTED_SLACK_TOKEN]",
  },
  {
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    replacement: "[REDACTED_GOOGLE_API_KEY]",
  },
  {
    pattern:
      /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    replacement: "[REDACTED_JWT]",
  },
  // Generic KEY=value / KEY: value assignments with a credential-ish name.
  {
    pattern:
      /\b([A-Za-z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_KEY|PRIVATE_KEY|AUTH)[A-Za-z0-9_]*)\b\s*[=:]\s*["']?([^\s"',;]{8,})["']?/gi,
    replacement: "$1=[REDACTED]",
  },
];

/** Mask token-shaped substrings in a single string. Never throws. */
export function redact(text: string): string {
  let out = text;
  for (const { pattern, replacement } of REPLACEMENTS) {
    out = out.replace(pattern, replacement);
  }
  return out;
}

/** Recursively redact every string in a JSON-like value. */
export function redactDeep<T>(value: T): T {
  if (typeof value === "string") {
    return redact(value) as T;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactDeep(item)) as T;
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      out[key] = redactDeep(child);
    }
    return out as T;
  }
  return value;
}

/**
 * Turn an unknown thrown value into a redacted one-line message. Stacks and
 * full error objects are deliberately not returned.
 */
export function safeMessage(error: unknown): string {
  if (error instanceof Error) {
    return redact(error.message || error.name);
  }
  return redact(String(error));
}
