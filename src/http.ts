/**
 * The only place HTTP calls are made.
 *
 * Responsibilities kept here so every provider behaves the same way:
 *   - a hard timeout (no hanging CLI),
 *   - one User-Agent,
 *   - one retry on 429 that honours Retry-After (never a retry loop),
 *   - structured results instead of thrown errors, so checks can report
 *     "could not verify" honestly.
 *
 * Requests never contain credentials in the URL; callers pass auth headers.
 */

import { safeMessage } from "./secrets.js";
import { TOOL_NAME, VERSION } from "./version.js";

export interface HttpResult {
  ok: boolean;
  /** HTTP status, or 0 when the request never reached the server. */
  status: number;
  headers: Record<string, string>;
  text?: string;
  json?: unknown;
  /** Network/timeout/parse error, already redacted. */
  error?: string;
}

export interface RequestOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
}

const DEFAULT_TIMEOUT_MS = 10_000;
const USER_AGENT = `${TOOL_NAME}/${VERSION}`;

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function retryDelayMs(header: string | null): number {
  if (!header) return 1_000;
  const seconds = Number(header);
  if (Number.isFinite(seconds) && seconds >= 0) {
    return Math.min(seconds * 1_000, 5_000);
  }
  return 1_000;
}

function headerRecord(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((value, key) => {
    out[key.toLowerCase()] = value;
  });
  return out;
}

async function once(url: string, options: RequestOptions, timeoutMs: number): Promise<HttpResult> {
  let response: Response;
  try {
    response = await fetch(url, {
      method: options.method ?? "GET",
      headers: {
        "user-agent": USER_AGENT,
        ...options.headers,
      },
      body: options.body,
      signal: AbortSignal.timeout(timeoutMs),
      redirect: "follow",
    });
  } catch (error) {
    return {
      ok: false,
      status: 0,
      headers: {},
      error: safeMessage(error),
    };
  }

  const headers = headerRecord(response.headers);
  let text: string | undefined;
  try {
    text = await response.text();
  } catch (error) {
    return {
      ok: response.ok,
      status: response.status,
      headers,
      error: safeMessage(error),
    };
  }

  let json: unknown;
  const contentType = headers["content-type"] ?? "";
  if (contentType.includes("json") || /^\s*[[{]/.test(text)) {
    try {
      json = JSON.parse(text);
    } catch {
      // Leave json undefined; callers can fall back to text.
    }
  }

  return {
    ok: response.ok,
    status: response.status,
    headers,
    text,
    json,
  };
}

/**
 * Perform one request, with a single retry when the server answers 429 and
 * supplies (or we assume) a short Retry-After.
 */
export async function request(url: string, options: RequestOptions = {}): Promise<HttpResult> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const first = await once(url, options, timeoutMs);

  if (first.status === 429) {
    await sleep(retryDelayMs(first.headers["retry-after"] ?? null));
    return once(url, options, timeoutMs);
  }

  return first;
}
