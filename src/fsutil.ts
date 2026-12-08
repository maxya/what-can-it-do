/**
 * Safe file reads and process probes.
 *
 * Missing files are a normal "not found", unreadable/corrupt files are returned
 * as structured errors, and nothing in here throws. Callers decide whether a
 * problem is a finding, a skip, or a hard error — but they never get a silent
 * pass.
 */

import { spawnSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { safeMessage } from "./secrets.js";

export type TextReadResult =
  | { status: "ok"; path: string; content: string }
  | { status: "missing"; path: string }
  | { status: "error"; path: string; error: string };

export type JsonReadResult =
  | { status: "ok"; path: string; value: unknown; content: string }
  | { status: "missing"; path: string }
  | { status: "error"; path: string; error: string }
  | { status: "invalid"; path: string; error: string; content: string };

function isMissing(error: unknown): boolean {
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  return code === "ENOENT" || code === "ENOTDIR";
}

export async function readTextFile(path: string): Promise<TextReadResult> {
  try {
    const content = await readFile(path, "utf8");
    return { status: "ok", path, content };
  } catch (error) {
    if (isMissing(error)) {
      return { status: "missing", path };
    }
    return { status: "error", path, error: safeMessage(error) };
  }
}

/** Read and parse JSON. A parse failure is reported as `invalid`, not thrown. */
export async function readJsonFile(path: string): Promise<JsonReadResult> {
  const read = await readTextFile(path);
  if (read.status !== "ok") {
    return read;
  }

  const content = read.content.replace(/^\uFEFF/, "");
  try {
    return { status: "ok", path, value: JSON.parse(content), content };
  } catch (error) {
    return { status: "invalid", path, error: safeMessage(error), content };
  }
}

export interface ExecResult {
  status: number | null;
  stdout: string;
  stderr: string;
  error?: string;
}

export type ExecFn = (command: string, args: string[], env: NodeJS.ProcessEnv) => ExecResult;

/**
 * Run a short-lived local command. Used only to ask installed tools for their
 * version/status (aider, pip, gh); never used to modify anything.
 */
export function runCommand(
  command: string,
  args: string[],
  env: NodeJS.ProcessEnv,
  timeoutMs = 5_000,
): ExecResult {
  try {
    const result = spawnSync(command, args, {
      encoding: "utf8",
      timeout: timeoutMs,
      env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    return {
      status: result.status,
      stdout: result.stdout ?? "",
      stderr: result.stderr ?? "",
      ...(result.error ? { error: safeMessage(result.error) } : {}),
    };
  } catch (error) {
    return { status: null, stdout: "", stderr: "", error: safeMessage(error) };
  }
}
