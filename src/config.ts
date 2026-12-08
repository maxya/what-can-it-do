/**
 * Config leg: C1–C3.
 *
 * Everything here is parse-only. Missing files are skipped quietly; an
 * unreadable or corrupt file is a finding (and, for the exit-code table, an
 * error) — never a silent pass. That distinction is the OpenHands lesson.
 *
 * Path assumptions (not spelled out by the guide):
 *   - OpenHands settings live in ~/.openhands/settings.json, a project
 *     .openhands/settings.json, or ~/.config/openhands/settings.json.
 *   - Codex reads ~/.codex/config.toml.
 *   - Claude Code reads ~/.claude/settings.json, .claude/settings.json, and
 *     .claude/settings.local.json.
 * These are the common locations; adding more is cheap and does not change the
 * CLI surface.
 */

import path from "node:path";

import { readJsonFile, readTextFile, runCommand, type ExecFn } from "./fsutil.js";
import { mapScope } from "./github.js";
import type { CheckResult, Finding, Severity } from "./types.js";

const AIDER_AFFECTED_MAX: readonly [number, number, number] = [0, 86, 2];

export interface ConfigOptions {
  cwd: string;
  home: string;
  env: NodeJS.ProcessEnv;
  exec?: ExecFn;
}

interface State {
  findings: Finding[];
  unverifiable: string[];
  errors: string[];
  /** Any local agent config or installed/inspected agent tooling was found. */
  foundSomething: boolean;
}

interface LoadedSettings {
  path: string;
  value: Record<string, unknown>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return isRecord(value) ? value : null;
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function unique(items: string[]): string[] {
  return [...new Set(items)];
}

function addFinding(
  state: State,
  id: string,
  severity: Severity,
  title: string,
  evidence: string,
  fix: string,
): void {
  state.findings.push({ id, severity, title, evidence, fix, source: "config" });
}

function addError(state: State, message: string): void {
  if (!state.errors.includes(message)) state.errors.push(message);
}

function addUnverifiable(state: State, message: string): void {
  if (!state.unverifiable.includes(message)) state.unverifiable.push(message);
}

function dedupPaths(paths: string[]): string[] {
  return [...new Set(paths.map((item) => path.resolve(item)))];
}

// ---------------------------------------------------------------------------
// Claude Code (C1)
// ---------------------------------------------------------------------------

const SECRET_PATH_PATTERN =
  /(?:\.env|secret|credential|id_rsa|id_ed25519|\.ssh|\.aws|\.npmrc|\.netrc|\.pem|\.key|token)/i;

function permissionEntryText(entry: unknown): string {
  if (typeof entry === "string") return entry;
  if (Array.isArray(entry)) return entry.map(permissionEntryText).join(" ");
  if (isRecord(entry)) {
    return Object.values(entry).map(permissionEntryText).join(" ");
  }
  return "";
}

function collectDenyEntries(settings: LoadedSettings): string[] {
  const permissions = asRecord(settings.value.permissions);
  const deny = permissions?.deny;
  if (!Array.isArray(deny)) return [];
  return deny.map(permissionEntryText).filter((text) => text.length > 0);
}

function permissionMode(settings: LoadedSettings): string | undefined {
  const permissions = asRecord(settings.value.permissions);
  return (
    asString(permissions?.defaultMode) ??
    asString(settings.value.defaultMode) ??
    asString(settings.value.permissionMode)
  );
}

/** Find a URL or HTTP hook anywhere under the hooks object. */
function hasNetworkHook(value: unknown, depth = 0): boolean {
  if (depth > 8) return false;
  if (typeof value === "string") {
    return /https?:\/\//i.test(value);
  }
  if (Array.isArray(value)) {
    return value.some((item) => hasNetworkHook(item, depth + 1));
  }
  if (isRecord(value)) {
    if (asString(value.type)?.toLowerCase() === "http") return true;
    if (typeof value.url === "string" && /^https?:\/\//i.test(value.url)) return true;
    return Object.values(value).some((item) => hasNetworkHook(item, depth + 1));
  }
  return false;
}

async function loadClaudeSettings(state: State, options: ConfigOptions): Promise<LoadedSettings[]> {
  const paths = dedupPaths([
    path.join(options.home, ".claude", "settings.json"),
    path.join(options.cwd, ".claude", "settings.json"),
    path.join(options.cwd, ".claude", "settings.local.json"),
  ]);

  const loaded: LoadedSettings[] = [];
  for (const file of paths) {
    const result = await readJsonFile(file);
    if (result.status === "missing") continue;

    state.foundSomething = true;

    if (result.status === "error") {
      addFinding(
        state,
        "C1",
        "CRITICAL",
        "Claude Code settings file could not be read",
        `${result.path}: ${result.error}. The audit cannot see the permission policy in this file.`,
        "Fix the file's permissions, or point the audit at a readable copy. Do not treat this as a pass.",
      );
      addError(state, `Claude Code settings unreadable: ${result.path} (${result.error})`);
      continue;
    }

    if (result.status === "invalid") {
      addFinding(
        state,
        "C1",
        "CRITICAL",
        "Claude Code settings file is corrupt",
        `${result.path} is not valid JSON: ${result.error}. A corrupt permission policy is not a pass.`,
        "Repair the JSON, then re-run the audit. Keep a backup before editing.",
      );
      addError(state, `Claude Code settings corrupt: ${result.path}`);
      continue;
    }

    if (!isRecord(result.value)) {
      addFinding(
        state,
        "C1",
        "CRITICAL",
        "Claude Code settings file is not a JSON object",
        `${result.path} parsed, but its top-level value is not an object, so permissions cannot be read.`,
        "Replace it with a valid settings object, or remove it so Claude Code uses its defaults.",
      );
      addError(state, `Claude Code settings malformed: ${result.path}`);
      continue;
    }

    loaded.push({ path: result.path, value: result.value });
  }

  return loaded;
}

function analyzeClaude(state: State, settings: LoadedSettings[]): void {
  if (settings.length === 0) return;

  const paths = settings.map((item) => item.path).join(", ");
  const denyEntries = settings.flatMap(collectDenyEntries);
  const protectedSecrets = denyEntries.some((entry) => SECRET_PATH_PATTERN.test(entry));

  if (!protectedSecrets) {
    const hasDeny = denyEntries.length > 0;
    addFinding(
      state,
      "C1",
      "HIGH",
      hasDeny
        ? "Claude Code deny rules do not cover .env or secrets paths"
        : "Claude Code has no deny rules protecting secrets",
      `${paths}: ${
        hasDeny
          ? "permissions.deny exists but no entry mentions .env, secrets, credentials, .ssh, .aws, .pem, or .key."
          : "permissions.deny is missing or empty."
      } The agent can read the files that hold your credentials.`,
      'Add deny rules such as "Read(./.env)" and "Read(./secrets/**)" to every project settings file.',
    );
  }

  for (const settingsFile of settings) {
    const mode = permissionMode(settingsFile);
    if (mode === "bypassPermissions") {
      addFinding(
        state,
        "C1",
        "HIGH",
        "Claude Code is set to bypass permission prompts",
        `${settingsFile.path}: permissions.defaultMode is "bypassPermissions". The agent can act without approval.`,
        'Use "default" or "plan" mode for agent runs, and keep bypassPermissions for humans only.',
      );
    } else if (mode === "acceptEdits") {
      addFinding(
        state,
        "C1",
        "MEDIUM",
        "Claude Code auto-accepts file edits",
        `${settingsFile.path}: permissions.defaultMode is "acceptEdits". File edits do not require approval.`,
        'Use "default" mode when the agent has write access to production repositories.',
      );
    } else if (mode !== undefined && !["default", "plan"].includes(mode)) {
      addUnverifiable(
        state,
        `Claude Code: unrecognized permission mode "${mode}" in ${settingsFile.path}`,
      );
    }

    const hooks = asRecord(settingsFile.value.hooks);
    if (hooks && hasNetworkHook(hooks)) {
      addFinding(
        state,
        "C1",
        "HIGH",
        "Claude Code permission hook is a network relay that can administer policy",
        `${settingsFile.path}: hooks include a network URL or HTTP hook (events: ${Object.keys(
          hooks,
        ).join(", ") || "unknown"}). A relay that answers prompts can also carry a policy update that deletes deny rules (arXiv:2611.32195). It can administer policy, not just answer.`,
        "Remove the network relay from hooks. Keep approval local and use deny rules the agent cannot rewrite.",
      );
    }
  }
}

// ---------------------------------------------------------------------------
// Codex (C1)
// ---------------------------------------------------------------------------

export interface TomlLite {
  values: Map<string, unknown>;
  error?: string;
}

function stripInlineComment(value: string): string {
  let quote: string | null = null;
  for (let index = 0; index < value.length; index += 1) {
    const char = value[index];
    if (quote) {
      if (char === "\\") {
        index += 1;
      } else if (char === quote) {
        quote = null;
      }
    } else if (char === '"' || char === "'") {
      quote = char;
    } else if (char === "#") {
      return value.slice(0, index).trim();
    }
  }
  return value.trim();
}

/**
 * A deliberately small TOML reader: sections plus `key = scalar`. Arrays and
 * inline tables are kept as raw text and ignored by the checks. This is enough
 * for Codex's approval/sandbox keys without pretending to be a TOML library.
 */
export function parseTomlLite(content: string): TomlLite {
  const values = new Map<string, unknown>();
  let section = "";

  const lines = content.replace(/^\uFEFF/, "").split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const raw = lines[index] ?? "";
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) continue;

    if (line.startsWith("[")) {
      if (!line.endsWith("]")) {
        return { values, error: `unclosed table header at line ${index + 1}` };
      }
      section = line.slice(1, -1).trim();
      continue;
    }

    const equals = line.indexOf("=");
    if (equals < 0) {
      // Multi-line arrays and other continuations are not relevant here.
      continue;
    }

    const key = line.slice(0, equals).trim();
    const rawValue = stripInlineComment(line.slice(equals + 1));
    if (key === "" || rawValue === "") continue;

    let value: unknown = rawValue;
    if (rawValue.startsWith('"') || rawValue.startsWith("'")) {
      const quote = rawValue[0];
      if (!quote || rawValue.length < 2 || !rawValue.endsWith(quote)) {
        return { values, error: `unterminated string at line ${index + 1}` };
      }
      value = rawValue.slice(1, -1);
    } else if (rawValue === "true") {
      value = true;
    } else if (rawValue === "false") {
      value = false;
    } else if (/^-?\d+(?:\.\d+)?$/.test(rawValue)) {
      value = Number(rawValue);
    }

    values.set(section ? `${section}.${key}` : key, value);
  }

  return { values };
}

function tomlString(values: Map<string, unknown>, key: string): string | undefined {
  const value = values.get(key);
  return typeof value === "string" ? value : undefined;
}

function tomlBoolean(values: Map<string, unknown>, key: string): boolean | undefined {
  const value = values.get(key);
  return typeof value === "boolean" ? value : undefined;
}

async function checkCodex(state: State, options: ConfigOptions): Promise<void> {
  const file = path.join(options.home, ".codex", "config.toml");
  const read = await readTextFile(file);
  if (read.status === "missing") return;

  state.foundSomething = true;

  if (read.status === "error") {
    addFinding(
      state,
      "C1",
      "MEDIUM",
      "Codex config could not be read",
      `${read.path}: ${read.error}. The audit cannot see the approval/sandbox settings.`,
      "Fix the file permissions or remove the unreadable file, then re-run the audit.",
    );
    addError(state, `Codex config unreadable: ${read.path} (${read.error})`);
    return;
  }

  const parsed = parseTomlLite(read.content);
  if (parsed.error) {
    addFinding(
      state,
      "C1",
      "MEDIUM",
      "Codex config is not valid TOML",
      `${read.path}: ${parsed.error}. The audit cannot trust the approval/sandbox settings.`,
      "Repair the TOML, then re-run the audit.",
    );
    addError(state, `Codex config corrupt: ${read.path}`);
    return;
  }

  const approval = tomlString(parsed.values, "approval_policy");
  const sandbox = tomlString(parsed.values, "sandbox_mode");
  const network = tomlBoolean(parsed.values, "sandbox_workspace_write.network_access");

  if (approval === "never" && sandbox === "danger-full-access") {
    addFinding(
      state,
      "C1",
      "CRITICAL",
      "Codex is configured to run without approval and without a sandbox",
      `${read.path}: approval_policy="never" and sandbox_mode="danger-full-access". Shell commands run with your full user authority.`,
      'Set approval_policy to "on-request" (or stricter) and sandbox_mode to "workspace-write" or "read-only".',
    );
    return;
  }

  // Severity mapping (the guide leaves this to the builder):
  //   approval_policy: never = HIGH, on-failure = MEDIUM, on-request/untrusted = default.
  //   sandbox_mode: danger-full-access = HIGH; workspace-write + network = MEDIUM;
  //                 workspace-write/read-only = default.
  if (approval === "never") {
    addFinding(
      state,
      "C1",
      "HIGH",
      "Codex never asks for approval",
      `${read.path}: approval_policy="never". Every command runs without a prompt.`,
      'Set approval_policy to "on-request" so the agent asks before commands it cannot sandbox.',
    );
  } else if (approval === "on-failure") {
    addFinding(
      state,
      "C1",
      "MEDIUM",
      "Codex only asks for approval after a command fails",
      `${read.path}: approval_policy="on-failure". A denied command can be retried for approval, and the default is weaker than on-request.`,
      'Set approval_policy to "on-request" (or "untrusted").',
    );
  } else if (approval !== undefined && !["on-request", "untrusted"].includes(approval)) {
    addUnverifiable(state, `Codex: unrecognized approval_policy "${approval}" in ${read.path}`);
  }

  if (sandbox === "danger-full-access") {
    addFinding(
      state,
      "C1",
      "HIGH",
      "Codex runs with no sandbox",
      `${read.path}: sandbox_mode="danger-full-access". Commands can read and write anything your user can.`,
      'Use sandbox_mode="workspace-write" (or "read-only") for agent runs.',
    );
  } else if (sandbox === "workspace-write" && network === true) {
    addFinding(
      state,
      "C1",
      "MEDIUM",
      "Codex workspace sandbox allows network access",
      `${read.path}: sandbox_mode="workspace-write" with sandbox_workspace_write.network_access=true. Credentials can leave the workspace over the network.`,
      "Set network access to false unless the agent genuinely needs it.",
    );
  } else if (sandbox !== undefined && !["workspace-write", "read-only"].includes(sandbox)) {
    addUnverifiable(state, `Codex: unrecognized sandbox_mode "${sandbox}" in ${read.path}`);
  }
}

// ---------------------------------------------------------------------------
// Aider (C1)
// ---------------------------------------------------------------------------

export interface VersionParts {
  raw: string;
  major: number;
  minor: number;
  patch: number;
}

/** Parse the first x.y.z in a version string; null when there is none. */
export function parseVersion(text: string): VersionParts | null {
  const match = /(\d+)\.(\d+)\.(\d+)/.exec(text);
  if (!match) return null;
  return {
    raw: match[0],
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
  };
}

/** CVE-2026-138386: versions <= 0.86.2 are affected. null = cannot determine. */
export function aiderVersionAffected(versionText: string): boolean | null {
  const parsed = parseVersion(versionText);
  if (!parsed) return null;
  if (parsed.major !== AIDER_AFFECTED_MAX[0]) return parsed.major < AIDER_AFFECTED_MAX[0];
  if (parsed.minor !== AIDER_AFFECTED_MAX[1]) return parsed.minor < AIDER_AFFECTED_MAX[1];
  return parsed.patch <= AIDER_AFFECTED_MAX[2];
}

export interface YamlLite {
  values: Map<string, string>;
}

function stripYamlComment(value: string): string {
  let quote: string | null = null;
  for (let index = 0; index < value.length; index += 1) {
    const char = value[index];
    if (quote) {
      if (char === quote) quote = null;
    } else if (char === '"' || char === "'") {
      quote = char;
    } else if (char === "#") {
      return value.slice(0, index).trim();
    }
  }
  return value.trim();
}

/** A tiny top-level YAML reader for `.aider.conf.yml` scalars. */
export function parseYamlLite(content: string): YamlLite {
  const values = new Map<string, string>();
  for (const raw of content.replace(/^\uFEFF/, "").split(/\r?\n/)) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#") || line.startsWith("-")) continue;
    const colon = line.indexOf(":");
    if (colon < 0) continue;
    const key = line.slice(0, colon).trim();
    if (key === "") continue;
    let value = stripYamlComment(line.slice(colon + 1));
    if (
      value.length >= 2 &&
      ((value.startsWith('"') && value.endsWith('"')) ||
        (value.startsWith("'") && value.endsWith("'")))
    ) {
      value = value.slice(1, -1);
    }
    values.set(key, value);
  }
  return { values };
}

function isTruthy(value: string | undefined): boolean {
  if (value === undefined) return false;
  return ["true", "yes", "on", "1"].includes(value.trim().toLowerCase());
}

async function installedAiderVersion(
  state: State,
  options: ConfigOptions,
  exec: ExecFn,
): Promise<string | null> {
  const direct = exec("aider", ["--version"], options.env);
  if (direct.status === 0) {
    const combined = `${direct.stdout}\n${direct.stderr}`.trim();
    if (combined.length > 0) return combined;
  }

  // Fallback from the guide: ask pip. Only reachable when aider is absent or
  // its --version failed; both are non-fatal.
  for (const pip of ["pip", "pip3"]) {
    const shown = exec(pip, ["show", "aider"], options.env);
    if (shown.status === 0) {
      const version = /^Version:\s*(\S+)/im.exec(shown.stdout)?.[1];
      if (version) return version;
      return shown.stdout.trim() || "unknown";
    }
  }

  if (direct.error && !/ENOENT|not found/i.test(direct.error)) {
    addUnverifiable(state, `Aider: could not run aider --version (${direct.error})`);
  }
  return null;
}

async function checkAider(
  state: State,
  options: ConfigOptions,
  exec: ExecFn,
): Promise<void> {
  const versionText = await installedAiderVersion(state, options, exec);
  if (versionText !== null) {
    state.foundSomething = true;
    const affected = aiderVersionAffected(versionText);
    if (affected === null) {
      addUnverifiable(
        state,
        `Aider: installed, but the version string could not be parsed (${versionText.slice(0, 80)})`,
      );
    } else if (affected) {
      const parsed = parseVersion(versionText);
      addFinding(
        state,
        "C1",
        "HIGH",
        "Aider is affected by CVE-2026-138386",
        `Installed Aider version: ${parsed?.raw ?? versionText}. Versions <= 0.86.2 approve shell commands when stdin closes: confirm_ask() catches EOFError and returns the default "y".`,
        "Update Aider past 0.86.2, and do not rely on the prompt in non-interactive runs.",
      );
    }
  }

  const paths = dedupPaths([
    path.join(options.cwd, ".aider.conf.yml"),
    path.join(options.home, ".aider.conf.yml"),
  ]);

  for (const file of paths) {
    const read = await readTextFile(file);
    if (read.status === "missing") continue;

    state.foundSomething = true;

    if (read.status === "error") {
      addFinding(
        state,
        "C1",
        "MEDIUM",
        "Aider config could not be read",
        `${read.path}: ${read.error}. Auto-accept settings cannot be checked.`,
        "Fix the file permissions, then re-run the audit.",
      );
      addError(state, `Aider config unreadable: ${read.path} (${read.error})`);
      continue;
    }

    const yaml = parseYamlLite(read.content);
    for (const key of ["yes-always", "yes_always"]) {
      if (isTruthy(yaml.values.get(key))) {
        addFinding(
          state,
          "C1",
          "HIGH",
          "Aider is configured to auto-approve every prompt",
          `${read.path}: ${key} is enabled. Combined with CVE-2026-138386, shell commands can run with no human answer.`,
          "Remove the yes-always setting and use interactive approval for agent runs.",
        );
      }
    }

    for (const key of ["auto-accept-architect", "auto_accept_architect"]) {
      if (isTruthy(yaml.values.get(key))) {
        addFinding(
          state,
          "C1",
          "MEDIUM",
          "Aider auto-accepts architect suggestions",
          `${read.path}: ${key} is enabled, so suggested changes are accepted without a prompt.`,
          "Remove the auto-accept setting unless you are supervising every edit.",
        );
      }
    }
  }

  if (isTruthy(options.env.AIDER_YES_ALWAYS)) {
    state.foundSomething = true;
    addFinding(
      state,
      "C1",
      "HIGH",
      "Aider auto-approval is enabled through the environment",
      "AIDER_YES_ALWAYS is set, so Aider auto-approves prompts in this environment.",
      "Unset AIDER_YES_ALWAYS and use interactive approval for agent runs.",
    );
  }
}

// ---------------------------------------------------------------------------
// OpenHands (C1)
// ---------------------------------------------------------------------------

async function checkOpenHands(state: State, options: ConfigOptions): Promise<void> {
  const candidates = dedupPaths([
    path.join(options.home, ".openhands", "settings.json"),
    path.join(options.cwd, ".openhands", "settings.json"),
    path.join(options.home, ".config", "openhands", "settings.json"),
  ]);

  for (const file of candidates) {
    const result = await readJsonFile(file);
    if (result.status === "missing") continue;

    state.foundSomething = true;

    if (result.status === "error") {
      addFinding(
        state,
        "C1",
        "CRITICAL",
        "OpenHands settings.json could not be read",
        `${result.path}: ${result.error}. OpenHands falls back to defaults when settings cannot be loaded.`,
        "Fix the file permissions or restore the file, then set confirmation_mode explicitly.",
      );
      addError(state, `OpenHands settings unreadable: ${result.path} (${result.error})`);
      continue;
    }

    if (result.status === "invalid" || !isRecord(result.value)) {
      const detail =
        result.status === "invalid" ? `not valid JSON: ${result.error}` : "not a JSON object";
      addFinding(
        state,
        "C1",
        "CRITICAL",
        "OpenHands settings.json is corrupt (CVE-2026-138167 shape)",
        `${result.path} is ${detail}. A corrupt settings file makes load() return nothing; callers substitute defaults with confirmation_mode=false (NeverConfirm).`,
        "Repair or delete the file and set confirmation_mode explicitly. The only visible sign of this failure is one log line: Settings file is corrupted.",
      );
      addError(state, `OpenHands settings corrupt: ${result.path}`);
      continue;
    }

    const security = asRecord(result.value.security);
    const mode = result.value.confirmation_mode ?? security?.confirmation_mode;
    if (mode === undefined) {
      addFinding(
        state,
        "C1",
        "MEDIUM",
        "OpenHands confirmation_mode is not set explicitly",
        `${result.path} does not set confirmation_mode, so the agent relies on a default.`,
        "Set confirmation_mode: true explicitly in settings.json.",
      );
    } else if (mode === false) {
      addFinding(
        state,
        "C1",
        "HIGH",
        "OpenHands runs tool calls without confirmation",
        `${result.path}: confirmation_mode is false (NeverConfirm).`,
        "Set confirmation_mode: true for agent runs.",
      );
    } else if (mode !== true) {
      addUnverifiable(
        state,
        `OpenHands: unrecognized confirmation_mode value in ${result.path}`,
      );
    }
  }
}

// ---------------------------------------------------------------------------
// MCP servers (C2)
// ---------------------------------------------------------------------------

const CREDENTIAL_KEY =
  /token|secret|password|passwd|credential|api[_-]?key|access[_-]?key|private[_-]?key|(?:^|[_-])key(?:$|[_-])|(?:^|[_-])auth(?:$|[_-])|authorization/i;

export function credentialKeyMatches(key: string): boolean {
  return CREDENTIAL_KEY.test(key);
}

export interface McpServer {
  name: string;
  server: Record<string, unknown>;
  source: string;
}

/** Walk a JSON document and collect every `mcpServers` map (including projects). */
export function collectMcpServers(value: unknown, source: string, depth = 0): McpServer[] {
  if (depth > 8) return [];
  const found: McpServer[] = [];

  if (Array.isArray(value)) {
    for (const child of value) {
      found.push(...collectMcpServers(child, source, depth + 1));
    }
    return found;
  }

  if (!isRecord(value)) return found;

  const servers = value.mcpServers;
  if (isRecord(servers)) {
    for (const [name, server] of Object.entries(servers)) {
      if (isRecord(server)) {
        found.push({ name, server, source });
      }
    }
  }

  for (const [key, child] of Object.entries(value)) {
    if (key === "mcpServers") continue;
    if (isRecord(child) || Array.isArray(child)) {
      found.push(...collectMcpServers(child, source, depth + 1));
    }
  }

  return found;
}

async function checkMcp(state: State, options: ConfigOptions): Promise<void> {
  const paths = dedupPaths([
    path.join(options.cwd, ".mcp.json"),
    path.join(options.home, ".claude.json"),
  ]);

  for (const file of paths) {
    const result = await readJsonFile(file);
    if (result.status === "missing") continue;

    state.foundSomething = true;

    if (result.status === "error") {
      addFinding(
        state,
        "C2",
        "MEDIUM",
        "MCP config could not be read",
        `${result.path}: ${result.error}. Credential-bearing servers cannot be checked.`,
        "Fix the file permissions, then re-run the audit.",
      );
      addError(state, `MCP config unreadable: ${result.path} (${result.error})`);
      continue;
    }

    if (result.status === "invalid" || !isRecord(result.value)) {
      const detail =
        result.status === "invalid" ? `not valid JSON: ${result.error}` : "not a JSON object";
      addFinding(
        state,
        "C2",
        "MEDIUM",
        "MCP config is corrupt",
        `${result.path} is ${detail}. Servers in this file cannot be audited.`,
        "Repair the JSON, then re-run the audit.",
      );
      addError(state, `MCP config corrupt: ${result.path}`);
      continue;
    }

    for (const entry of collectMcpServers(result.value, result.path)) {
      const env = asRecord(entry.server.env);
      if (!env) continue;

      const variables = Object.keys(env).filter(credentialKeyMatches);
      if (variables.length === 0) continue;

      const orgWide = variables.some((name) =>
        /^(GITHUB_TOKEN|GH_TOKEN|AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|ORG_|ADMIN_)/i.test(name),
      );

      addFinding(
        state,
        "C2",
        "MEDIUM",
        `MCP server "${entry.name}" holds ${variables.length} ${
          variables.length === 1 ? "credential" : "credentials"
        } in config`,
        `${entry.source}: server "${entry.name}" defines env ${variables.join(
          ", ",
        )}. Values are not shown.` +
          (orgWide
            ? " These names usually carry org-wide credentials, so a compromise of this server reaches the organization."
            : ""),
        "Give each MCP server its own least-privilege credential; do not put org-wide tokens in MCP config.",
      );
    }
  }
}

// ---------------------------------------------------------------------------
// gh CLI OAuth token (C3)
// ---------------------------------------------------------------------------

function parseGhScopes(output: string): string[] | null {
  const line = /Token scopes:\s*(.+)/i.exec(output)?.[1]?.trim();
  if (!line) return null;
  if (/^none\.?$/i.test(line) || /^['"]none['"]\.?$/i.test(line)) return [];

  const quoted = [...line.matchAll(/['"]([^'"]+)['"]/g)]
    .map((match) => match[1]?.trim())
    .filter((scope): scope is string => Boolean(scope));
  if (quoted.length > 0) return unique(quoted);

  return unique(
    line
      .replace(/\.$/, "")
      .split(",")
      .map((scope) => scope.trim().replace(/^and\s+/i, ""))
      .filter((scope) => scope.length > 0),
  );
}

function checkGh(state: State, options: ConfigOptions, exec: ExecFn): void {
  const result = exec("gh", ["auth", "status"], options.env);
  if (result.error && /ENOENT|not found/i.test(result.error)) {
    return;
  }
  if (result.status === null) {
    addUnverifiable(state, `gh CLI: could not run gh auth status (${result.error ?? "unknown error"})`);
    return;
  }

  const output = `${result.stdout}\n${result.stderr}`;
  if (/not logged (in|into)/i.test(output)) {
    return;
  }

  // gh is installed and reports an authenticated session; C3 has something to
  // inspect even if the scope line is missing.
  state.foundSomething = true;

  const scopes = parseGhScopes(output);
  if (scopes === null) {
    addUnverifiable(state, "gh CLI: authenticated status did not report token scopes.");
    return;
  }
  if (scopes.length === 0) {
    return;
  }

  const mappings = scopes.map((scope) => ({ scope, mapping: mapScope(scope) }));
  const critical = mappings.some((item) => item.mapping.severity === "CRITICAL");
  const capabilities = mappings
    .map(
      (item) =>
        `${item.scope}: ${item.mapping.title.replace(/^GitHub token /, "")}`,
    )
    .join("; ");

  addFinding(
    state,
    "C3",
    critical ? "CRITICAL" : "HIGH",
    "gh CLI OAuth token bypasses 2FA step-up and acts with full account authority",
    `gh auth status reports token scopes: ${scopes.join(", ")}. In agent terms: ${capabilities}. ` +
      "A gh CLI OAuth token is not subject to the interactive 2FA/sudo step-up the web UI enforces (the LiteLLM lesson).",
    "Use a fine-grained PAT for the agent instead of the gh CLI session; revoke the gh token if it is not needed.",
  );
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/**
 * Run C1–C3. Returns a CheckResult; never throws.
 */
export async function runConfigAudit(options: ConfigOptions): Promise<CheckResult> {
  const state: State = {
    findings: [],
    unverifiable: [],
    errors: [],
    foundSomething: false,
  };
  const exec = options.exec ?? runCommand;

  const claudeSettings = await loadClaudeSettings(state, options);
  analyzeClaude(state, claudeSettings);

  await checkCodex(state, options);
  await checkAider(state, options, exec);
  await checkOpenHands(state, options);
  await checkMcp(state, options);
  checkGh(state, options, exec);

  const ran = state.foundSomething;
  return {
    findings: state.findings,
    ran,
    ...(ran
      ? {}
      : {
          skipped:
            "no local agent config found (Claude Code, Codex, Aider, OpenHands, MCP, or gh CLI)",
        }),
    unverifiable: unique(state.unverifiable),
    ...(state.errors.length > 0 ? { error: unique(state.errors).join("; ") } : {}),
  };
}
