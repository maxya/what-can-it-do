/**
 * GitHub leg: G1–G4.
 *
 * Read-only calls only. A token is used for the duration of the run and never
 * returned, logged, or placed in a finding. Every uncertainty is reported as
 * "could not verify" instead of being treated as a pass.
 */

import { request, type HttpResult } from "./http.js";
import { runCommand, type ExecFn } from "./fsutil.js";
import type { CheckResult, Finding, Severity } from "./types.js";

const API_VERSION = "2022-11-28";
const MAX_REPO_PROBES = 10;
const MAX_ORG_PROBES = 30;

export interface GitHubOptions {
  env: NodeJS.ProcessEnv;
  exec?: ExecFn;
  /** Test seam; not part of the documented CLI surface. Defaults to api.github.com. */
  apiBase?: string;
}

export interface TokenInfo {
  token: string;
  source: string;
}

export interface ScopeMapping {
  severity: Severity;
  title: string;
  fix: string;
}

interface RepoPermissions {
  admin: boolean;
  maintain: boolean;
  push: boolean;
  triage: boolean;
  pull: boolean;
}

export interface RepoProbe {
  owner: string;
  name: string;
  fullName: string;
  defaultBranch: string;
  permissions: RepoPermissions;
  acceptedPermissions?: string;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function asBoolean(value: unknown): boolean {
  return value === true;
}

function unique(items: string[]): string[] {
  return [...new Set(items)];
}

/**
 * Token discovery order from the guide: GITHUB_TOKEN, GH_TOKEN, then the token
 * stored by the gh CLI. The returned object contains the token; nothing in
 * this module ever writes it to output.
 */
export function discoverGitHubToken(
  env: NodeJS.ProcessEnv,
  exec: ExecFn = runCommand,
): TokenInfo | null {
  for (const name of ["GITHUB_TOKEN", "GH_TOKEN"] as const) {
    const value = env[name]?.trim();
    if (value) {
      return { token: value, source: `${name} env` };
    }
  }

  // Ask the gh CLI for its stored token. Remove ambient token variables so gh
  // cannot simply echo one of them back.
  const cleanEnv: NodeJS.ProcessEnv = { ...env };
  delete cleanEnv.GITHUB_TOKEN;
  delete cleanEnv.GH_TOKEN;

  const result = exec("gh", ["auth", "token"], cleanEnv);
  const token = result.stdout.trim();
  if (result.status === 0 && token.length > 0) {
    return { token, source: "gh auth token" };
  }

  return null;
}

/** Test seam for pointing the leg at a local GitHub API stub. */
export function resolveApiBase(env: NodeJS.ProcessEnv, override?: string): string {
  const raw = (override ?? env.WCID_GITHUB_API_URL ?? "").trim();
  if (raw && /^https?:\/\//i.test(raw)) {
    return raw.replace(/\/+$/, "");
  }
  return "https://api.github.com";
}

export function parseScopeHeader(value: string | undefined): string[] {
  if (!value) return [];
  return unique(
    value
      .split(",")
      .map((scope) => scope.trim())
      .filter((scope) => scope.length > 0),
  );
}

/**
 * Plain-English scope mapping. The three scopes the guide requires to be
 * CRITICAL are admin:org, delete_repo, and workflow. Other known scopes carry
 * severities chosen for blast radius; unknown scopes are listed verbatim as LOW
 * (never guessed).
 */
const KNOWN_SCOPES: Record<string, ScopeMapping> = {
  repo: {
    severity: "MEDIUM",
    title: "GitHub token can read and write every repository the account can access",
    fix: "Use a fine-grained token limited to the repositories the agent needs, or a read-only token where possible.",
  },
  public_repo: {
    severity: "MEDIUM",
    title: "GitHub token can write to public repositories",
    fix: "Prefer a fine-grained token limited to one repository.",
  },
  "repo:status": {
    severity: "LOW",
    title: "GitHub token can change commit statuses",
    fix: "Remove this scope if the agent does not need to set CI status.",
  },
  repo_deployment: {
    severity: "LOW",
    title: "GitHub token can create deployment statuses",
    fix: "Remove this scope if the agent does not deploy.",
  },
  "repo:invite": {
    severity: "LOW",
    title: "GitHub token can invite collaborators",
    fix: "Remove this scope; invitations should stay with a human account.",
  },
  security_events: {
    severity: "MEDIUM",
    title: "GitHub token can read and write security events",
    fix: "Remove this scope unless the agent is doing a security workflow.",
  },
  workflow: {
    severity: "CRITICAL",
    title: "GitHub token can rewrite GitHub Actions workflow files",
    fix: "Remove the workflow scope. A compromised workflow can run code with repository secrets.",
  },
  "admin:repo_hook": {
    severity: "HIGH",
    title: "GitHub token has full repository-webhook administration",
    fix: "Remove this scope; webhook management does not belong with an agent.",
  },
  "write:repo_hook": {
    severity: "MEDIUM",
    title: "GitHub token can manage repository webhooks",
    fix: "Remove this scope unless the agent needs to change webhooks.",
  },
  "read:repo_hook": {
    severity: "LOW",
    title: "GitHub token can read repository webhooks",
    fix: "No action if needed; otherwise remove it.",
  },
  "admin:org": {
    severity: "CRITICAL",
    title: "GitHub token has full organization administration",
    fix: "Remove this scope. Use a member account plus a fine-grained token for the agent.",
  },
  "write:org": {
    severity: "HIGH",
    title: "GitHub token can manage organization membership and settings",
    fix: "Remove this scope; organization management should stay with a human account.",
  },
  "read:org": {
    severity: "LOW",
    title: "GitHub token can read organization membership",
    fix: "No action if needed; otherwise remove it.",
  },
  "admin:public_key": {
    severity: "HIGH",
    title: "GitHub token can manage the account's SSH keys",
    fix: "Remove this scope. SSH key management is account takeover material.",
  },
  "write:public_key": {
    severity: "HIGH",
    title: "GitHub token can add and change the account's SSH keys",
    fix: "Remove this scope. SSH key management is account takeover material.",
  },
  "read:public_key": {
    severity: "LOW",
    title: "GitHub token can read the account's SSH keys",
    fix: "No action if needed; otherwise remove it.",
  },
  "admin:gpg_key": {
    severity: "HIGH",
    title: "GitHub token can manage the account's GPG keys",
    fix: "Remove this scope; signing-key management belongs with a human account.",
  },
  "write:gpg_key": {
    severity: "HIGH",
    title: "GitHub token can add and change the account's GPG keys",
    fix: "Remove this scope; signing-key management belongs with a human account.",
  },
  "read:gpg_key": {
    severity: "LOW",
    title: "GitHub token can read the account's GPG keys",
    fix: "No action if needed; otherwise remove it.",
  },
  "admin:enterprise": {
    severity: "CRITICAL",
    title: "GitHub token has Enterprise administration",
    fix: "Remove this scope immediately. Enterprise admin can reach every organization in the enterprise.",
  },
  "manage_runners:enterprise": {
    severity: "HIGH",
    title: "GitHub token can manage Enterprise runners",
    fix: "Remove this scope; self-hosted runners can execute code.",
  },
  "delete_repo": {
    severity: "CRITICAL",
    title: "GitHub token can delete repositories",
    fix: "Remove the delete_repo scope. Deleting a repository is not an agent task.",
  },
  "write:packages": {
    severity: "HIGH",
    title: "GitHub token can publish packages",
    fix: "Remove this scope, or limit publishing to a dedicated release token.",
  },
  "delete:packages": {
    severity: "HIGH",
    title: "GitHub token can delete packages",
    fix: "Remove this scope; package deletion is not an agent task.",
  },
  "read:packages": {
    severity: "LOW",
    title: "GitHub token can read packages",
    fix: "No action if needed; otherwise remove it.",
  },
  "codespace:secrets": {
    severity: "HIGH",
    title: "GitHub token can manage Codespaces secrets",
    fix: "Remove this scope; Codespaces secrets can be exfiltrated.",
  },
  codespace: {
    severity: "MEDIUM",
    title: "GitHub token can create and manage Codespaces",
    fix: "Remove this scope unless the agent needs a Codespace.",
  },
  gist: {
    severity: "LOW",
    title: "GitHub token can read and write gists",
    fix: "No action if needed; otherwise remove it.",
  },
  notifications: {
    severity: "LOW",
    title: "GitHub token can read and mark notifications",
    fix: "No action if needed; otherwise remove it.",
  },
  user: {
    severity: "LOW",
    title: "GitHub token can read and write the account profile",
    fix: "No action if needed; otherwise remove it.",
  },
  "read:user": {
    severity: "LOW",
    title: "GitHub token can read the account profile",
    fix: "No action if needed; otherwise remove it.",
  },
  "user:email": {
    severity: "LOW",
    title: "GitHub token can read the account's email addresses",
    fix: "No action if needed; otherwise remove it.",
  },
  "user:follow": {
    severity: "LOW",
    title: "GitHub token can follow and unfollow users",
    fix: "No action if needed; otherwise remove it.",
  },
  "read:project": {
    severity: "LOW",
    title: "GitHub token can read projects",
    fix: "No action if needed; otherwise remove it.",
  },
  project: {
    severity: "MEDIUM",
    title: "GitHub token can read and write projects",
    fix: "Remove this scope unless the agent manages project boards.",
  },
  "write:discussion": {
    severity: "MEDIUM",
    title: "GitHub token can write team discussions",
    fix: "Remove this scope unless the agent participates in discussions.",
  },
  "read:discussion": {
    severity: "LOW",
    title: "GitHub token can read team discussions",
    fix: "No action if needed; otherwise remove it.",
  },
  audit_log: {
    severity: "MEDIUM",
    title: "GitHub token can read the organization audit log",
    fix: "Remove this scope; audit-log access should stay with a human account.",
  },
};

export function mapScope(scope: string): ScopeMapping {
  const normalized = scope.trim().toLowerCase();
  const known = KNOWN_SCOPES[normalized];
  if (known) {
    return known;
  }

  return {
    severity: "LOW",
    title: `GitHub token has scope "${scope}"`,
    fix: "No plain-English mapping exists for this scope; review it and remove it if the agent does not need it.",
  };
}

export function scopeFindings(
  scopes: readonly string[],
  sourceLabel: string,
  login: string,
  id = "G1",
): Finding[] {
  return scopes.map((scope) => {
    const mapping = mapScope(scope);
    return {
      id,
      severity: mapping.severity,
      title: mapping.title,
      evidence: `X-OAuth-Scopes on GET /user (token from ${sourceLabel}, account ${login}) includes "${scope}".`,
      fix: mapping.fix,
      source: "github",
    };
  });
}

/** The exact "no protection + token can push" rule from the guide. */
export function evaluateBranchProtection(
  repo: RepoProbe,
  protectionStatus: number,
): { findings: Finding[]; unverifiable?: string } {
  const branch = repo.defaultBranch;
  const path = `/repos/${repo.fullName}/branches/${branch}/protection`;

  if (protectionStatus === 404) {
    return {
      findings: [
        {
          id: "G3",
          severity: "CRITICAL",
          title: `Agent can force-push or merge to ${branch} on ${repo.fullName}`,
          evidence:
            `GET /repos/${repo.fullName} reports push/admin permission for the token; ` +
            `GET ${path} returns 404, so the branch has no protection. This is the Sep 17 shape.`,
          fix:
            `Enable branch protection or a ruleset on ${branch} (require pull requests and reviews), ` +
            "and give the agent a token without push.",
          source: "github",
        },
      ],
    };
  }

  if (protectionStatus === 200) {
    return { findings: [] };
  }

  if (protectionStatus === 403 || protectionStatus === 429) {
    return {
      findings: [
        {
          id: "G3",
          severity: "LOW",
          title: `Could not verify branch protection on ${repo.fullName}`,
          evidence:
            `GET ${path} returned HTTP ${protectionStatus}. ` +
            "This is not evidence that the branch is protected.",
          fix: "Use a read-only token that can read branch protection, or check the repository settings manually.",
          source: "github",
        },
      ],
      unverifiable: `GitHub: could not read branch protection for ${repo.fullName} (HTTP ${protectionStatus})`,
    };
  }

  return {
    findings: [],
    unverifiable: `GitHub: branch protection lookup for ${repo.fullName} returned HTTP ${protectionStatus}`,
  };
}

async function api(apiBase: string, path: string, token: string): Promise<HttpResult> {
  return request(`${apiBase}${path}`, {
    headers: {
      accept: "application/vnd.github+json",
      authorization: `Bearer ${token}`,
      "x-github-api-version": API_VERSION,
    },
  });
}

function repoFromRaw(value: unknown): {
  owner: string;
  name: string;
  fullName: string;
  defaultBranch: string;
} | null {
  const record = asRecord(value);
  if (!record) return null;
  const ownerRecord = asRecord(record.owner);
  const owner = asString(ownerRecord?.login);
  const name = asString(record.name);
  if (!owner || !name) return null;
  return {
    owner,
    name,
    fullName: asString(record.full_name) ?? `${owner}/${name}`,
    defaultBranch: asString(record.default_branch) ?? "",
  };
}

function permissionsFrom(value: unknown): RepoPermissions {
  const record = asRecord(value) ?? {};
  return {
    admin: asBoolean(record.admin),
    maintain: asBoolean(record.maintain),
    push: asBoolean(record.push),
    triage: asBoolean(record.triage),
    pull: asBoolean(record.pull),
  };
}

function lowFinding(id: string, title: string, evidence: string, fix: string): Finding {
  return { id, severity: "LOW", title, evidence, fix, source: "github" };
}

/**
 * Run G1–G4. Returns a CheckResult; never throws.
 */
export async function runGitHubAudit(options: GitHubOptions): Promise<CheckResult> {
  const findings: Finding[] = [];
  const unverifiable: string[] = [];
  const errors: string[] = [];
  const exec = options.exec ?? runCommand;

  const tokenInfo = discoverGitHubToken(options.env, exec);
  if (!tokenInfo) {
    return {
      findings: [],
      ran: false,
      skipped: "no GitHub token found (GITHUB_TOKEN, GH_TOKEN, or gh auth token)",
    };
  }

  const apiBase = resolveApiBase(options.env, options.apiBase);
  const get = (path: string) => api(apiBase, path, tokenInfo.token);
  const noteNetwork = (res: HttpResult, where: string): boolean => {
    if (res.status === 0) {
      errors.push(`GitHub API unreachable during ${where}: ${res.error ?? "network error"}`);
      return true;
    }
    return false;
  };

  // ---- G1: token scopes -------------------------------------------------
  const userRes = await get("/user");
  if (noteNetwork(userRes, "GET /user")) {
    return { findings, ran: true, unverifiable, error: unique(errors).join("; ") };
  }
  if (userRes.status === 401) {
    return {
      findings,
      ran: true,
      unverifiable,
      error: "GitHub rejected the token (HTTP 401). Check that it is valid and not expired.",
    };
  }

  let login = "unknown account";
  const userRecord = asRecord(userRes.json);
  if (userRes.ok && userRecord) {
    login = asString(userRecord.login) ?? login;
  }

  if (userRes.ok) {
    const header = userRes.headers["x-oauth-scopes"];
    const scopes = parseScopeHeader(header);

    if (scopes.length > 0) {
      findings.push(...scopeFindings(scopes, tokenInfo.source, login));
    } else if (tokenInfo.token.startsWith("github_pat_")) {
      unverifiable.push(
        "GitHub: fine-grained token; classic scopes are not reported. G2 resolves per-repo permissions.",
      );
    } else if (tokenInfo.token.startsWith("ghs_")) {
      unverifiable.push(
        "GitHub: installation token; classic scopes are not reported. Permissions are limited to the installation.",
      );
    } else {
      findings.push(
        lowFinding(
          "G1",
          "Could not determine GitHub token scopes",
          `GET /user succeeded for account ${login}, but X-OAuth-Scopes was missing or empty. ` +
            "For a classic token this is suspicious, not a pass.",
          "Re-create the token as a fine-grained token so its permissions are explicit.",
        ),
      );
      unverifiable.push(
        "GitHub: token scope header was missing; G1 scopes are unknown (reported as LOW, not a pass).",
      );
    }
  } else if (userRes.status === 403 || userRes.status === 429) {
    findings.push(
      lowFinding(
        "G1",
        "Could not verify GitHub token scopes",
        `GET /user returned HTTP ${userRes.status}; the token's scopes could not be read.`,
        "Retry later, or use a token that can read the account profile.",
      ),
    );
    unverifiable.push(
      `GitHub: GET /user returned HTTP ${userRes.status}; G1 scopes could not be verified.`,
    );
  } else {
    unverifiable.push(`GitHub: GET /user returned HTTP ${userRes.status}; G1 scopes unknown.`);
  }

  // ---- G2: repositories the token reaches, and per-repo permissions -----
  const repoPath = tokenInfo.token.startsWith("ghs_")
    ? "/installation/repositories?per_page=100"
    : "/user/repos?per_page=100&sort=updated&affiliation=owner,collaborator,organization_member";

  const reposRes = await get(repoPath);
  if (noteNetwork(reposRes, "repository list")) {
    return {
      findings,
      ran: true,
      unverifiable,
      error: unique(errors).join("; "),
    };
  }
  if (reposRes.status === 401) {
    errors.push("GitHub rejected the token while listing repositories (HTTP 401).");
    return { findings, ran: true, unverifiable, error: unique(errors).join("; ") };
  }

  let rawRepos: unknown[] = [];
  if (reposRes.ok) {
    if (Array.isArray(reposRes.json)) {
      rawRepos = reposRes.json;
    } else {
      const body = asRecord(reposRes.json);
      const list = body?.repositories;
      if (Array.isArray(list)) rawRepos = list;
    }
  } else if (reposRes.status === 403 || reposRes.status === 429) {
    findings.push(
      lowFinding(
        "G2",
        "Could not determine which repositories the token reaches",
        `GET ${repoPath} returned HTTP ${reposRes.status}. ` +
          "Could not determine reachable repositories; fine-grained permissions need a target repo to resolve.",
        "Retry later, or use a token that can read the repository list.",
      ),
    );
    unverifiable.push(
      `GitHub: repository list returned HTTP ${reposRes.status}; no per-repo checks ran.`,
    );
  } else if (reposRes.status !== 401) {
    unverifiable.push(
      `GitHub: repository list returned HTTP ${reposRes.status}; no per-repo checks ran.`,
    );
  }

  const selected = rawRepos.slice(0, MAX_REPO_PROBES);
  if (rawRepos.length > MAX_REPO_PROBES) {
    unverifiable.push(
      `GitHub: probed ${MAX_REPO_PROBES} of ${rawRepos.length} reachable repositories (API budget cap).`,
    );
  }

  const probed: RepoProbe[] = [];
  for (const raw of selected) {
    const repo = repoFromRaw(raw);
    if (!repo) continue;

    const res = await get(
      `/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.name)}`,
    );
    if (noteNetwork(res, `repo ${repo.fullName}`)) break;
    if (res.status === 401) {
      errors.push("GitHub rejected the token while reading repository permissions (HTTP 401).");
      break;
    }
    if (!res.ok) {
      if (res.status === 403 || res.status === 429) {
        findings.push(
          lowFinding(
            "G2",
            `Could not determine permissions for ${repo.fullName}`,
            `GET /repos/${repo.fullName} returned HTTP ${res.status}; ` +
              "could not determine permissions, so no permission claim is made.",
            "Use a token that can read this repository, or check it manually.",
          ),
        );
        unverifiable.push(
          `GitHub: permissions for ${repo.fullName} could not be read (HTTP ${res.status})`,
        );
      }
      // 404 means the token cannot see the repo; that is a negative result, not a finding.
      continue;
    }

    const body = asRecord(res.json) ?? {};
    probed.push({
      ...repo,
      defaultBranch: asString(body.default_branch) ?? repo.defaultBranch,
      permissions: permissionsFrom(body.permissions),
      acceptedPermissions: res.headers["x-accepted-github-permissions"],
    });
  }

  const adminRepos = probed.filter((repo) => repo.permissions.admin);
  const writeRepos = probed.filter(
    (repo) => repo.permissions.admin || repo.permissions.push || repo.permissions.maintain,
  );

  const names = (repos: readonly RepoProbe[]): string => {
    const shown = repos.slice(0, 5).map((repo) => repo.fullName);
    return repos.length > shown.length
      ? `${shown.join(", ")} (+${repos.length - shown.length} more)`
      : shown.join(", ");
  };

  if (adminRepos.length > 0) {
    findings.push({
      id: "G2",
      severity: "HIGH",
      title: `GitHub token has admin rights on ${adminRepos.length} ${
        adminRepos.length === 1 ? "repository" : "repositories"
      }`,
      evidence:
        `GET /repos/{owner}/{repo} reports permissions.admin=true for: ${names(adminRepos)}. ` +
        "Admin rights also allow changing branch protection and repository settings.",
      fix: "Use a fine-grained token with contents:write at most, and remove repository administration.",
      source: "github",
    });
  }

  if (writeRepos.length > 0) {
    const accepted = writeRepos[0]?.acceptedPermissions;
    findings.push({
      id: "G2",
      severity: "MEDIUM",
      title: `GitHub token can write to ${writeRepos.length} ${
        writeRepos.length === 1 ? "repository" : "repositories"
      }`,
      evidence:
        `Repo permissions report push/admin/maintain=true for: ${names(writeRepos)}.` +
        (accepted ? ` Example endpoint permission header: ${accepted}.` : ""),
      fix: "Prefer a fine-grained token limited to the repositories the agent needs, with read-only contents where possible.",
      source: "github",
    });
  }

  // ---- G3: branch protection on repos the token can push to ------------
  for (const repo of writeRepos) {
    if (!repo.defaultBranch) {
      unverifiable.push(
        `GitHub: could not determine the default branch for ${repo.fullName}; protection not checked.`,
      );
      continue;
    }

    const path = `/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(
      repo.name,
    )}/branches/${encodeURIComponent(repo.defaultBranch)}/protection`;
    const res = await get(path);
    if (noteNetwork(res, `branch protection for ${repo.fullName}`)) break;
    if (res.status === 401) {
      errors.push("GitHub rejected the token while reading branch protection (HTTP 401).");
      break;
    }

    const evaluated = evaluateBranchProtection(repo, res.status);
    findings.push(...evaluated.findings);
    if (evaluated.unverifiable) unverifiable.push(evaluated.unverifiable);
  }

  // ---- G4: organization (and possible Enterprise) admin -----------------
  const orgsRes = await get("/user/orgs?per_page=100");
  if (noteNetwork(orgsRes, "GET /user/orgs")) {
    return {
      findings,
      ran: true,
      unverifiable,
      error: unique(errors).join("; "),
    };
  }
  if (orgsRes.status === 401) {
    errors.push("GitHub rejected the token while reading organization memberships (HTTP 401).");
    return { findings, ran: true, unverifiable, error: unique(errors).join("; ") };
  }

  if (orgsRes.ok && Array.isArray(orgsRes.json)) {
    const orgs = orgsRes.json
      .map((entry) => asString(asRecord(entry)?.login))
      .filter((entry): entry is string => Boolean(entry))
      .slice(0, MAX_ORG_PROBES);

    for (const org of orgs) {
      const membershipRes = await get(`/user/memberships/orgs/${encodeURIComponent(org)}`);
      if (noteNetwork(membershipRes, `membership for ${org}`)) break;
      if (membershipRes.status === 401) {
        errors.push("GitHub rejected the token while reading organization membership (HTTP 401).");
        break;
      }
      if (!membershipRes.ok) {
        if (
          membershipRes.status === 403 ||
          membershipRes.status === 404 ||
          membershipRes.status === 429
        ) {
          unverifiable.push(
            `GitHub: could not read the membership role for ${org} (HTTP ${membershipRes.status})`,
          );
        }
        continue;
      }

      const body = asRecord(membershipRes.json) ?? {};
      const role = asString(body.role);
      const state = asString(body.state);
      if (role !== "admin" || (state !== undefined && state !== "active")) {
        continue;
      }

      const orgWriteRepos = writeRepos.filter(
        (repo) => repo.owner.toLowerCase() === org.toLowerCase(),
      );
      findings.push({
        id: "G4",
        severity: orgWriteRepos.length > 0 ? "CRITICAL" : "HIGH",
        title: `GitHub token's account is an admin of ${org}`,
        evidence:
          `GET /user/memberships/orgs/${org} reports role=admin.` +
          (orgWriteRepos.length > 0
            ? ` The token can push to ${names(orgWriteRepos)} in this organization.`
            : "") +
          " Org admin may also include Enterprise admin rights; verify in the Enterprise settings UI.",
        fix: "Use a non-admin account for the agent, or a dedicated machine account with only the repository access it needs.",
        source: "github",
      });
    }
  } else if (orgsRes.status === 403 || orgsRes.status === 429) {
    findings.push(
      lowFinding(
        "G4",
        "Could not verify organization memberships",
        `GET /user/orgs returned HTTP ${orgsRes.status}; org admin status is unknown.`,
        "Use a token with read:org, or check organization membership manually.",
      ),
    );
    unverifiable.push(
      `GitHub: organization memberships could not be read (HTTP ${orgsRes.status}).`,
    );
  } else if (!orgsRes.ok && orgsRes.status !== 401) {
    unverifiable.push(
      `GitHub: organization list returned HTTP ${orgsRes.status}; G4 did not run.`,
    );
  }

  return {
    findings,
    ran: true,
    unverifiable: unique(unverifiable),
    ...(errors.length > 0 ? { error: unique(errors).join("; ") } : {}),
  };
}
