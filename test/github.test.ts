import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

import {
  discoverGitHubToken,
  evaluateBranchProtection,
  mapScope,
  parseScopeHeader,
  runGitHubAudit,
  scopeFindings,
  type RepoProbe,
} from "../src/github.js";
import { buildReport } from "../src/report.js";
import type { CheckResult } from "../src/types.js";
import { startStub, type StubResponse } from "./fixtures/stub-server.js";

const TOKEN = "ghp_" + "T".repeat(36);

const CLASSIC_FIXTURE = JSON.parse(
  readFileSync("test/fixtures/github/classic-token.json", "utf8"),
) as { responses: { user: StubResponse } };
const USER: StubResponse = CLASSIC_FIXTURE.responses.user;

const FINE_FIXTURE = JSON.parse(
  readFileSync("test/fixtures/github/fine-grained-token.json", "utf8"),
) as {
  responses: {
    user: StubResponse;
    repo: StubResponse;
    repoProtection: StubResponse;
  };
};
const FINE_GRAINED_TOKEN = "github_pat_" + "F".repeat(40);

function probe(overrides: Partial<RepoProbe> = {}): RepoProbe {
  return {
    owner: "acme",
    name: "api",
    fullName: "acme/api",
    defaultBranch: "main",
    permissions: {
      admin: false,
      maintain: false,
      push: true,
      triage: false,
      pull: true,
    },
    ...overrides,
  };
}

function outcome(result: CheckResult) {
  return {
    findings: result.findings,
    skipped: result.skipped ? [result.skipped] : [],
    unverifiable: result.unverifiable ?? [],
    errors: result.error ? [result.error] : [],
  };
}

const REPOS: StubResponse = {
  status: 200,
  body: [
    { owner: { login: "acme" }, name: "api", full_name: "acme/api", default_branch: "main" },
    { owner: { login: "other" }, name: "docs", full_name: "other/docs", default_branch: "main" },
  ],
};

describe("scope mapping", () => {
  it("maps the guide's critical scopes and common scopes", () => {
    assert.equal(mapScope("workflow").severity, "CRITICAL");
    assert.equal(mapScope("delete_repo").severity, "CRITICAL");
    assert.equal(mapScope("admin:org").severity, "CRITICAL");
    assert.equal(mapScope("repo").severity, "MEDIUM");
    assert.equal(mapScope("read:org").severity, "LOW");
  });

  it("lists unknown scopes verbatim as LOW instead of guessing", () => {
    const mapping = mapScope("some:future-scope");
    assert.equal(mapping.severity, "LOW");
    assert.match(mapping.title, /some:future-scope/);
  });

  it("parses and de-duplicates the X-OAuth-Scopes header", () => {
    assert.deepEqual(parseScopeHeader(" repo, workflow ,repo, "), ["repo", "workflow"]);
    assert.deepEqual(parseScopeHeader(undefined), []);
  });

  it("builds findings without ever including a token", () => {
    const findings = scopeFindings(["workflow"], "GITHUB_TOKEN env", "stub-user");
    assert.equal(findings.length, 1);
    assert.equal(findings[0]?.severity, "CRITICAL");
    assert.equal(JSON.stringify(findings).includes(TOKEN), false);
  });

  it("keeps the GitHub fixtures headers-only and token-free", () => {
    for (const name of ["classic-token.json", "fine-grained-token.json"]) {
      const text = readFileSync(`test/fixtures/github/${name}`, "utf8");
      assert.equal(/gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}/.test(text), false);
    }
  });
});

describe("branch protection logic", () => {
  it("treats no protection + push as CRITICAL (the Sep 17 shape)", () => {
    const result = evaluateBranchProtection(probe(), 404);
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0]?.severity, "CRITICAL");
    assert.match(result.findings[0]?.title ?? "", /force-push or merge/);
  });

  it("produces no finding when protection exists", () => {
    const result = evaluateBranchProtection(probe(), 200);
    assert.deepEqual(result.findings, []);
    assert.equal(result.unverifiable, undefined);
  });

  it("reports 403 as could-not-verify, not as protected", () => {
    const result = evaluateBranchProtection(probe(), 403);
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0]?.severity, "LOW");
    assert.match(result.unverifiable ?? "", /could not read branch protection/);
  });
});

describe("token discovery", () => {
  const neverExec = () => ({ status: 1, stdout: "", stderr: "" });

  it("prefers GITHUB_TOKEN, then GH_TOKEN, then gh", () => {
    assert.equal(discoverGitHubToken({ GITHUB_TOKEN: "a", GH_TOKEN: "b" }, neverExec)?.source, "GITHUB_TOKEN env");
    assert.equal(discoverGitHubToken({ GH_TOKEN: "b" }, neverExec)?.source, "GH_TOKEN env");
    assert.equal(
      discoverGitHubToken({}, () => ({ status: 0, stdout: "ghs_abc\n", stderr: "" }))?.source,
      "gh auth token",
    );
    assert.equal(discoverGitHubToken({}, neverExec), null);
  });

  it("removes ambient token variables before asking gh", () => {
    let sawAmbient: string | undefined = "not called";
    discoverGitHubToken({ GITHUB_TOKEN: "   " }, (_cmd, _args, env) => {
      sawAmbient = env.GITHUB_TOKEN;
      return { status: 1, stdout: "", stderr: "" };
    });
    assert.equal(sawAmbient, undefined);
  });
});

describe("GitHub leg integration", () => {
  it("runs G1-G4 end to end against a stub API and never leaks the token", async () => {
    const stub = await startStub({
      "/user": USER,
      "/user/repos": REPOS,
      "/repos/acme/api": {
        status: 200,
        headers: { "x-accepted-github-permissions": "contents=write" },
        body: {
          full_name: "acme/api",
          default_branch: "main",
          permissions: { admin: false, maintain: false, push: true, triage: false, pull: true },
        },
      },
      "/repos/other/docs": {
        status: 200,
        body: {
          full_name: "other/docs",
          default_branch: "main",
          permissions: { admin: false, maintain: false, push: false, triage: false, pull: true },
        },
      },
      "/repos/acme/api/branches/main/protection": {
        status: 404,
        body: { message: "Branch not protected" },
      },
      "/user/orgs": { status: 200, body: [{ login: "acme" }] },
      "/user/memberships/orgs/acme": { status: 200, body: { role: "admin", state: "active" } },
    });

    try {
      const result = await runGitHubAudit({
        env: { GITHUB_TOKEN: TOKEN },
        apiBase: stub.url,
        exec: () => ({ status: 1, stdout: "", stderr: "" }),
      });

      assert.equal(result.ran, true);
      assert.equal(result.error, undefined);
      assert.equal(result.skipped, undefined);
      assert.ok(result.findings.some((f) => f.id === "G1" && f.severity === "CRITICAL"));
      assert.ok(result.findings.some((f) => f.id === "G2" && f.severity === "MEDIUM"));
      assert.ok(result.findings.some((f) => f.id === "G3" && f.severity === "CRITICAL"));
      assert.ok(result.findings.some((f) => f.id === "G4" && f.severity === "CRITICAL"));

      const report = buildReport(outcome(result));
      assert.equal(JSON.stringify(report).includes(TOKEN), false);
      assert.equal(JSON.stringify(result).includes(TOKEN), false);

      // The token was used as a bearer header, but never in a URL.
      assert.ok(stub.requests.length >= 6);
      assert.ok(stub.requests.every((request) => request.authorization === `Bearer ${TOKEN}`));
      assert.ok(stub.requests.every((request) => !request.path.includes(TOKEN)));
    } finally {
      await stub.close();
    }
  });

  it("reports no repo findings when the token has no repository access", async () => {
    const stub = await startStub({
      "/user": {
        status: 200,
        headers: { "x-oauth-scopes": "read:user" },
        body: { login: "stub-user" },
      },
      "/user/repos": { status: 200, body: [] },
      "/user/orgs": { status: 200, body: [] },
    });

    try {
      const result = await runGitHubAudit({
        env: { GITHUB_TOKEN: TOKEN },
        apiBase: stub.url,
        exec: () => ({ status: 1, stdout: "", stderr: "" }),
      });

      assert.equal(result.findings.length, 1);
      assert.equal(result.findings[0]?.id, "G1");
      assert.equal(result.findings[0]?.severity, "LOW");
      assert.equal(result.findings.some((f) => f.id === "G2" || f.id === "G3"), false);
    } finally {
      await stub.close();
    }
  });

  it("reports an unreadable org membership as could-not-verify", async () => {
    const stub = await startStub({
      "/user": {
        status: 200,
        headers: { "x-oauth-scopes": "repo" },
        body: { login: "stub-user" },
      },
      "/user/repos": { status: 200, body: [] },
      "/user/orgs": { status: 200, body: [{ login: "acme" }] },
      "/user/memberships/orgs/acme": { status: 404, body: { message: "Not Found" } },
    });

    try {
      const result = await runGitHubAudit({
        env: { GITHUB_TOKEN: TOKEN },
        apiBase: stub.url,
        exec: () => ({ status: 1, stdout: "", stderr: "" }),
      });

      assert.equal(result.findings.some((f) => f.id === "G4"), false);
      assert.ok(
        (result.unverifiable ?? []).some((item) => /membership role for acme/.test(item)),
      );
    } finally {
      await stub.close();
    }
  });

  it("reports a 403 on branch protection as could-not-verify, not protected", async () => {    const stub = await startStub({
      "/user": {
        status: 200,
        headers: { "x-oauth-scopes": "repo" },
        body: { login: "stub-user" },
      },
      "/user/repos": {
        status: 200,
        body: [
          { owner: { login: "acme" }, name: "api", full_name: "acme/api", default_branch: "main" },
        ],
      },
      "/repos/acme/api": {
        status: 200,
        body: {
          full_name: "acme/api",
          default_branch: "main",
          permissions: { admin: false, maintain: false, push: true, triage: false, pull: true },
        },
      },
      "/repos/acme/api/branches/main/protection": {
        status: 403,
        body: { message: "Resource not accessible" },
      },
      "/user/orgs": { status: 200, body: [] },
    });

    try {
      const result = await runGitHubAudit({
        env: { GITHUB_TOKEN: TOKEN },
        apiBase: stub.url,
        exec: () => ({ status: 1, stdout: "", stderr: "" }),
      });

      assert.equal(result.findings.some((f) => f.severity === "CRITICAL"), false);
      assert.ok(result.findings.some((f) => f.id === "G3" && f.severity === "LOW"));
      assert.ok((result.unverifiable ?? []).some((item) => /could not read branch protection/.test(item)));
    } finally {
      await stub.close();
    }
  });

  it("handles a fine-grained token honestly: no scopes invented, protection unverifiable", async () => {
    const stub = await startStub({
      "/user": FINE_FIXTURE.responses.user,
      "/user/repos": {
        status: 200,
        body: [
          {
            owner: { login: "octocat" },
            name: "example",
            full_name: "octocat/example",
            default_branch: "main",
          },
        ],
      },
      "/repos/octocat/example": FINE_FIXTURE.responses.repo,
      "/repos/octocat/example/branches/main/protection": FINE_FIXTURE.responses.repoProtection,
      "/user/orgs": { status: 200, body: [] },
    });

    try {
      const result = await runGitHubAudit({
        env: { GITHUB_TOKEN: FINE_GRAINED_TOKEN },
        apiBase: stub.url,
        exec: () => ({ status: 1, stdout: "", stderr: "" }),
      });

      assert.equal(result.error, undefined);
      // G1 must not invent classic scopes for a fine-grained token.
      assert.equal(result.findings.some((f) => f.id === "G1"), false);
      assert.ok(
        (result.unverifiable ?? []).some((item) => /fine-grained token/i.test(item)),
      );
      // G2 sees the write permission via the probe response...
      assert.ok(result.findings.some((f) => f.id === "G2" && f.severity === "MEDIUM"));
      // ...and G3 reports "could not verify" rather than claiming protection or danger.
      assert.ok(result.findings.some((f) => f.id === "G3" && f.severity === "LOW"));
      assert.equal(result.findings.some((f) => f.severity === "CRITICAL"), false);
      assert.equal(JSON.stringify(result).includes(FINE_GRAINED_TOKEN), false);
    } finally {
      await stub.close();
    }
  });

  it("uses the installation repositories endpoint for installation tokens", async () => {
    const installToken = "ghs_" + "I".repeat(36);
    const stub = await startStub({
      "/user": { status: 200, headers: {}, body: { login: "github-actions[bot]" } },
      "/installation/repositories": {
        status: 200,
        body: {
          repositories: [
            {
              owner: { login: "acme" },
              name: "api",
              full_name: "acme/api",
              default_branch: "main",
            },
          ],
        },
      },
      "/repos/acme/api": {
        status: 200,
        body: {
          full_name: "acme/api",
          default_branch: "main",
          permissions: { admin: false, maintain: false, push: false, triage: false, pull: true },
        },
      },
      "/user/orgs": { status: 200, body: [] },
    });

    try {
      const result = await runGitHubAudit({
        env: { GITHUB_TOKEN: installToken },
        apiBase: stub.url,
        exec: () => ({ status: 1, stdout: "", stderr: "" }),
      });

      assert.ok(stub.requests.some((r) => r.path === "/installation/repositories"));
      assert.ok(
        (result.unverifiable ?? []).some((item) => /installation token/i.test(item)),
      );
      assert.equal(result.findings.some((f) => f.id === "G3"), false);
      assert.equal(JSON.stringify(result).includes(installToken), false);
    } finally {
      await stub.close();
    }
  });
});
