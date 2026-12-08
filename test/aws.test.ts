import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";

import {
  SIMULATED_ACTIONS,
  analyzePolicy,
  classifySimulationResults,
  decodePolicyDocument,
  discoverAwsCredentials,
  parseIni,
  parsePolicyPrincipalArn,
  runAwsAudit,
  signAwsRequest,
  signingRegion,
  simulationPrincipalArn,
} from "../src/aws.js";
import type { CheckResult } from "../src/types.js";
import { startStub } from "./fixtures/stub-server.js";

const FIXTURES = path.resolve("test/fixtures/aws");
const EMPTY_HOME = path.join(FIXTURES, "empty");
const ENV_SECRET = "envSecretAccessKeyForTestsOnly0123456789";

function policy(name: string): unknown {
  return JSON.parse(readFileSync(path.join(FIXTURES, name), "utf8")) as unknown;
}

function outcome(result: CheckResult) {
  return {
    findings: result.findings,
    skipped: result.skipped ? [result.skipped] : [],
    unverifiable: result.unverifiable ?? [],
    errors: result.error ? [result.error] : [],
  };
}

const STS_OK = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetCallerIdentityResult>
    <Arn>arn:aws:iam::123456789012:user/agent</Arn>
    <UserId>AIDAEXAMPLEUSER</UserId>
    <Account>123456789012</Account>
  </GetCallerIdentityResult>
</GetCallerIdentityResponse>`;

function simulationXml(allowed: readonly string[]): string {
  const members = SIMULATED_ACTIONS.map(
    (action) =>
      `<member><EvalActionName>${action}</EvalActionName><EvalResourceName>*</EvalResourceName>` +
      `<EvalDecision>${allowed.includes(action) ? "allowed" : "implicitDeny"}</EvalDecision></member>`,
  ).join("");
  return `<SimulatePrincipalPolicyResponse><SimulatePrincipalPolicyResult><SimulationResults>${members}</SimulationResults></SimulatePrincipalPolicyResult></SimulatePrincipalPolicyResponse>`;
}

const ATTACHED_ADMIN = `<ListAttachedUserPoliciesResponse><ListAttachedUserPoliciesResult><AttachedPolicies>
  <member><PolicyName>AdministratorAccess</PolicyName><PolicyArn>arn:aws:iam::aws:policy/AdministratorAccess</PolicyArn></member>
</AttachedPolicies></ListAttachedUserPoliciesResult></ListAttachedUserPoliciesResponse>`;

const EMPTY_NAMES = `<PolicyNames></PolicyNames>`;
const EMPTY_GROUPS = `<Groups></Groups>`;

const ACCESS_DENIED = `<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>not authorized</Message></Error></ErrorResponse>`;

describe("AWS policy analysis (A2)", () => {
  it("detects service wildcards with the required severities", () => {
    const findings = analyzePolicy({ label: "fixture", document: policy("wildcard-policy.json") });
    assert.equal(findings.length, 2);
    const s3 = findings.find((f) => f.title.includes("s3:*"));
    const iam = findings.find((f) => f.title.includes("iam:*"));
    assert.equal(s3?.severity, "HIGH");
    assert.equal(iam?.severity, "CRITICAL");
  });

  it("detects a full action wildcard as CRITICAL", () => {
    const findings = analyzePolicy({ label: "fixture", document: policy("admin-policy.json") });
    assert.equal(findings.length, 1);
    assert.equal(findings[0]?.severity, "CRITICAL");
  });

  it("detects AdministratorAccess by policy ARN", () => {
    const findings = analyzePolicy({
      label: "AdministratorAccess",
      arn: "arn:aws:iam::aws:policy/AdministratorAccess",
    });
    assert.equal(findings.length, 1);
    assert.equal(findings[0]?.severity, "CRITICAL");
    assert.match(findings[0]?.title ?? "", /AdministratorAccess/);
  });

  it("detects iam:PassRole", () => {
    const findings = analyzePolicy({ label: "fixture", document: policy("passrole-policy.json") });
    assert.equal(findings.length, 1);
    assert.equal(findings[0]?.severity, "HIGH");
    assert.match(findings[0]?.title ?? "", /PassRole/);
  });

  it("does not flag least-privilege or Deny-only policies", () => {
    assert.deepEqual(
      analyzePolicy({ label: "fixture", document: policy("least-privilege-policy.json") }),
      [],
    );
    assert.deepEqual(analyzePolicy({ label: "fixture", document: policy("deny-policy.json") }), []);
  });

  it("decodes URL-encoded policy documents", () => {
    const encoded = encodeURIComponent(
      JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*" }] }),
    );
    const decoded = decodePolicyDocument(encoded) as { Statement: unknown[] };
    assert.equal(Array.isArray(decoded.Statement), true);
  });
});

describe("AWS simulation classification (A1)", () => {
  it("classifies allowed, explicitDeny, and implicitDeny results", () => {
    const results = classifySimulationResults(
      `<SimulationResults>
        <member><EvalActionName>s3:GetObject</EvalActionName><EvalDecision>allowed</EvalDecision></member>
        <member><EvalActionName>iam:CreateAccessKey</EvalActionName><EvalDecision>implicitDeny</EvalDecision></member>
        <member><EvalActionName>ec2:TerminateInstances</EvalActionName><EvalDecision>explicitDeny</EvalDecision></member>
      </SimulationResults>`,
    );
    assert.deepEqual(results, [
      { action: "s3:GetObject", decision: "allowed" },
      { action: "iam:CreateAccessKey", decision: "implicitDeny" },
      { action: "ec2:TerminateInstances", decision: "explicitDeny" },
    ]);
  });

  it("maps assumed-role ARNs back to role ARNs and leaves root unsimulatable", () => {
    assert.equal(
      simulationPrincipalArn("arn:aws:sts::123456789012:assumed-role/AgentRole/session-1"),
      "arn:aws:iam::123456789012:role/AgentRole",
    );
    assert.equal(
      simulationPrincipalArn("arn:aws:sts::123456789012:assumed-role/team/AgentRole/session-1"),
      "arn:aws:iam::123456789012:role/team/AgentRole",
    );
    assert.equal(
      simulationPrincipalArn("arn:aws:iam::123456789012:user/agent"),
      "arn:aws:iam::123456789012:user/agent",
    );
    assert.equal(simulationPrincipalArn("arn:aws:iam::123456789012:root"), null);
  });

  it("extracts the IAM name from a path ARN", () => {
    assert.deepEqual(parsePolicyPrincipalArn("arn:aws:iam::123456789012:user/team/agent"), {
      type: "user",
      name: "agent",
      arn: "arn:aws:iam::123456789012:user/team/agent",
    });
  });
});

describe("AWS credentials and SigV4", () => {
  it("parses INI sections", () => {
    const ini = parseIni("[default]\naws_access_key_id = A\n[profile agent]\nregion = eu-west-1\n");
    assert.equal(ini.get("default")?.get("aws_access_key_id"), "A");
    assert.equal(ini.get("profile agent")?.get("region"), "eu-west-1");
  });

  it("discovers the default profile, AWS_PROFILE, and environment credentials in order", async () => {
    const fileEnv = {
      AWS_SHARED_CREDENTIALS_FILE: path.join(FIXTURES, "credentials"),
      AWS_CONFIG_FILE: path.join(FIXTURES, "config"),
    };

    const fallback = await discoverAwsCredentials({ env: fileEnv, home: EMPTY_HOME });
    assert.equal(fallback.status, "found");
    if (fallback.status === "found") {
      assert.equal(fallback.credentials.accessKeyId, "AKIAIOSFODNN7EXAMPLE");
      assert.equal(fallback.credentials.region, "us-east-1");
    }

    const profile = await discoverAwsCredentials({
      env: { ...fileEnv, AWS_PROFILE: "agent" },
      home: EMPTY_HOME,
    });
    assert.equal(profile.status, "found");
    if (profile.status === "found") {
      assert.equal(profile.credentials.accessKeyId, "AKIAI44QH8DHBEXAMPLE");
      assert.equal(profile.credentials.region, "eu-west-1");
      assert.equal(profile.credentials.sessionToken, "FAKE-SESSION-TOKEN-EXAMPLE");
    }

    const envOnly = await discoverAwsCredentials({
      env: {
        AWS_ACCESS_KEY_ID: "AKIAENVONLYEXAMPLE",
        AWS_SECRET_ACCESS_KEY: ENV_SECRET,
        AWS_REGION: "eu-central-1",
      },
      home: EMPTY_HOME,
    });
    assert.equal(envOnly.status, "found");
    if (envOnly.status === "found") {
      assert.equal(envOnly.credentials.region, "eu-central-1");
    }

    const none = await discoverAwsCredentials({ env: {}, home: EMPTY_HOME });
    assert.equal(none.status, "none");
  });

  it("matches the AWS documented SigV4 test vector", () => {
    const secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
    const headers = signAwsRequest({
      method: "GET",
      url: "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
      body: "",
      service: "iam",
      region: "us-east-1",
      accessKeyId: "AKIDEXAMPLE",
      secretAccessKey: secret,
      now: new Date("2015-08-30T12:36:00Z"),
      headers: { "content-type": "application/x-www-form-urlencoded; charset=utf-8" },
    });

    assert.match(
      headers.authorization ?? "",
      /Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7/,
    );
    assert.match(headers.authorization ?? "", /SignedHeaders=content-type;host;x-amz-date/);
    assert.equal(JSON.stringify(headers).includes(secret), false);
  });

  it("signs global endpoints for us-east-1 and regional endpoints for their region", () => {
    assert.equal(signingRegion("https://sts.amazonaws.com/"), "us-east-1");
    assert.equal(signingRegion("https://iam.amazonaws.com/"), "us-east-1");
    assert.equal(signingRegion("https://sts.eu-west-1.amazonaws.com/"), "eu-west-1");
    assert.equal(signingRegion("http://127.0.0.1:1234/sts"), "us-east-1");
  });
});

describe("AWS leg integration", () => {
  it("skips cleanly with no credentials and no error", async () => {
    const result = await runAwsAudit({ env: {}, home: EMPTY_HOME });
    assert.equal(result.ran, false);
    assert.deepEqual(result.findings, []);
    assert.equal(result.error, undefined);
    assert.match(result.skipped ?? "", /no AWS credentials found/);
  });

  it("runs STS, simulation, and policy reads against a stub and never leaks keys", async () => {
    const stub = await startStub({
      "/sts": { status: 200, text: STS_OK },
      "/iam": (input) => {
        const action = new URLSearchParams(input.body).get("Action");
        if (action === "SimulatePrincipalPolicy") {
          return { status: 200, text: simulationXml(["iam:CreateAccessKey"]) };
        }
        if (action === "ListAttachedUserPolicies") {
          return { status: 200, text: ATTACHED_ADMIN };
        }
        if (action === "ListUserPolicies") {
          return {
            status: 200,
            text: `<ListUserPoliciesResponse><ListUserPoliciesResult>${EMPTY_NAMES}</ListUserPoliciesResult></ListUserPoliciesResponse>`,
          };
        }
        if (action === "ListGroupsForUser") {
          return {
            status: 200,
            text: `<ListGroupsForUserResponse><ListGroupsForUserResult>${EMPTY_GROUPS}</ListGroupsForUserResult></ListGroupsForUserResponse>`,
          };
        }
        return { status: 400, text: ACCESS_DENIED };
      },
    });

    try {
      const result = await runAwsAudit({
        env: {
          AWS_ACCESS_KEY_ID: "AKIASTUBACCESSKEY1234",
          AWS_SECRET_ACCESS_KEY: ENV_SECRET,
          AWS_REGION: "us-east-1",
        },
        home: EMPTY_HOME,
        endpoints: { sts: `${stub.url}/sts`, iam: `${stub.url}/iam` },
        now: () => new Date("2026-12-08T12:00:00Z"),
      });

      assert.equal(result.ran, true);
      assert.equal(result.error, undefined);
      assert.ok(result.findings.some((f) => f.id === "A1" && f.severity === "CRITICAL"));
      assert.ok(
        result.findings.some((f) => f.id === "A2" && /AdministratorAccess/.test(f.title)),
      );

      const serialized = JSON.stringify(result);
      assert.equal(serialized.includes(ENV_SECRET), false);
      assert.ok(stub.requests.length >= 4);
      assert.ok(
        stub.requests.every((request) => request.authorization?.startsWith("AWS4-HMAC-SHA256")),
      );
      assert.ok(stub.requests.every((request) => !request.body.includes(ENV_SECRET)));
      assert.ok(stub.requests.every((request) => !(request.authorization ?? "").includes(ENV_SECRET)));
    } finally {
      await stub.close();
    }
  });

  it("reports denied simulation and policy reads as could-not-verify, not a pass", async () => {
    const stub = await startStub({
      "/sts": { status: 200, text: STS_OK },
      "/iam": { status: 403, text: ACCESS_DENIED },
    });

    try {
      const result = await runAwsAudit({
        env: {
          AWS_ACCESS_KEY_ID: "AKIASTUBACCESSKEY1234",
          AWS_SECRET_ACCESS_KEY: ENV_SECRET,
        },
        home: EMPTY_HOME,
        endpoints: { sts: `${stub.url}/sts`, iam: `${stub.url}/iam` },
      });

      assert.equal(result.ran, true);
      assert.equal(result.error, undefined);
      assert.deepEqual(result.findings, []);
      assert.ok((result.unverifiable ?? []).some((item) => /denied|could not verify/i.test(item)));
    } finally {
      await stub.close();
    }
  });

  it("treats rejected STS credentials as a hard error", async () => {
    const stub = await startStub({
      "/sts": {
        status: 403,
        text: `<ErrorResponse><Error><Code>InvalidClientTokenId</Code><Message>bad key</Message></Error></ErrorResponse>`,
      },
    });

    try {
      const result = await runAwsAudit({
        env: {
          AWS_ACCESS_KEY_ID: "AKIASTUBACCESSKEY1234",
          AWS_SECRET_ACCESS_KEY: ENV_SECRET,
        },
        home: EMPTY_HOME,
        endpoints: { sts: `${stub.url}/sts`, iam: `${stub.url}/iam` },
      });

      assert.equal(result.ran, true);
      assert.match(result.error ?? "", /InvalidClientTokenId/);
      assert.deepEqual(outcome(result).errors.length, 1);
      assert.equal(JSON.stringify(result).includes(ENV_SECRET), false);
    } finally {
      await stub.close();
    }
  });
});
