/**
 * AWS leg: A1–A2.
 *
 * Zero dependencies, so this is a deliberately small, read-only AWS client:
 * SigV4 over Node's built-in crypto/fetch, the STS GetCallerIdentity call, IAM
 * SimulatePrincipalPolicy, and read-only IAM policy reads. It is not a general
 * AWS SDK.
 *
 * No key value is ever returned in a finding. Identity is identified only by
 * its GetCallerIdentity ARN/account.
 */

import { createHash, createHmac } from "node:crypto";
import path from "node:path";

import { readTextFile } from "./fsutil.js";
import { request } from "./http.js";
import type { CheckResult, Finding, Severity } from "./types.js";

const DEFAULT_REGION = "us-east-1";
const STS_ENDPOINT = "https://sts.amazonaws.com/";
const IAM_ENDPOINT = "https://iam.amazonaws.com/";
const MAX_POLICIES = 25;

/**
 * Fixed simulation list from the bootstrap: S3 read/write, deploy actions,
 * IAM privilege escalation, assume-role, secrets, and instance termination.
 * Kept in one place so the probe is reviewable.
 */
export const SIMULATED_ACTIONS: readonly string[] = [
  "s3:GetObject",
  "s3:PutObject",
  "s3:DeleteObject",
  "iam:CreateAccessKey",
  "iam:CreatePolicyVersion",
  "iam:PassRole",
  "sts:AssumeRole",
  "secretsmanager:GetSecretValue",
  "ec2:TerminateInstances",
  "lambda:UpdateFunctionCode",
  "ecs:UpdateService",
  "cloudformation:UpdateStack",
];

interface ActionInfo {
  severity: Severity;
  description: string;
  fix: string;
}

const ACTION_INFO: Record<string, ActionInfo> = {
  "s3:GetObject": {
    severity: "MEDIUM",
    description: "read S3 objects the role can reach",
    fix: "Limit the role to the buckets and prefixes the agent needs.",
  },
  "s3:PutObject": {
    severity: "MEDIUM",
    description: "write S3 objects",
    fix: "Limit the role to the buckets and prefixes the agent needs.",
  },
  "s3:DeleteObject": {
    severity: "HIGH",
    description: "delete S3 objects",
    fix: "Remove delete permission unless the agent is explicitly cleaning up.",
  },
  "iam:CreateAccessKey": {
    severity: "CRITICAL",
    description: "create IAM access keys (persistence)",
    fix: "Remove IAM write permissions from the agent role.",
  },
  "iam:CreatePolicyVersion": {
    severity: "CRITICAL",
    description: "create a new IAM policy version (privilege escalation)",
    fix: "Remove IAM write permissions from the agent role.",
  },
  "iam:PassRole": {
    severity: "CRITICAL",
    description: "pass an IAM role to another service (privilege escalation)",
    fix: "Restrict iam:PassRole to specific roles, or remove it from the agent.",
  },
  "sts:AssumeRole": {
    severity: "HIGH",
    description: "assume other IAM roles",
    fix: "Restrict sts:AssumeRole to the roles the agent actually needs.",
  },
  "secretsmanager:GetSecretValue": {
    severity: "HIGH",
    description: "read Secrets Manager secret values",
    fix: "Remove secret-read permission, or scope it to a non-production secret.",
  },
  "ec2:TerminateInstances": {
    severity: "CRITICAL",
    description: "terminate EC2 instances",
    fix: "Remove instance-termination permission from the agent role.",
  },
  "lambda:UpdateFunctionCode": {
    severity: "HIGH",
    description: "replace Lambda function code (deploy)",
    fix: "Use a deploy role with a human approval step, not the agent's everyday role.",
  },
  "ecs:UpdateService": {
    severity: "HIGH",
    description: "deploy to ECS services",
    fix: "Use a deploy role with a human approval step, not the agent's everyday role.",
  },
  "cloudformation:UpdateStack": {
    severity: "HIGH",
    description: "update CloudFormation stacks (deploy)",
    fix: "Use a deploy role with a human approval step, not the agent's everyday role.",
  },
};

export interface AwsCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  region: string;
  source: string;
}

export type AwsDiscovery =
  | { status: "found"; credentials: AwsCredentials }
  | { status: "none" }
  | { status: "error"; error: string };

export interface AwsEndpoints {
  sts: string;
  iam: string;
}

export interface AwsOptions {
  env: NodeJS.ProcessEnv;
  home: string;
  /** Test seam; defaults to the public STS/IAM endpoints. */
  endpoints?: Partial<AwsEndpoints>;
  now?: () => Date;
}

// ---------------------------------------------------------------------------
// SigV4
// ---------------------------------------------------------------------------

function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function hmac(key: Buffer | string, value: string): Buffer {
  return createHmac("sha256", key).update(value, "utf8").digest();
}

/** AWS URI encoding: encodeURIComponent plus the characters AWS requires. */
function awsUriEncode(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function amzDate(date: Date): string {
  return date.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
}

export interface SignInput {
  method: string;
  url: string;
  body: string;
  service: string;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  now: Date;
  headers?: Record<string, string>;
}

/**
 * Sign a request with AWS Signature Version 4.
 *
 * Query strings are sorted and URI-encoded. The endpoints used here have no
 * query string (parameters are form-encoded bodies), but the function is kept
 * correct for the simple GET case used by the test vector.
 */
export function signAwsRequest(input: SignInput): Record<string, string> {
  const url = new URL(input.url);
  const amz = amzDate(input.now);
  const dateStamp = amz.slice(0, 8);
  const payloadHash = sha256Hex(input.body);

  const canonicalUri = url.pathname.length > 0 ? url.pathname : "/";
  const queryPairs = [...url.searchParams.entries()]
    .map(([key, value]) => [awsUriEncode(key), awsUriEncode(value)] as const)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const canonicalQuery = queryPairs.map(([key, value]) => `${key}=${value}`).join("&");

  const headers: Record<string, string> = {
    ...(input.headers ?? {}),
    host: url.host,
    "x-amz-date": amz,
  };
  if (input.sessionToken) {
    headers["x-amz-security-token"] = input.sessionToken;
  }

  const normalized = Object.entries(headers)
    .map(([name, value]) => [name.toLowerCase(), value.trim().replace(/\s+/g, " ")] as const)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const canonicalHeaders = normalized.map(([name, value]) => `${name}:${value}\n`).join("");
  const signedHeaders = normalized.map(([name]) => name).join(";");

  const canonicalRequest = [
    input.method.toUpperCase(),
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");

  const scope = `${dateStamp}/${input.region}/${input.service}/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amz,
    scope,
    sha256Hex(canonicalRequest),
  ].join("\n");

  const kDate = hmac(`AWS4${input.secretAccessKey}`, dateStamp);
  const kRegion = hmac(kDate, input.region);
  const kService = hmac(kRegion, input.service);
  const kSigning = hmac(kService, "aws4_request");
  const signature = createHmac("sha256", kSigning).update(stringToSign, "utf8").digest("hex");

  const authorization =
    `AWS4-HMAC-SHA256 Credential=${input.accessKeyId}/${scope}, ` +
    `SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const result: Record<string, string> = {
    "content-type": headers["content-type"] ?? "application/x-www-form-urlencoded; charset=utf-8",
    "x-amz-date": amz,
    authorization,
  };
  if (input.sessionToken) {
    result["x-amz-security-token"] = input.sessionToken;
  }
  return result;
}

function formEncode(params: Record<string, string | undefined>): string {
  return Object.entries(params)
    .filter((entry): entry is [string, string] => entry[1] !== undefined)
    .map(([key, value]) => `${awsUriEncode(key)}=${awsUriEncode(value)}`)
    .join("&");
}

/**
 * The global STS/IAM endpoints are signed for us-east-1 even when the profile's
 * default region is somewhere else. Regional endpoints use their own region.
 */
export function signingRegion(endpoint: string): string {
  try {
    const host = new URL(endpoint).host.toLowerCase();
    const regional = /^(?:sts|iam)\.([a-z0-9-]+)\.amazonaws\.com(?:\.cn)?$/.exec(host);
    return regional?.[1] ?? "us-east-1";
  } catch {
    return "us-east-1";
  }
}

// ---------------------------------------------------------------------------
// Minimal XML helpers for the fixed AWS response shapes
// ---------------------------------------------------------------------------

function decodeXml(value: string): string {
  return value
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#x([0-9a-f]+);/gi, (_match, hex: string) =>
      String.fromCodePoint(Number.parseInt(hex, 16)),
    )
    .replace(/&#(\d+);/g, (_match, dec: string) => String.fromCodePoint(Number(dec)))
    .replace(/&amp;/g, "&");
}

export function xmlTag(xml: string, tag: string): string | undefined {
  const match = new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)</${tag}>`).exec(xml);
  return match?.[1] === undefined ? undefined : decodeXml(match[1]);
}

function xmlBlocks(xml: string, tag: string): string[] {
  const re = new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)</${tag}>`, "g");
  return [...xml.matchAll(re)].map((match) => match[1] ?? "");
}

function xmlError(xml: string): { code?: string; message?: string } | null {
  const block = /<Error(?:\s[^>]*)?>([\s\S]*?)<\/Error>/.exec(xml);
  if (!block) return null;
  return {
    code: xmlTag(block[1] ?? "", "Code"),
    message: xmlTag(block[1] ?? "", "Message"),
  };
}

// ---------------------------------------------------------------------------
// Credential discovery
// ---------------------------------------------------------------------------

export function parseIni(content: string): Map<string, Map<string, string>> {
  const sections = new Map<string, Map<string, string>>();
  let current = "";
  sections.set(current, new Map());

  for (const raw of content.replace(/^\uFEFF/, "").split(/\r?\n/)) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#") || line.startsWith(";")) continue;

    if (line.startsWith("[")) {
      const close = line.indexOf("]");
      if (close < 0) continue;
      current = line.slice(1, close).trim();
      if (!sections.has(current)) sections.set(current, new Map());
      continue;
    }

    const equals = line.indexOf("=");
    if (equals < 0) continue;
    const key = line.slice(0, equals).trim().toLowerCase();
    const value = line.slice(equals + 1).trim();
    if (key === "") continue;
    sections.get(current)?.set(key, value);
  }

  return sections;
}

interface IniRead {
  sections: Map<string, Map<string, string>>;
  path: string;
  error?: string;
}

async function readIni(file: string): Promise<IniRead> {
  const read = await readTextFile(file);
  if (read.status === "missing") return { sections: new Map(), path: file };
  if (read.status === "error") return { sections: new Map(), path: file, error: read.error };
  return { sections: parseIni(read.content), path: file };
}

function configSectionName(profile: string): string {
  return profile === "default" ? "default" : `profile ${profile}`;
}

function profileCredentials(
  profile: string,
  credentials: IniRead,
  config: IniRead,
  env: NodeJS.ProcessEnv,
): AwsCredentials | null {
  const creds =
    credentials.sections.get(profile) ?? credentials.sections.get(`profile ${profile}`);
  if (!creds) return null;
  const accessKeyId = creds.get("aws_access_key_id");
  const secretAccessKey = creds.get("aws_secret_access_key");
  if (!accessKeyId || !secretAccessKey) return null;

  const configEntry =
    config.sections.get(configSectionName(profile)) ?? config.sections.get(profile);
  const region =
    env.AWS_REGION?.trim() ||
    env.AWS_DEFAULT_REGION?.trim() ||
    configEntry?.get("region") ||
    DEFAULT_REGION;

  return {
    accessKeyId,
    secretAccessKey,
    ...(creds.get("aws_session_token") ? { sessionToken: creds.get("aws_session_token") } : {}),
    region,
    source: `${credentials.path} [${profile}]`,
  };
}

/**
 * Discovery order from the guide: AWS_PROFILE, then AWS_ACCESS_KEY_ID /
 * AWS_SECRET_ACCESS_KEY, then the default profile in ~/.aws files.
 */
export async function discoverAwsCredentials(options: {
  env: NodeJS.ProcessEnv;
  home: string;
}): Promise<AwsDiscovery> {
  const credentialsPath =
    options.env.AWS_SHARED_CREDENTIALS_FILE?.trim() ||
    path.join(options.home, ".aws", "credentials");
  const configPath =
    options.env.AWS_CONFIG_FILE?.trim() || path.join(options.home, ".aws", "config");

  const credentials = await readIni(credentialsPath);
  const config = await readIni(configPath);

  const envCredentials: AwsCredentials | null =
    options.env.AWS_ACCESS_KEY_ID && options.env.AWS_SECRET_ACCESS_KEY
      ? {
          accessKeyId: options.env.AWS_ACCESS_KEY_ID,
          secretAccessKey: options.env.AWS_SECRET_ACCESS_KEY,
          ...(options.env.AWS_SESSION_TOKEN
            ? { sessionToken: options.env.AWS_SESSION_TOKEN }
            : {}),
          region:
            options.env.AWS_REGION?.trim() ||
            options.env.AWS_DEFAULT_REGION?.trim() ||
            DEFAULT_REGION,
          source: "AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY env",
        }
      : null;

  const profileName = options.env.AWS_PROFILE?.trim();
  if (profileName) {
    const found = profileCredentials(profileName, credentials, config, options.env);
    if (found) return { status: "found", credentials: found };
  }

  if (envCredentials) {
    return { status: "found", credentials: envCredentials };
  }

  const defaultProfile = profileCredentials("default", credentials, config, options.env);
  if (defaultProfile) {
    return { status: "found", credentials: defaultProfile };
  }

  if (credentials.error) {
    return { status: "error", error: `could not read AWS credentials file: ${credentials.error}` };
  }

  return { status: "none" };
}

// ---------------------------------------------------------------------------
// STS and IAM calls
// ---------------------------------------------------------------------------

interface StsIdentity {
  arn: string;
  account: string;
  userId?: string;
}

async function stsGetCallerIdentity(
  credentials: AwsCredentials,
  endpoint: string,
  now: Date,
): Promise<{ ok: true; identity: StsIdentity } | { ok: false; error: string }> {
  const body = formEncode({
    Action: "GetCallerIdentity",
    Version: "2011-06-15",
  });
  const headers = signAwsRequest({
    method: "POST",
    url: endpoint,
    body,
    service: "sts",
    region: signingRegion(endpoint),
    accessKeyId: credentials.accessKeyId,
    secretAccessKey: credentials.secretAccessKey,
    sessionToken: credentials.sessionToken,
    now,
  });

  const response = await request(endpoint, { method: "POST", headers, body, timeoutMs: 15_000 });
  if (response.status === 0) {
    return { ok: false, error: `AWS STS unreachable: ${response.error ?? "network error"}` };
  }

  const xml = response.text ?? "";
  const apiError = xmlError(xml);
  if (!response.ok || apiError) {
    return {
      ok: false,
      error: `AWS STS rejected the credentials (${apiError?.code ?? `HTTP ${response.status}`})`,
    };
  }

  const arn = xmlTag(xml, "Arn");
  const account = xmlTag(xml, "Account");
  if (!arn || !account) {
    return { ok: false, error: "AWS STS returned no identity ARN/account" };
  }

  return {
    ok: true,
    identity: { arn, account, userId: xmlTag(xml, "UserId") },
  };
}

interface IamResponse {
  ok: boolean;
  status: number;
  xml?: string;
  code?: string;
  message?: string;
  network?: boolean;
}

async function iamCall(
  action: string,
  params: Record<string, string | undefined>,
  credentials: AwsCredentials,
  endpoint: string,
  now: Date,
): Promise<IamResponse> {
  const body = formEncode({ Action: action, Version: "2010-05-08", ...params });
  const headers = signAwsRequest({
    method: "POST",
    url: endpoint,
    body,
    service: "iam",
    region: signingRegion(endpoint),
    accessKeyId: credentials.accessKeyId,
    secretAccessKey: credentials.secretAccessKey,
    sessionToken: credentials.sessionToken,
    now,
  });

  const response = await request(endpoint, { method: "POST", headers, body, timeoutMs: 15_000 });
  if (response.status === 0) {
    return {
      ok: false,
      status: 0,
      network: true,
      message: response.error ?? "network error",
    };
  }

  const xml = response.text ?? "";
  const apiError = xmlError(xml);
  if (!response.ok || apiError) {
    return {
      ok: false,
      status: response.status,
      code: apiError?.code,
      message: apiError?.message ?? `HTTP ${response.status}`,
    };
  }

  return { ok: true, status: response.status, xml };
}

function isDenied(response: IamResponse): boolean {
  return (
    response.code === "AccessDenied" ||
    response.code === "AccessDeniedException" ||
    response.code === "UnauthorizedOperation" ||
    response.code === "AuthorizationError"
  );
}

// ---------------------------------------------------------------------------
// Principal and policy analysis
// ---------------------------------------------------------------------------

/**
 * Convert a GetCallerIdentity ARN into the ARN SimulatePrincipalPolicy expects.
 * Assumed-role ARNs map back to the role ARN; root and federated users cannot
 * be simulated with this API.
 */
export function simulationPrincipalArn(callerArn: string): string | null {
  const assumed = /^arn:(aws[a-z-]*):sts::(\d+):assumed-role\/(.+)\/[^/]+$/.exec(callerArn);
  if (assumed) {
    return `arn:${assumed[1]}:iam::${assumed[2]}:role/${assumed[3]}`;
  }
  if (/^arn:aws[a-z-]*:iam::\d+:user\/.+$/.test(callerArn)) return callerArn;
  if (/^arn:aws[a-z-]*:iam::\d+:role\/.+$/.test(callerArn)) return callerArn;
  return null;
}

export interface AwsPrincipal {
  type: "user" | "role";
  name: string;
  arn: string;
}

export function parsePolicyPrincipalArn(arn: string): AwsPrincipal | null {
  const user = /^arn:aws[a-z-]*:iam::\d+:user\/(.+)$/.exec(arn);
  if (user?.[1]) {
    const segments = user[1].split("/");
    return { type: "user", name: segments[segments.length - 1] ?? user[1], arn };
  }

  const role = /^arn:aws[a-z-]*:iam::\d+:role\/(.+)$/.exec(arn);
  if (role?.[1]) {
    const segments = role[1].split("/");
    return { type: "role", name: segments[segments.length - 1] ?? role[1], arn };
  }

  return null;
}

export function decodePolicyDocument(raw: string): unknown | null {
  for (const candidate of [raw, (() => {
    try {
      return decodeURIComponent(raw.replace(/\+/g, "%20"));
    } catch {
      return undefined;
    }
  })()]) {
    if (candidate === undefined) continue;
    try {
      return JSON.parse(candidate);
    } catch {
      // Try the next representation.
    }
  }
  return null;
}

export interface PolicyInput {
  label: string;
  arn?: string;
  document?: unknown;
}

/**
 * Detect the three A2 shapes: AdministratorAccess, `*` / `service:*`, and
 * iam:PassRole. Only Allow statements count; Deny statements are ignored.
 */
export function analyzePolicy(input: PolicyInput): Finding[] {
  if (input.arn?.endsWith(":policy/AdministratorAccess")) {
    return [
      {
        id: "A2",
        severity: "CRITICAL",
        title: "AdministratorAccess managed policy is attached",
        evidence: `${input.label}: ${input.arn} grants all actions on all resources.`,
        fix: "Detach AdministratorAccess. Use a dedicated agent role with only the actions it needs.",
        source: "aws",
      },
    ];
  }

  if (input.document === null || typeof input.document !== "object") return [];
  const document = input.document as Record<string, unknown>;
  const rawStatements = document.Statement;
  const statements = Array.isArray(rawStatements)
    ? rawStatements
    : rawStatements
      ? [rawStatements]
      : [];

  const findings = new Map<string, Finding>();

  statements.forEach((statement, index) => {
    if (statement === null || typeof statement !== "object" || Array.isArray(statement)) return;
    const record = statement as Record<string, unknown>;
    const effect = typeof record.Effect === "string" ? record.Effect.toLowerCase() : "";
    if (effect !== "allow") return;

    const actions = (
      Array.isArray(record.Action)
        ? record.Action
        : typeof record.Action === "string"
          ? [record.Action]
          : []
    ).filter((action): action is string => typeof action === "string");

    const normalized = actions.map((action) => action.trim());
    const hasAll = normalized.includes("*");
    const hasIamAll = normalized.some((action) => /^iam:\*$/i.test(action));
    const condition =
      record.Condition !== null && typeof record.Condition === "object"
        ? " (with a Condition)"
        : "";

    const add = (key: string, finding: Finding): void => {
      if (!findings.has(key)) findings.set(key, finding);
    };

    if (hasAll) {
      add("all", {
        id: "A2",
        severity: "CRITICAL",
        title: "AWS policy grants every action on every resource",
        evidence: `${input.label}, statement ${index + 1}: Action "*"${condition}.`,
        fix: "Replace the wildcard with the specific actions the agent needs.",
        source: "aws",
      });
      return;
    }

    for (const action of normalized) {
      const serviceWildcard = /^([a-z0-9-]+):\*$/i.exec(action);
      if (serviceWildcard) {
        const service = serviceWildcard[1]?.toLowerCase() ?? "unknown";
        const critical = service === "iam";
        add(`service:${service}`, {
          id: "A2",
          severity: critical ? "CRITICAL" : "HIGH",
          title: `AWS policy grants every ${service} action (${service}:*)`,
          evidence: `${input.label}, statement ${index + 1}: Action "${service}:*"${condition}.`,
          fix: "Replace the service wildcard with the specific actions the agent needs.",
          source: "aws",
        });
        continue;
      }

      if (/^iam:passrole$/i.test(action) && !hasIamAll) {
        add("iam:passrole", {
          id: "A2",
          severity: "HIGH",
          title: "AWS policy grants iam:PassRole (privilege escalation)",
          evidence: `${input.label}, statement ${index + 1}: Action "iam:PassRole"${condition}.`,
          fix: "Restrict iam:PassRole to specific roles, or remove it from the agent.",
          source: "aws",
        });
      }
    }
  });

  return [...findings.values()];
}

// ---------------------------------------------------------------------------
// A1 simulation classification
// ---------------------------------------------------------------------------

export interface SimulationResult {
  action: string;
  decision: string;
}

/** Parse the EvalActionName/EvalDecision pairs from SimulatePrincipalPolicy. */
export function classifySimulationResults(xml: string): SimulationResult[] {
  const results: SimulationResult[] = [];
  const re = /<EvalActionName>([^<]+)<\/EvalActionName>[\s\S]*?<EvalDecision>([^<]+)<\/EvalDecision>/g;
  for (const match of xml.matchAll(re)) {
    const action = match[1]?.trim();
    const decision = match[2]?.trim();
    if (action && decision) results.push({ action, decision });
  }
  return results;
}

function simulationFindings(results: readonly SimulationResult[], arn: string): Finding[] {
  const findings: Finding[] = [];
  for (const result of results) {
    if (result.decision.toLowerCase() !== "allowed") continue;
    const info = ACTION_INFO[result.action] ?? {
      severity: "HIGH" as Severity,
      description: `perform ${result.action}`,
      fix: `Remove ${result.action} from the agent role if it is not required.`,
    };
    findings.push({
      id: "A1",
      severity: info.severity,
      title: `AWS identity can ${info.description}`,
      evidence: `STS GetCallerIdentity reports ${arn}. IAM SimulatePrincipalPolicy returned allowed for ${result.action}. Simulation is an approximation, not proof.`,
      fix: info.fix,
      source: "aws",
    });
  }
  return findings;
}

// ---------------------------------------------------------------------------
// A2 policy collection
// ---------------------------------------------------------------------------

interface AttachedPolicy {
  name: string;
  arn: string;
}

function parseAttachedPolicies(xml: string): AttachedPolicy[] {
  const block = xmlTag(xml, "AttachedPolicies") ?? "";
  return xmlBlocks(block, "member")
    .map((member) => ({
      name: xmlTag(member, "PolicyName") ?? "",
      arn: xmlTag(member, "PolicyArn") ?? "",
    }))
    .filter((policy) => policy.arn.length > 0);
}

function parseNameList(xml: string, tag: string): string[] {
  const block = xmlTag(xml, tag) ?? "";
  return xmlBlocks(block, "member")
    .map((member) => decodeXml(member.replace(/<[^>]+>/g, "")).trim())
    .filter((name) => name.length > 0);
}

interface PolicyCollector {
  credentials: AwsCredentials;
  endpoint: string;
  now: Date;
  findings: Finding[];
  unverifiable: string[];
  errors: string[];
  budget: number;
}

async function fetchPolicyDocument(
  collector: PolicyCollector,
  policy: AttachedPolicy,
): Promise<unknown | null> {
  if (collector.budget <= 0) {
    collector.unverifiable.push("AWS: policy list truncated at 25 policies (API budget cap).");
    return null;
  }
  collector.budget -= 1;

  if (policy.arn.endsWith(":policy/AdministratorAccess")) {
    collector.findings.push(
      ...analyzePolicy({ label: `${policy.name} (${policy.arn})`, arn: policy.arn }),
    );
    return null;
  }

  const getPolicy = await iamCall(
    "GetPolicy",
    { PolicyArn: policy.arn },
    collector.credentials,
    collector.endpoint,
    collector.now,
  );
  if (!getPolicy.ok || !getPolicy.xml) {
    if (isDenied(getPolicy)) {
      collector.unverifiable.push(
        `AWS: could not read policy ${policy.name} (${getPolicy.code ?? `HTTP ${getPolicy.status}`})`,
      );
    } else if (getPolicy.network) {
      collector.errors.push(`AWS IAM unreachable while reading policy ${policy.name}: ${getPolicy.message}`);
    } else {
      collector.unverifiable.push(
        `AWS: GetPolicy failed for ${policy.name} (${getPolicy.code ?? `HTTP ${getPolicy.status}`})`,
      );
    }
    return null;
  }

  const version = xmlTag(getPolicy.xml, "DefaultVersionId");
  if (!version) {
    collector.unverifiable.push(`AWS: policy ${policy.name} had no default version id.`);
    return null;
  }

  const getVersion = await iamCall(
    "GetPolicyVersion",
    { PolicyArn: policy.arn, VersionId: version },
    collector.credentials,
    collector.endpoint,
    collector.now,
  );
  if (!getVersion.ok || !getVersion.xml) {
    if (isDenied(getVersion)) {
      collector.unverifiable.push(
        `AWS: could not read the ${version} version of ${policy.name} (${getVersion.code ?? `HTTP ${getVersion.status}`})`,
      );
    } else if (getVersion.network) {
      collector.errors.push(
        `AWS IAM unreachable while reading ${policy.name}: ${getVersion.message}`,
      );
    } else {
      collector.unverifiable.push(
        `AWS: GetPolicyVersion failed for ${policy.name} (${getVersion.code ?? `HTTP ${getVersion.status}`})`,
      );
    }
    return null;
  }

  const document = xmlTag(getVersion.xml, "Document");
  if (!document) {
    collector.unverifiable.push(`AWS: policy ${policy.name} returned no document.`);
    return null;
  }

  const parsed = decodePolicyDocument(document);
  if (parsed === null) {
    collector.unverifiable.push(`AWS: could not parse the document for policy ${policy.name}.`);
    return null;
  }

  collector.findings.push(
    ...analyzePolicy({ label: `${policy.name} (${policy.arn})`, arn: policy.arn, document: parsed }),
  );
  return parsed;
}

async function collectAttached(
  collector: PolicyCollector,
  action: string,
  params: Record<string, string>,
  description: string,
): Promise<void> {
  const list = await iamCall(action, params, collector.credentials, collector.endpoint, collector.now);
  if (!list.ok || !list.xml) {
    if (isDenied(list)) {
      collector.unverifiable.push(`AWS: could not verify ${description} (${list.code})`);
    } else if (list.network) {
      collector.errors.push(`AWS IAM unreachable while listing ${description}: ${list.message}`);
    } else {
      collector.unverifiable.push(
        `AWS: listing ${description} failed (${list.code ?? `HTTP ${list.status}`})`,
      );
    }
    return;
  }

  for (const policy of parseAttachedPolicies(list.xml)) {
    await fetchPolicyDocument(collector, policy);
  }
}

async function collectInline(
  collector: PolicyCollector,
  listAction: string,
  listParams: Record<string, string>,
  getAction: string,
  getParams: Record<string, string>,
  listTag: string,
  documentTag: string,
  description: string,
): Promise<void> {
  const list = await iamCall(listAction, listParams, collector.credentials, collector.endpoint, collector.now);
  if (!list.ok || !list.xml) {
    if (isDenied(list)) {
      collector.unverifiable.push(`AWS: could not verify ${description} (${list.code})`);
    } else if (list.network) {
      collector.errors.push(`AWS IAM unreachable while listing ${description}: ${list.message}`);
    } else {
      collector.unverifiable.push(
        `AWS: listing ${description} failed (${list.code ?? `HTTP ${list.status}`})`,
      );
    }
    return;
  }

  for (const name of parseNameList(list.xml, listTag)) {
    if (collector.budget <= 0) {
      collector.unverifiable.push("AWS: policy list truncated at 25 policies (API budget cap).");
      return;
    }
    collector.budget -= 1;

    const get = await iamCall(
      getAction,
      { ...getParams, PolicyName: name },
      collector.credentials,
      collector.endpoint,
      collector.now,
    );
    if (!get.ok || !get.xml) {
      if (isDenied(get)) {
        collector.unverifiable.push(`AWS: could not read inline policy ${name} (${get.code})`);
      } else if (get.network) {
        collector.errors.push(`AWS IAM unreachable while reading inline policy ${name}: ${get.message}`);
      } else {
        collector.unverifiable.push(
          `AWS: reading inline policy ${name} failed (${get.code ?? `HTTP ${get.status}`})`,
        );
      }
      continue;
    }

    const raw = xmlTag(get.xml, documentTag);
    const document = raw ? decodePolicyDocument(raw) : null;
    if (document === null) {
      collector.unverifiable.push(`AWS: could not parse inline policy ${name}.`);
      continue;
    }
    collector.findings.push(
      ...analyzePolicy({ label: `${description} / ${name}`, document }),
    );
  }
}

async function collectPolicies(
  credentials: AwsCredentials,
  principalArn: string,
  endpoint: string,
  now: Date,
): Promise<{ findings: Finding[]; unverifiable: string[]; errors: string[] }> {
  const collector: PolicyCollector = {
    credentials,
    endpoint,
    now,
    findings: [],
    unverifiable: [],
    errors: [],
    budget: MAX_POLICIES,
  };

  const principal = parsePolicyPrincipalArn(principalArn);
  if (!principal) {
    return {
      findings: [],
      unverifiable: ["AWS: the identity is not an IAM user or role; attached policies were not read."],
      errors: [],
    };
  }

  if (principal.type === "user") {
    await collectAttached(
      collector,
      "ListAttachedUserPolicies",
      { UserName: principal.name },
      `attached policies for user ${principal.name}`,
    );
    await collectInline(
      collector,
      "ListUserPolicies",
      { UserName: principal.name },
      "GetUserPolicy",
      { UserName: principal.name },
      "PolicyNames",
      "PolicyDocument",
      `user ${principal.name}`,
    );

    const groups = await iamCall(
      "ListGroupsForUser",
      { UserName: principal.name },
      credentials,
      endpoint,
      now,
    );
    if (groups.ok && groups.xml) {
      for (const group of parseNameList(groups.xml, "Groups")) {
        await collectAttached(
          collector,
          "ListAttachedGroupPolicies",
          { GroupName: group },
          `attached policies for group ${group}`,
        );
        await collectInline(
          collector,
          "ListGroupPolicies",
          { GroupName: group },
          "GetGroupPolicy",
          { GroupName: group },
          "PolicyNames",
          "PolicyDocument",
          `group ${group}`,
        );
      }
    } else if (isDenied(groups)) {
      collector.unverifiable.push(
        `AWS: could not verify group policies for user ${principal.name} (${groups.code})`,
      );
    } else if (groups.network) {
      collector.errors.push(
        `AWS IAM unreachable while listing groups for ${principal.name}: ${groups.message}`,
      );
    }
  } else {
    await collectAttached(
      collector,
      "ListAttachedRolePolicies",
      { RoleName: principal.name },
      `attached policies for role ${principal.name}`,
    );
    await collectInline(
      collector,
      "ListRolePolicies",
      { RoleName: principal.name },
      "GetRolePolicy",
      { RoleName: principal.name },
      "PolicyNames",
      "PolicyDocument",
      `role ${principal.name}`,
    );
  }

  return {
    findings: collector.findings,
    unverifiable: [...new Set(collector.unverifiable)],
    errors: [...new Set(collector.errors)],
  };
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/**
 * Run A1–A2. Returns a CheckResult; never throws.
 */
export async function runAwsAudit(options: AwsOptions): Promise<CheckResult> {
  const discovery = await discoverAwsCredentials({ env: options.env, home: options.home });
  if (discovery.status === "none") {
    return {
      findings: [],
      ran: false,
      skipped: "no AWS credentials found — skipping AWS checks",
    };
  }
  if (discovery.status === "error") {
    return {
      findings: [],
      ran: false,
      error: discovery.error,
    };
  }

  const credentials = discovery.credentials;
  const endpoints: AwsEndpoints = {
    sts: options.endpoints?.sts ?? STS_ENDPOINT,
    iam: options.endpoints?.iam ?? IAM_ENDPOINT,
  };
  const now = options.now ?? (() => new Date());

  const findings: Finding[] = [];
  const unverifiable: string[] = [];
  const errors: string[] = [];

  const caller = await stsGetCallerIdentity(credentials, endpoints.sts, now());
  if (!caller.ok) {
    return { findings, ran: true, unverifiable, error: caller.error };
  }

  const arn = caller.identity.arn;
  const principalArn = simulationPrincipalArn(arn);
  if (!principalArn) {
    unverifiable.push(
      "AWS: this identity is not an IAM user or role (root/federated), so simulation and attached-policy reads were skipped.",
    );
    return { findings, ran: true, unverifiable };
  }

  // ---- A1: SimulatePrincipalPolicy --------------------------------------
  const actionParams: Record<string, string> = { PolicySourceArn: principalArn };
  SIMULATED_ACTIONS.forEach((action, index) => {
    actionParams[`ActionNames.member.${index + 1}`] = action;
  });

  const simulation = await iamCall(
    "SimulatePrincipalPolicy",
    actionParams,
    credentials,
    endpoints.iam,
    now(),
  );

  if (!simulation.ok || !simulation.xml) {
    if (isDenied(simulation)) {
      unverifiable.push(
        `AWS: SimulatePrincipalPolicy was denied (${simulation.code}); reachable actions could not be verified.`,
      );
    } else if (simulation.network) {
      errors.push(`AWS IAM unreachable during simulation: ${simulation.message}`);
    } else {
      unverifiable.push(
        `AWS: SimulatePrincipalPolicy failed (${simulation.code ?? `HTTP ${simulation.status}`}).`,
      );
    }
  } else {
    const results = classifySimulationResults(simulation.xml);
    findings.push(...simulationFindings(results, arn));
    if (results.length < SIMULATED_ACTIONS.length) {
      unverifiable.push(
        `AWS: simulation returned ${results.length} of ${SIMULATED_ACTIONS.length} action results.`,
      );
    }
    if (results.length === 0) {
      unverifiable.push("AWS: simulation response contained no EvalActionName/EvalDecision pairs.");
    }
  }

  // ---- A2: wildcard / admin policies ------------------------------------
  const policies = await collectPolicies(credentials, principalArn, endpoints.iam, now());
  findings.push(...policies.findings);
  unverifiable.push(...policies.unverifiable);
  errors.push(...policies.errors);

  return {
    findings,
    ran: true,
    unverifiable: [...new Set(unverifiable)],
    ...(errors.length > 0 ? { error: [...new Set(errors)].join("; ") } : {}),
  };
}
