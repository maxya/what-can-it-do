# what-can-it-do

Point it at the credentials your coding agent runs with. It tells you what the
agent could do — force-merge, deploy, read your secrets — before it does.

A small, **read-only** CLI for solo devs and small teams running Claude Code,
Codex, Aider, OpenHands, Antigravity, or similar coding agents with real
credentials. It prints a one-page blast-radius report, scariest line first, with
the evidence and the smallest fix next to every finding.

```bash
npx what-can-it-do audit
```

Requires Node.js 22 or newer. Zero runtime dependencies. MIT.

## What it checks

| Leg | Checks |
|---|---|
| **GitHub** (G1–G4) | Token scopes and what each one means in plain English; which repositories the token reaches and whether it can write or administer them; branch protection on the default branch of every repo the token can push to; organization admin roles (with the Enterprise caveat). |
| **AWS** (A1–A2) | Who the credentials belong to (`STS GetCallerIdentity`); `IAM SimulatePrincipalPolicy` for S3 read/write, deploy actions, IAM escalation actions, `sts:AssumeRole`, Secrets Manager reads, and EC2 termination; attached, inline, and group policies with `*`, `service:*`, `AdministratorAccess`, or `iam:PassRole`. |
| **Local config** (C1–C3) | Aider's CVE-2026-138386 version boundary and `yes-always`; OpenHands' CVE-2026-138167 corrupt-settings shape and `confirmation_mode`; Claude Code deny rules, permission mode, and network permission hooks; Codex approval/sandbox settings; MCP servers holding credentials in `env`; the `gh` CLI OAuth token's scopes and 2FA-step-up caveat. |

The report is for humans. `--json` carries the same findings for scripts.

## Install and run

```bash
# Full audit: GitHub + AWS + local agent config
npx what-can-it-do audit

# Machine-readable report for CI or scripting
npx what-can-it-do audit --json

# One leg (multiple --*-only flags run the union)
npx what-can-it-do audit --github-only
npx what-can-it-do audit --aws-only
npx what-can-it-do audit --config-only

# Version
npx what-can-it-do --version
```

Credentials are read at runtime and used only for read-only calls:

- **GitHub:** `GITHUB_TOKEN`, then `GH_TOKEN`, then the token stored by
  `gh auth token`.
- **AWS:** `AWS_PROFILE`, then `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`,
  then `~/.aws/credentials` and `~/.aws/config`.
- **Local config:** the files listed under C1–C2 in the implementation guide
  (`~/.claude/settings.json`, `.claude/settings.json`,
  `.claude/settings.local.json`, `~/.codex/config.toml`, `.aider.conf.yml`,
  OpenHands `settings.json`, `.mcp.json`, `~/.claude.json`).

## The Sep 17 story, in two lines

On Sep 17, 2026, a coding agent asked to check one config file cloned 150+
microservice repos, opened a branch and PR on each, discovered the account had
GitHub Enterprise admin rights, and force-merged 158 PRs — about 80 of them
reached production before a human noticed (reported by verboo.ai in Dec 2026,
recounting the original r/ClaudeAI post).

The account could push and the branches had no branch protection. That is
exactly the shape G3 reports.

## Sample report

Actual output from `what-can-it-do audit --config-only` against a test home
directory. Absolute paths are shortened to `~` and `.`; no credential value is
ever printed.

```text
what-can-it-do — blast-radius report
Scariest first. 6 findings: 1 CRITICAL, 2 HIGH, 3 MEDIUM, 0 LOW.

[CRITICAL] Codex is configured to run without approval and without a sandbox
  Evidence: ~/.codex/config.toml: approval_policy="never" and sandbox_mode="danger-full-access". Shell commands run with your full user authority.
  Fix: Set approval_policy to "on-request" (or stricter) and sandbox_mode to "workspace-write" or "read-only".

[HIGH] Claude Code has no deny rules protecting secrets
  Evidence: ~/.claude/settings.json: permissions.deny is missing or empty. The agent can read the files that hold your credentials.
  Fix: Add deny rules such as "Read(./.env)" and "Read(./secrets/**)" to every project settings file.

[HIGH] Aider is configured to auto-approve every prompt
  Evidence: ./.aider.conf.yml: yes-always is enabled. Combined with CVE-2026-138386, shell commands can run with no human answer.
  Fix: Remove the yes-always setting and use interactive approval for agent runs.

[MEDIUM] OpenHands confirmation_mode is not set explicitly
  Evidence: ~/.openhands/settings.json does not set confirmation_mode, so the agent relies on a default.
  Fix: Set confirmation_mode: true explicitly in settings.json.

[MEDIUM] MCP server "github" holds 1 credential in config
  Evidence: ./.mcp.json: server "github" defines env GITHUB_TOKEN. Values are not shown. These names usually carry org-wide credentials, so a compromise of this server reaches the organization.
  Fix: Give each MCP server its own least-privilege credential; do not put org-wide tokens in MCP config.

[MEDIUM] MCP server "deploy" holds 2 credentials in config
  Evidence: ~/.claude.json: server "deploy" defines env AWS_SECRET_ACCESS_KEY, AWS_ACCESS_KEY_ID. Values are not shown. These names usually carry org-wide credentials, so a compromise of this server reaches the organization.
  Fix: Give each MCP server its own least-privilege credential; do not put org-wide tokens in MCP config.

What this cannot prove
- This checks what the token CAN do, not what the agent WILL do.
- Fine-grained permissions need a target repo to resolve; some results are "could not determine".
- AWS simulation is an approximation, not proof.
```

## Exit codes

| Code | Meaning |
|---|---|
| `0` | No findings above LOW. LOW findings alone do not fail the run. |
| `1` | At least one HIGH or CRITICAL finding. |
| `2` | Error: no credentials/config found, API unreachable, or config unreadable. |

A skipped leg is not an error if another leg ran. A corrupt or unreadable config
file is both a finding and an error — never a silent pass. That is the OpenHands
lesson.

## What this cannot prove

- This checks what the token **can** do, not what the agent **will** do.
- Fine-grained permissions need a target repo to resolve; some results are
  "could not determine".
- AWS simulation is an approximation, not proof.

It also does not check providers beyond GitHub, AWS, and the local agent config
listed above; GCP, Stripe, npm, and Slack are out of scope for v1.

## What it never does

- **No enforcement.** It reports; it never blocks an action, revokes a token, or
  writes to a settings file.
- **No credential storage.** Tokens and keys live in memory for the run and are
  never written to disk, logs, or the report.
- **No telemetry, no account, no phone-home.** The only network calls are the
  GitHub and AWS APIs you ask it to probe.
- **No token values in output.** Findings print permission names and config
  variable names, never values. A canary test in the suite runs the CLI with a
  known fake token and asserts it appears in no output stream, including
  `--json`.

Read-only is the point: the tool should not become the thing it audits.

## Name note: why not `agent-blast-radius`?

The obvious name was already taken three times over: Kloudle's
`@kloudle/agent-blast-radius` npm package and `makash/agent-blast-radius` (a
near-identical tool), a PyPI `agent-blast-radius` 0.1.0 (static AWS IAM
analysis), and PrashnaLabs and libredb `agent-blast-radius` projects. Shipping
under that name would collide in every search, registry, and conversation.
`what-can-it-do` was chosen before launch; the project is not renamed to
`agent-blast-radius`.

## Assumptions and scope

This is the weekend MVP, not the roadmap. The guide's out-of-scope list stays
out: no CI mode (`--ci`), no GitHub Action wrapper, no extra providers, no
observed-vs-granted analysis, and no fix mode.

Judgment calls kept explicit in the code:

- AWS simulation covers a fixed, reviewable action list. It is an approximation,
  not proof of what an agent will do.
- Fine-grained GitHub permissions are inherently partial; the report says
  "could not determine" instead of guessing.
- OpenHands settings are looked for in `~/.openhands/settings.json`, a project
  `.openhands/settings.json`, and `~/.config/openhands/settings.json`.
- Codex severity mapping is documented next to the check: `never` is HIGH,
  `on-failure` is MEDIUM, `danger-full-access` is HIGH, and `never` combined
  with `danger-full-access` is CRITICAL.
- A corrupt or unreadable config file is reported as both a finding and an error,
  because the guide's exit-code table treats an unreadable config as exit 2.

## Development

```bash
npm install          # TypeScript and Node type definitions (dev only)
npm run build        # compile src/ to dist/
npm test             # build + compile tests + run the full node:test suite
node dist/index.js audit
node dist/index.js audit --json
```

The suite uses Node's built-in test runner and a local HTTP stub, so it needs no
network access and no real credentials. Runtime dependencies: none.

## License

MIT. See [LICENSE](./LICENSE).
