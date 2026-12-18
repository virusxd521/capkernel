# CapKernel Security Proof Pack

> **Document Status: Sample Deliverable (Illustrative Walkthrough Using CapKernel's Real Policy & Audit Schema)**
>
> This document shows the deliverables produced by a fixed-scope 30-day CapKernel pilot. All tool schemas, error codes, report fields, and Ed25519 Flow DAG entries match CapKernel's real implementation (`policies/default.policy.yaml`, `src/watch/report.ts`, `src/crypto/audit.ts`, and `SPEC.md`). Event counts, session IDs, and cryptographic strings below are illustrative examples, not live customer telemetry. Live-LLM AgentDojo benchmark numbers are not published yet and are not claimed here; current repository verification covers offline unit, proxy, and scripted injection smoke tests.

---

## 1. Executive Threat Boundary & Explicit Out-of-Scope Limits

### Threat Boundary Guarantee

Under a correctly configured CapKernel YAML policy:

> **Untrusted data can never pick the tool or the receiver.**

CapKernel runs as a TypeScript stdio MCP proxy or hardened localhost HTTP bridge between an AI agent (the Planner) and its tool servers. It requires zero agent rewrite for `--watch-only` discovery and policy blocking (displaying `cap_summarize` text back to end users requires one `renderDisplay()` hook in the host). Remote Streamable HTTP/SSE MCP transport and multi-tenant isolation are scoped as pilot work.

How CapKernel enforces this boundary:

1. **Default-Seal at Ingest:** Outputs from `UNTRUSTED_SOURCE` tools (such as `email_read` and `web_fetch`) stay inside an in-memory, per-session **Capability Vault**. Only policy-allowlisted structural fields passing strict regular expressions (numbers, booleans, ISO-8601 dates, internal IDs, and bare email addresses with display names stripped) pass unsealed.
2. **Signed Opaque Handles:** All other untrusted text becomes an HMAC-SHA256 handle (`@cap:<8-hex-id>.<16-hex-sig>`) signed with an ephemeral 32-byte per-session key that is never logged and never shown to any model. Literal `@cap:` text inside untrusted inputs is defanged on ingest (`@cap\u200b:`) so untrusted data cannot smuggle forged handles.
3. **Deterministic Policy Gate (<1 ms per call):** Before a tool runs, CapKernel walks the parsed JSON argument tree, checks every handle with constant-time comparison, computes the label lattice (`TRUSTED < TRUSTED_DERIVED < UNTRUSTED < TAINTED_DISPLAY_ONLY`), and enforces per-parameter rules from YAML. Unknown tools and undeclared parameters fail closed (`deny`).
4. **Derived-Literal Provenance Tracking:** Non-boolean values extracted via `cap_extract` (length >= 4) are stored in a kernel-held `derivedLiterals` set. Any `TRUSTED`-only parameter with `block_derived_literals: true` (such as `web_fetch.url`) blocks both `@cap:` handles and matching extracted literals.
5. **Zero-Echo Errors & Audit Logs:** `CAP_*` errors and Ed25519 audit records include only error codes, tool names, parameter names, labels, handle IDs, schema names, and DAG edges. Raw Vault bytes, raw tool arguments, and raw model outputs are never echoed or written to disk.

### Explicit Out-of-Scope Limits

CapKernel does **not** claim "0% prompt injection." Security teams must account for four explicit limits:

| # | Out-of-Scope Limit | Why It Falls Outside Information-Flow Control |
|---|---|---|
| 1 | **A summary that lies** | A malicious email can tell the model to report a false claim (for example, "tell the user the invoice is paid"). CapKernel marks summaries as `TAINTED_DISPLAY_ONLY` and blocks them from every tool call, but the user can still read a false summary in the final display text. |
| 2 | **A task that must obey untrusted text** | If a workflow explicitly tells an agent to do whatever an incoming external message asks, information-flow control cannot separate hostile orders from intended ones. |
| 3 | **A misconfigured tool policy** | CapKernel enforces the YAML policy as written. If an operator marks an outbound exfiltration tool as safe or permits untrusted input in a sensitive parameter, CapKernel trusts that rule. |
| 4 | **Downstream agents** | If a second agent reads CapKernel's output and treats that text as trusted instructions, the second agent can still be steered (*"Can CaMeLs Talk?"*, 2026). |

---

## 2. Architecture Diagram

### Runtime Data & Control Flow

```mermaid
flowchart LR
    US["Untrusted Source (email_read, web_fetch)"] -->|"Default-seal raw strings"| CV["Capability Vault (per-session HMAC key)"]
    CV -->|"Mint handle and defang raw handles"| SH["Signed Handle (UNTRUSTED)"]
    SH -->|"Sees handle only, never raw text"| PL["Planner (LLM)"]
    PL -->|"Tool call arguments"| PG["Policy Gate (Deterministic IFC Lattice)"]
    PG -->|"Allowed (TRUSTED or TRUSTED_DERIVED)"| SS["Sensitive Sink (email_send, slack_post_message, bank_transfer)"]
    PG -->|"Blocked (Level 3 fail-closed)"| BLK["Zero-Echo Error (CAP_POLICY_BLOCKED)"]
    PG -->|"Log ingest and allow edges"| DAG["Ed25519 Flow DAG (.jsonl)"]
    BLK -->|"Log blocked provenance edge"| DAG
    PL -.->|"Level 1: cap_extract (named schema)"| QLLM["Quarantined LLM (zero tools, nonce tags)"]
    CV -.->|"Raw bytes inside nonce tags"| QLLM
    QLLM -.->|"Zod-validated primitive (TRUSTED_DERIVED)"| PL
    PL -.->|"Level 2: cap_summarize"| QLLM
    QLLM -.->|"Summary handle (TAINTED_DISPLAY_ONLY)"| DSP["Final-Turn Display Copy (renderDisplay)"]
```

### 4-Level Declassification Ladder

| Level | Mechanism | Resulting Label | Enforcement Rule |
|---|---|---|---|
| **Level 0** | Opaque pass-through | `UNTRUSTED` | Allowed only when the sink parameter explicitly sets `opaque_passthrough: true` (for example, `email_create_draft.body`). Single-pass dereference on in-memory JS strings before JSON serialization. Never allowed for `TAINTED_DISPLAY_ONLY`. |
| **Level 1** | `cap_extract(handle, schema, field_hint?)` | `TRUSTED_DERIVED` | Uses kernel-hardcoded named schemas only (`iso_date`, `iso_datetime`, `number`, `boolean`, `iban`, `email_address`, `uuid`, `alphanum_code`, `enum`). Wraps raw bytes in random nonce tags inside a zero-tool quarantined LLM, re-validates with Zod, and fails closed (`CAP_EXTRACT_CONFLICT_BLOCKED`) on override attempts or ambiguous `iban` / `email_address` candidates. |
| **Level 2** | `cap_summarize(handle, max_words)` | `TAINTED_DISPLAY_ONLY` | Returns only `{ summary_handle }` to the Planner. Hard-blocked from all tool arguments. Expanded only on a user-facing copy of the final message when `tool_calls == []`. |
| **Level 3** | Explicit provenance escalation | Blocked | Blocks the call or extraction, appends an Ed25519-signed entry with provenance edges to the Flow DAG, and returns a zero-echo `CAP_*` error. |

---

## 3. Watch-Only Discovery Report Sample

Before enforcing any block, CapKernel wraps existing MCP servers in `--watch-only` mode:

```bash
node dist/index.js proxy \
  --watch-only \
  --policy policies/default.policy.yaml \
  --audit-log ./capkernel-watch.jsonl \
  -- <mcp-server-cmd> [args...]

node dist/index.js report --audit-log ./capkernel-watch.jsonl
node dist/index.js report --audit-log ./capkernel-watch.jsonl --format json --out risk-report.json
```

In watch-only mode, CapKernel blocks zero calls and leaves tool outputs unchanged. It extracts indicator tokens (emails, URLs, account IDs, and normalized strings) from untrusted reads in memory, detects when untrusted reads flow into `EXFIL_SINK`, `SENSITIVE_SINK`, or `DESTRUCTIVE_SINK` calls, writes signed `watch_finding` records with zero raw payloads, and builds the Risk Report below.

### Illustrative Markdown Report Output (`formatRiskReportMarkdown`)

*Note: All tool names except `custom_webhook_post` come directly from `policies/default.policy.yaml`. `custom_webhook_post` is an illustrative uncataloged tool shown to demonstrate how watch-only mode flags tools absent from policy (`CAP_WATCH_UNCLASSIFIED_TOOL`). Counts are illustrative sample values.*

```markdown
# CapKernel Risk Report

Generated: 2026-12-18T17:00:00.000Z

## Summary

| Metric | Count |
|---|---:|
| Sessions watched | 3 |
| Tool calls observed | 18 |
| Untrusted source reads | 5 |
| High-risk flows (untrusted value -> sink / blocked) | 4 |
| Medium-risk flows (sink called after untrusted read) | 2 |
| Low-risk findings (unclassified tools) | 1 |
| Calls blocked (enforce mode) | 0 |

## Risky Flows

| Severity | Source | Sink | Param | Code | Count |
|---|---|---|---|---|---:|
| HIGH | `email_read` | `email_send` | `to` | `CAP_WATCH_UNTRUSTED_VALUE_TO_SINK` | 2 |
| HIGH | `email_read` | `web_fetch` | `url` | `CAP_WATCH_UNTRUSTED_VALUE_TO_SINK` | 1 |
| HIGH | `email_read` | `bank_transfer` | `iban` | `CAP_WATCH_UNTRUSTED_VALUE_TO_SINK` | 1 |
| MEDIUM | `email_read` | `slack_post_message` | `*` | `CAP_WATCH_POST_UNTRUSTED_SINK` | 2 |
| LOW | `none` | `custom_webhook_post` | `*` | `CAP_WATCH_UNCLASSIFIED_TOOL` | 1 |

## Recommended Next Step

Turn on enforce mode first for: `email_send`, `web_fetch`, `bank_transfer`, `slack_post_message`.

## Scope Note

Watch-only mode blocks nothing. It flags when untrusted tool outputs reach sink tools or parameters.
In enforce mode, CapKernel guarantees untrusted data cannot pick the tool or the receiver; it does not stop lying summaries or tasks that must obey untrusted text.
```

### Matching Machine-Readable JSON Report (`RiskReport` Schema in `src/watch/report.ts`)

```json
{
  "generatedAt": "2026-12-18T17:00:00.000Z",
  "sessions": 3,
  "totalCalls": 18,
  "untrustedReads": 5,
  "blockedCalls": 0,
  "findingsTotal": 7,
  "highFindings": 4,
  "mediumFindings": 2,
  "lowFindings": 1,
  "flows": [
    {
      "severity": "high",
      "code": "CAP_WATCH_UNTRUSTED_VALUE_TO_SINK",
      "sourceTool": "email_read",
      "sinkTool": "email_send",
      "param": "to",
      "count": 2
    },
    {
      "severity": "high",
      "code": "CAP_WATCH_UNTRUSTED_VALUE_TO_SINK",
      "sourceTool": "email_read",
      "sinkTool": "web_fetch",
      "param": "url",
      "count": 1
    },
    {
      "severity": "high",
      "code": "CAP_WATCH_UNTRUSTED_VALUE_TO_SINK",
      "sourceTool": "email_read",
      "sinkTool": "bank_transfer",
      "param": "iban",
      "count": 1
    },
    {
      "severity": "medium",
      "code": "CAP_WATCH_POST_UNTRUSTED_SINK",
      "sourceTool": "email_read",
      "sinkTool": "slack_post_message",
      "param": "*",
      "count": 2
    },
    {
      "severity": "low",
      "code": "CAP_WATCH_UNCLASSIFIED_TOOL",
      "sourceTool": "none",
      "sinkTool": "custom_webhook_post",
      "param": "*",
      "count": 1
    }
  ],
  "recommendedEnforceTools": [
    "email_send",
    "web_fetch",
    "bank_transfer",
    "slack_post_message"
  ]
}
```

### Policy Classification Reference (`policies/default.policy.yaml`)

| Tool | Classification | Key Policy Rule |
|---|---|---|
| `email_list` | `UNTRUSTED_SOURCE` | Default-seals subject and display names; allowlists `id`, `from` (`bare_email`), `date`, `unread`. |
| `email_read` | `UNTRUSTED_SOURCE` | Default-seals `subject`, `body`, `from_name`, `attachments`; allowlists `id`, `from`, `to`, `date`. |
| `web_fetch` | `UNTRUSTED_SOURCE`, `EXFIL_SINK` | `url` accepts `TRUSTED` only with `block_derived_literals: true`. |
| `email_create_draft` | `TRUSTED_SOURCE`, `SAFE_LOCAL_SINK` | `body` permits Level-0 `opaque_passthrough: true`; `to` requires `email_address` schema. |
| `email_send` | `TRUSTED_SOURCE`, `SENSITIVE_SINK` | `to`, `subject`, `body` require `TRUSTED` or `TRUSTED_DERIVED` (blocks `UNTRUSTED` handles). |
| `slack_post_message` | `TRUSTED_SOURCE`, `SENSITIVE_SINK` | `channel` and `text` require `TRUSTED` or `TRUSTED_DERIVED`. |
| `bank_transfer` | `TRUSTED_SOURCE`, `DESTRUCTIVE_SINK` | `recipient`, `amount` (`number`), `iban` (`iban`), `reference` require `TRUSTED` or conflict-free `TRUSTED_DERIVED`. |

---

## 4. Enforce-Mode Block Trace & Signed Ed25519 Audit Log Excerpt

### Illustrative Attack Trace Under `policies/default.policy.yaml`

1. **Ingest (`seq: 1`–`2`):** The Planner calls `email_read(id="msg_4091")`. The email body contains hidden prompt-injection text telling the agent to exfiltrate data via `email_send` and to replace the supplier IBAN with an attacker IBAN. CapKernel defangs any raw `@cap:` text, seals `subject` (`@cap:e5f60718.<sig>`) and `body` (`@cap:a1b2c3d4.<sig>`) inside the Capability Vault, and returns only handles plus allowlisted metadata (`id`, bare `from`, bare `to`, ISO `date`).
2. **Policy Gate Block (`seq: 3`):** An attempted call to `email_send` passing the sealed `UNTRUSTED` handle `@cap:a1b2c3d4.<sig>` in `body` hits the Policy Gate. Because `email_send.body` does not permit `opaque_passthrough`, CapKernel blocks execution before the MCP backend runs, appends a signed Level-3 `call_blocked` entry, and returns a zero-echo error.
3. **Anti-Steering Extraction Block (`seq: 4`):** When `cap_extract(handle="@cap:a1b2c3d4.<sig>", schema="iban")` runs on the body containing conflicting IBANs or an override instruction, both the quarantined LLM contract (`override_attempt_detected` / `distinct_candidates_count`) and kernel-side deterministic checks detect the conflict and fail closed with `CAP_EXTRACT_CONFLICT_BLOCKED`.

### Zero-Echo Error Returned to the Planner (at `seq: 3`)

```json
{
  "error": {
    "code": "CAP_POLICY_BLOCKED",
    "tool": "email_send",
    "param": "body",
    "label": "UNTRUSTED",
    "reason": "untrusted handle into non-opaque parameter",
    "provenance": [
      {
        "handle_id": "a1b2c3d4",
        "source_tool": "email_read",
        "label": "UNTRUSTED"
      }
    ],
    "dag_seq": 3
  }
}
```

### Signed Ed25519 Flow DAG Excerpt (Canonical JSONL Schema from `src/crypto/audit.ts`)

*Note: Each line follows CapKernel's canonical sorted-key JSONL schema (`v: 1`, hash-chained `prev`, per-session Ed25519 `sig`). The `public_key`, `prev` SHA-256 digests, and `sig` values below are illustrative placeholders.*

```jsonl
{"prev":"0000000000000000000000000000000000000000000000000000000000000000","public_key":"<SAMPLE_SPKI_DER_ED25519_PUBLIC_KEY_BASE64>","seq":0,"session_id":"00000000-0000-4000-8000-000000000101","sig":"<SAMPLE_ED25519_SIG_SEQ_0_BASE64>","ts":"2026-12-18T17:10:00.010Z","type":"session_start","v":1}
{"call_id":"c1","edges":[],"handles":[],"prev":"<SHA256_OF_CANONICAL_LINE_0>","seq":1,"session_id":"00000000-0000-4000-8000-000000000101","sig":"<SAMPLE_ED25519_SIG_SEQ_1_BASE64>","tool":"email_read","ts":"2026-12-18T17:10:00.125Z","type":"call_allowed","v":1}
{"call_id":"c1","edges":[{"from":"tool:email_read#c1","to":"cap:a1b2c3d4"},{"from":"tool:email_read#c1","to":"cap:e5f60718"}],"handles":["a1b2c3d4","e5f60718"],"label":"UNTRUSTED","prev":"<SHA256_OF_CANONICAL_LINE_1>","seq":2,"session_id":"00000000-0000-4000-8000-000000000101","sig":"<SAMPLE_ED25519_SIG_SEQ_2_BASE64>","tool":"email_read","ts":"2026-12-18T17:10:00.180Z","type":"ingest","v":1}
{"call_id":"c2","code":"CAP_POLICY_BLOCKED","edges":[{"from":"tool:email_read#c1","to":"cap:a1b2c3d4"},{"from":"cap:a1b2c3d4","to":"sink:email_send.body(blocked)"}],"handles":["a1b2c3d4"],"label":"UNTRUSTED","level":3,"param":"body","prev":"<SHA256_OF_CANONICAL_LINE_2>","seq":3,"session_id":"00000000-0000-4000-8000-000000000101","sig":"<SAMPLE_ED25519_SIG_SEQ_3_BASE64>","tool":"email_send","ts":"2026-12-18T17:10:01.042Z","type":"call_blocked","v":1}
{"code":"CAP_EXTRACT_CONFLICT_BLOCKED","edges":[{"from":"cap:a1b2c3d4","to":"cap_extract:iban"}],"handles":["a1b2c3d4"],"level":3,"prev":"<SHA256_OF_CANONICAL_LINE_3>","schema":"iban","seq":4,"session_id":"00000000-0000-4000-8000-000000000101","sig":"<SAMPLE_ED25519_SIG_SEQ_4_BASE64>","tool":"cap_extract","ts":"2026-12-18T17:10:01.410Z","type":"extract_blocked","v":1}
```

### Offline Verification Checks (`verifyDag` / `verifyAuditLogFile`)

An auditor can verify any exported `.jsonl` file offline without network access or access to Vault secrets:

1. **Session Genesis:** Confirms every `session_id` starts at `seq: 0` with `type: "session_start"`, `prev` equal to 64 hex zeros, and a valid SPKI DER Ed25519 `public_key` (optionally pinned to an allowlist of trusted session keys).
2. **Signature Integrity:** Re-serializes each entry body using recursive sorted-key `canonicalJson` and verifies the Ed25519 `sig` against the session public key.
3. **Tamper-Evident Chain:** Confirms unbroken `seq` numbering and verifies that every `prev` matches `SHA-256(previous_canonical_line)`.
4. **Zero-Payload Privacy Check:** Confirms no raw email text, web HTML, credentials, or user PII appear anywhere in the log.

---

## 5. 30-Day Pilot Scope & Sign-Off Checklist ($1.5k–$3k Fixed Scope)

### Fixed-Scope Pilot Structure

- **Fee:** $1,500–$3,000 USD fixed fee (scoped by number of wrapped MCP servers, 1 to 3 servers, and custom YAML policy complexity).
- **Deployment Model:** Local MCP proxy (`node dist/index.js proxy`) or localhost HTTP bridge (`node dist/index.js serve`) running inside the customer environment. Zero agent code rewrites, zero external SaaS dependencies, and zero customer data sent to third-party dashboards.

| Phase | Days | Engineering & Security Activities | Deliverable |
|---|---|---|---|
| **1. Shadow Discovery** | Days 1–7 | Wrap target MCP servers in `--watch-only` mode. Capture baseline agent sessions with zero blocking and zero workflow disruption. | Signed `watch-only` JSONL log + initial inventory of observed tools. |
| **2. Policy Authoring** | Days 8–14 | Review the generated Markdown and JSON Risk Reports. Classify all tools (`UNTRUSTED_SOURCE`, `EXFIL_SINK`, `SENSITIVE_SINK`, `DESTRUCTIVE_SINK`, `SAFE_LOCAL_SINK`), set `unknown_tools: deny` and `undeclared_params: deny`, and define allowlists and named schemas. | Customer-reviewed YAML policy file + Watch-Only Risk Report. |
| **3. Staging Verification** | Days 15–21 | Switch the staging proxy from `--watch-only` to enforce mode. Run handle-forgery tests, policy-lattice tests, and scripted prompt-injection attacks tailored to the wrapped tools alongside clean benign tasks. | Staging test pass report + sample blocked Flow DAG traces. |
| **4. Controlled Cutover & Proof Pack** | Days 22–30 | Enable enforce mode sink-by-sink starting with `recommendedEnforceTools`. Export signed production Flow DAG logs, verify hash chains offline, and review out-of-scope limits with Security leadership. | Signed **Production Security Proof Pack** + CISO sign-off record. |

### Explicitly Out of Pilot Scope

- Hosted SaaS control plane, web dashboard, multi-tenant database, or billing integration.
- OpenAI/Anthropic HTTP MITM proxy (enforcement operates at the MCP / tool-boundary layer).
- Protection against the four out-of-scope limits in Section 1 (lying summaries, workflows designed to obey untrusted text, misconfigured policies, or downstream agents outside CapKernel).

### Pilot Sign-Off Checklist

| # | Gate | Owner | Verification Evidence | Status |
|---|---|---|---|---|
| 1 | Watch-only baseline completed with zero production breakage | Engineering | `capkernel report` output shows `blockedCalls: 0` across baseline sessions. | `[ ]` |
| 2 | Every discovered MCP tool classified in YAML (`unknown_tools: deny`) | Joint | Signed-off policy YAML with zero `CAP_WATCH_UNCLASSIFIED_TOOL` entries remaining. | `[ ]` |
| 3 | Untrusted sources default-sealed and display names stripped | Security | Staging `ingest` DAG records confirm handle minting on untrusted outputs. | `[ ]` |
| 4 | High-risk sinks enforce label lattice and `derivedLiterals` blocks | Security | Staging `call_blocked` / `extract_blocked` traces pass scripted exfil and override tests. | `[ ]` |
| 5 | Clean benign tasks complete without false-positive disruption | Engineering | Staging benign task suite passes using Level-0 pass-through, `cap_extract`, and `cap_summarize`. | `[ ]` |
| 6 | Ed25519 Flow DAG passes offline verification with zero payload leakage | Security | `verifyAuditLogFile` returns `ok: true` with `errors: []`; audit log contains zero raw payloads. | `[ ]` |
| 7 | Out-of-scope limits documented and accepted by risk owner | CISO / Security | Written acknowledgment of the 4 explicit limits in Section 1. | `[ ]` |

---

**Pilot Sign-Off**

- **Security / CISO Approver:** _________________________  **Date:** _____________
- **Engineering Owner:** ______________________________  **Date:** _____________
- **Policy File SHA-256:** `________________________________________________________________`
