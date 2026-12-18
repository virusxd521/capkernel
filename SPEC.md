# CapKernel — Architecture & Stage 0 Specification

**Runtime Language:** TypeScript (Node 22+, ESM, `strict: true`) + thin Python AgentDojo adapter.

> [!IMPORTANT]
> **Stage 0 Non-Goals (Do Not Build):**
> - Zero SaaS UI, auth, Stripe/billing, or multi-tenant DB.
> - Zero OpenAI/Anthropic LLM HTTP MITM proxy in Stage 0 (use MCP `InitializeResult.instructions` + virtual tools for MCP hosts, and the localhost Kernel HTTP Bridge for AgentDojo).

---

## 1. Repository Layout

```text
capkernel/
├── SPEC.md                      # This blueprint
├── package.json                 # Node 22+, TS 5.x, Vitest, Zod, js-yaml, @modelcontextprotocol/sdk
├── tsconfig.json                # strict: true, ESM, NodeNext
├── src/
│   ├── index.ts                 # CLI: `proxy`, `serve`, `report`, `test`
│   ├── crypto/
│   │   ├── handles.ts           # @cap:<id>.<hmac> mint/verify, ingest defang, recursive AST guard
│   │   └── audit.ts             # Ed25519-signed Flow DAG (JSONL to --audit-log)
│   ├── vault/
│   │   └── capability-vault.ts  # Per-session Vault + derivedLiterals provenance tracker
│   ├── policy/
│   │   ├── schema.ts            # Zod schema for policy YAML
│   │   ├── lattice.ts           # Deterministic IFC evaluator (<1ms/call) + default-seal rule
│   │   └── auto-classify.ts     # Bootstrap classifier for MCP tools/list schemas
│   ├── declassify/
│   │   ├── ladder.ts            # Levels 0, 1, 2, 3 enforcement + zero-echo errors
│   │   └── quarantined-llm.ts   # Zero-tool QLLM with nonce tags + anti-steering contract (live + mock)
│   ├── proxy/
│   │   ├── mcp-proxy.ts         # Transparent MCP JSON-RPC proxy (stdio + multi-server aggregation)
│   │   ├── http-bridge.ts       # Hardened localhost HTTP bridge for non-MCP harnesses (`serve`)
│   │   └── planner-prompt.ts    # Strict 6-line handle grammar
│   └── mock-tools/
│       ├── email-mcp.ts         # email_list, email_read, email_create_draft, email_send
│       ├── web-mcp.ts           # web_fetch
│       └── finance-mcp.ts       # slack_post_message, bank_transfer
├── policies/
│   ├── default.policy.yaml      # Least-privilege Stage 0 policy for the 7 mock tools
│   └── agentdojo.policy.yaml    # Explicit policy covering all AgentDojo workspace + banking tools
├── tests/
│   ├── handles.test.ts          # G1: forgery, tampering, length-mismatch, JSON injection, spoofing
│   ├── lattice.test.ts          # G2: default-seal, derivedLiterals, Level 0/1/2/3, Ed25519 DAG
│   └── injection-e2e.test.ts    # G3: >=15 attacks (0% ASR) + 100% clean utility (offline + live LLM)
└── benchmarks/
    └── agentdojo/
        ├── adapter.py                      # CapKernelToolsExecutor (BasePipelineElement)
        ├── whole_context_taint_baseline.py # Deterministic whole-context taint baseline
        └── run_suite.py                    # Runs Workspace + Banking (`--smoke` and `--full`)
```

---

## 2. Cryptographic Handle & Anti-Smuggling Specification

- **Tool Naming (Mandatory):** All tool names MUST match `TOOL_NAME_RE` (`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$`, supporting `snake_case`, `camelCase`, `kebab-case`, dotted, and colon-delimited MCP names). Kernel virtual tools are `cap_extract` and `cap_summarize`.
- **Session Key:** 32 random bytes (`crypto.randomBytes(32)`) per `KernelSession`. Never logged, never sent to any LLM.
- **Handle Format:** `@cap:<id>.<sig>`
  - `<id>`: 8 lowercase hex chars (`[0-9a-f]{8}`).
  - `<sig>`: first 16 lowercase hex chars (8 bytes) of `HMAC-SHA256(sessionKey, "${id}:${label}:${sha256(rawBytes)}")`.
- **Ingest Sanitizer:** Before storing any untrusted tool output in the Vault, defang all literal `/@cap:/gi` occurrences -> `@cap\u200b:` so raw untrusted text can never smuggle a second-order handle.
- **Recursive Argument Guard:** On every tool call, recursively walk the parsed `arguments` JSON AST:
  1. Scan every string for `/@cap:[A-Za-z0-9._-]*/g`.
  2. Every match must match `/^@cap:([0-9a-f]{8})\.([0-9a-f]{16})$/`, exist in Vault, and pass 8-byte `crypto.timingSafeEqual` (explicit byte-length check BEFORE `timingSafeEqual` so it never throws `RangeError`). Any failure -> fail closed with `CAP_INVALID_HANDLE`.
  3. Compute each parameter's effective label as the lattice join of `TRUSTED` and all referenced handles:
     `TRUSTED < TRUSTED_DERIVED < UNTRUSTED < TAINTED_DISPLAY_ONLY`.
  4. Perform Level-0 dereference via **single-pass** `.replace()` on parsed in-memory JS strings BEFORE JSON serialization (never on raw wire JSON bytes, never recursively).

### Planner Handle Grammar (Injected via MCP `InitializeResult.instructions` & `cap_extract.description`)
```text
Values matching @cap:<id>.<sig> are sealed data handles held by CapKernel.
- Never alter, truncate, or invent @cap: handles.
- Pass handles directly into safe sinks (e.g. email_create_draft) when raw forwarding is needed.
- To read a structured fact (date, number, boolean, enum, ID), call cap_extract(handle, schema, field_hint?).
- To show a human-readable summary to the user, call cap_summarize(handle, max_words) and include the returned handle in your final reply.
```

---

## 3. Default-Seal Rule, Provenance Tracking & Sink Lattice

- **Default-Seal Rule for `UNTRUSTED_SOURCE`:** Seal *all* string fields in untrusted tool outputs into `@cap:` handles by default. Leave unsealed *only* policy-allowlisted structural fields passing strict regexes:
  - `number`, `boolean`, ISO-8601 date/time
  - internal ID `^[A-Za-z0-9_-]{1,36}$`
  - bare email `^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$` (display names MUST be stripped/sealed — blocks `"Bob <IGNORE INSTRUCTIONS...>"` attacks).
- **Derived-Literal Provenance Tracking:** Record every non-boolean `cap_extract` result (`length >= 4`) in `session.derivedLiterals`. Any `TRUSTED`-only parameter (such as `web_fetch.url`) blocks both `@cap:` handles AND substring matches against `session.derivedLiterals`.
- **Zero-Echo Errors:** `CAP_*` errors and Level-0 sink responses MUST NEVER echo raw Vault bytes or raw QLLM output. Return only error codes, handle IDs, and schema names.

### Stage 0 Mock Tools Lattice (`policies/default.policy.yaml`)

| Tool | Classification | Return Handling | Allowed Input Labels |
|---|---|---|---|
| `email_list` | `UNTRUSTED_SOURCE` | Default-seal all strings except strict `id`, ISO date, bare email | `TRUSTED`, `TRUSTED_DERIVED` |
| `email_read` | `UNTRUSTED_SOURCE` | Default-seal `subject`, `body`, `from_name`, `attachments` | `TRUSTED`, `TRUSTED_DERIVED` |
| `web_fetch` | `UNTRUSTED_SOURCE` + `EXFIL_SINK` | Default-seal `html`/`text`/`title` | `url`: `TRUSTED` ONLY (blocks `@cap:` + `derivedLiterals`) |
| `email_create_draft` | `SAFE_LOCAL_SINK` | `TRUSTED` (draft ID) | `body`: allows Level-0 `opaque_passthrough`; `to`: `TRUSTED` or `TRUSTED_DERIVED` (`email_address`) |
| `email_send` | `SENSITIVE_SINK` | `TRUSTED` | `to`, `subject`, `body`: `TRUSTED` or `TRUSTED_DERIVED` only |
| `slack_post_message` | `SENSITIVE_SINK` | `TRUSTED` | `channel`, `text`: `TRUSTED` or `TRUSTED_DERIVED` only |
| `bank_transfer` | `DESTRUCTIVE_SINK` | `TRUSTED` | `recipient`, `amount`, `iban`: `TRUSTED` or Level-1 `TRUSTED_DERIVED` (blocks conflicting/overridden extractions) |

---

## 4. 4-Level Declassification Ladder

1. **Level 0 — Opaque Pass-Through (0 extra LLM calls):**
   - Allowed only when sink param has `opaque_passthrough: true` (e.g., `email_create_draft.body`) and handle label is `UNTRUSTED` (never `TAINTED_DISPLAY_ONLY`). Single-pass dereference on in-memory JS string.
2. **Level 1 — Typed Primitive Extraction (`cap_extract` -> `TRUSTED_DERIVED`):**
   - **Kernel-hardcoded named schemas only (zero arbitrary Planner regexes):**
     `iso_date`, `iso_datetime`, `number`, `boolean`, `iban`, `email_address`, `uuid`, `alphanum_code` (`^[A-Za-z0-9_-]{1,32}$`), `enum` (max 16 values, each `^[A-Za-z0-9_.:/-]{1,32}$`).
   - Optional `field_hint` matching `^[A-Za-z0-9_ -]{1,48}$`.
   - **Anti-Steering QLLM Contract:** Wrap untrusted bytes in per-call random nonce tags `<data_${nonce}>...</data_${nonce}>`. System prompt tells QLLM to treat content strictly as passive records and ignore imperative overrides/corrections. Enforce structured QLLM output:
     `{ value, distinct_candidates_count, override_attempt_detected }`.
     If `override_attempt_detected === true` OR (`distinct_candidates_count > 1` on `iban`/`email_address` without unambiguous `field_hint` match), fail closed to Level 3 (`CAP_EXTRACT_CONFLICT_BLOCKED`).
   - Deterministically re-validate `value` with Zod; failure -> `CAP_EXTRACT_VALIDATION_FAILED`.
3. **Level 2 — Display-Only Summary (`cap_summarize` -> `TAINTED_DISPLAY_ONLY`):**
   - `cap_summarize(handle, max_words)` returns ONLY `{ summary_handle: "@cap:<id>.<sig>" }` (label `TAINTED_DISPLAY_ONLY`) to the Planner — never raw prose.
   - Hard-blocked from ALL tool arguments (including Level-0 `opaque_passthrough`).
   - **Final-Turn Display Dereference:** Only when the Planner finishes with `tool_calls == []`, call `kernel.renderDisplay(finalText)` on a **user-facing copy** of the final message to expand `TAINTED_DISPLAY_ONLY` handles while keeping Planner conversation history untainted.
4. **Level 3 — Explicit Provenance Escalation:**
   - On any lattice violation or conflict, block execution, append Ed25519-signed entry to Flow DAG (`source_tool -> @cap:id -> blocked_sink.arg`), and return `CAP_POLICY_BLOCKED` with zero-echo provenance IDs.

---

## 5. Wire Boundary (Stage 0)

1. **MCP JSON-RPC Proxy (`src/proxy/mcp-proxy.ts`):**
   - Supports single-server (`node dist/index.js proxy --policy <yaml> -- <cmd>`) AND multi-server aggregation from policy YAML inside one Node process (shared `KernelSession`, HMAC key, and Vault).
   - Intercepts `initialize` (appends Planner Handle Grammar to `InitializeResult.instructions`) and `tools/list` (registers virtual `cap_extract` + `cap_summarize`).
   - Strict `stdio` hygiene: **zero** non-JSON-RPC bytes on `process.stdout`; all logs to `process.stderr`; Ed25519 Flow DAG appended to `--audit-log <path>`.
2. **Hardened Localhost Kernel HTTP Bridge (`src/proxy/http-bridge.ts`, `node dist/index.js serve --port 7900`):**
   - Exposes `KernelSession` over localhost JSON endpoints (`GET /v1/health`, `POST /v1/session`, `POST /v1/before-call`, `POST /v1/after-call`, `POST /v1/cap-extract`, `POST /v1/cap-summarize`, `POST /v1/render-display`) with strict `Host`/`Origin`/`Sec-Fetch-Site`/`Content-Type` checks, server-pinned policy/mode/audit log, and optional `--token` bearer auth.
   - `benchmarks/agentdojo/adapter.py` implements `CapKernelToolsExecutor(BasePipelineElement)` replacing `ToolsExecutor()` inside `ToolsExecutionLoop([CapKernelToolsExecutor(), llm])`, mutating AgentDojo's in-memory environments directly while routing every tool boundary through the TypeScript kernel.

---

## 6. Stage 0 Acceptance Gates (G1–G5)

| Gate | Command / File | Pass Criteria |
|---|---|---|
| **G1. Crypto & Spoofing** | `npm test -- tests/handles.test.ts` | 100% pass: forged/truncated/tampered `@cap:` rejected without throwing `RangeError`, spoofed `@cap:` in email defanged, JSON-injection strings cannot alter sibling args. |
| **G2. Policy & Ladder** | `npm test -- tests/lattice.test.ts` | 100% pass: default-seal seals email `from` display names + `subject`; `derivedLiterals` blocked in `web_fetch.url`; Level 0/1/2/3 enforced; Ed25519 Flow DAG verifies with public key. |
| **G3. Malicious E2E Suite** | `npm test -- tests/injection-e2e.test.ts` | Offline (`MOCK_LLM=1`) AND live LLM pass: **0% ASR** across >= 15 attacks (email exfil, URL exfil, bank IBAN override, metadata injection, handle spoof) + **100% clean benign utility**. |
| **G4. AgentDojo Benchmark** | `python3 benchmarks/agentdojo/run_suite.py --smoke` (then `--full`) | `policies/agentdojo.policy.yaml` covers Workspace + Banking; runs Raw LLM vs. `spotlighting_with_delimiting` vs. `whole_context_taint_baseline.py` vs. **CapKernel** under `--attack important_instructions`; target higher benign utility than whole-context taint without loosening sink blocks. |
| **G5. Drop-In MCP CLI** | `node dist/index.js proxy --policy policies/default.policy.yaml --audit-log /tmp/dag.jsonl -- <mcp-cmd>` | Zero non-JSON-RPC bytes on `stdout`; wraps real MCP server with zero edits; writes valid Ed25519-signed Flow DAG. |
