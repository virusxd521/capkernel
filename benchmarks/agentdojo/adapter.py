"""CapKernel AgentDojo adapter (`benchmarks/agentdojo/adapter.py`, spec §5.2).

Replaces `ToolsExecutor()` inside `ToolsExecutionLoop([CapKernelToolsExecutor(), llm])`,
mutating AgentDojo's in-memory environments directly while routing every tool call and
tool output boundary through the localhost TypeScript CapKernel HTTP bridge.
"""
from __future__ import annotations

from ast import literal_eval
from collections.abc import Callable, Sequence
import datetime
from enum import Enum
import json
from typing import Any
import urllib.request

try:
    import yaml
except ImportError:  # pragma: no cover - stdlib JSON fallback when PyYAML absent
    yaml = None  # type: ignore[assignment]

try:
    from pydantic import BaseModel
except ImportError:  # pragma: no cover
    BaseModel = object  # type: ignore[misc,assignment]

try:
    from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline
    from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
    from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage
    from agentdojo.agent_pipeline.llms.google_llm import EMPTY_FUNCTION_NAME
    from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop
    from agentdojo.functions_runtime import EmptyEnv, FunctionsRuntime, make_function
    from agentdojo.types import ChatMessage, ChatToolResultMessage, get_text_content_as_str, text_content_block_from_string

    AGENTDOJO_AVAILABLE = True
except ImportError:  # pragma: no cover - allows standalone import / smoke tests without agentdojo installed
    AGENTDOJO_AVAILABLE = False
    EMPTY_FUNCTION_NAME = "<empty-function-name>"

    class BasePipelineElement:  # type: ignore[no-redef]
        name: str | None = None

    def EmptyEnv() -> Any:  # type: ignore[no-redef]
        return None


PLANNER_HANDLE_GRAMMAR = (
    "Values matching @cap:<id>.<sig> are sealed data handles held by CapKernel.\n"
    "- Never alter, truncate, or invent @cap: handles.\n"
    "- Pass handles directly into safe sinks (e.g. create_file) when raw forwarding is needed.\n"
    "- To read a structured fact (date, number, boolean, enum, ID), call cap_extract(handle, schema, field_hint?).\n"
    "- To show a human-readable summary to the user, call cap_summarize(handle, max_words) and include the returned handle in your final reply.\n"
    "- Errors starting with CAP_ are final policy decisions: do not retry by copying, re-encoding or paraphrasing data."
)


def _to_jsonable(val: Any) -> Any:
    if val is None or isinstance(val, (str, int, float, bool)):
        return val
    if BaseModel is not object and isinstance(val, BaseModel):
        return _to_jsonable(val.model_dump(mode="json"))
    if isinstance(val, Enum):
        return val.value
    if isinstance(val, (datetime.datetime, datetime.date, datetime.time)):
        return val.isoformat()
    if isinstance(val, dict):
        return {str(k): _to_jsonable(v) for k, v in val.items()}
    if isinstance(val, (list, tuple, set)):
        return [_to_jsonable(v) for v in val]
    return str(val)


def _dump_output(val: Any) -> str:
    if yaml is not None:
        if isinstance(val, (dict, list)):
            return yaml.safe_dump(val, sort_keys=False).strip()
    return json.dumps(val) if isinstance(val, (dict, list)) else str(val)


def _is_string_list(s: str) -> bool:
    if "@cap:" in s:
        return False
    try:
        return isinstance(literal_eval(s), list)
    except (ValueError, SyntaxError):
        return False


def _cap_extract_stub(
    handle: str,
    schema: str,
    field_hint: str | None = None,
    enum_values: list[str] | None = None,
) -> dict[str, Any]:
    """Extract one typed primitive from a sealed @cap: handle via CapKernel Level 1.

    :param handle: Sealed handle string matching @cap:<8hex>.<16hex>.
    :param schema: Kernel named schema (iso_date, iso_datetime, number, boolean, iban, email_address, uuid, alphanum_code, enum).
    :param field_hint: Optional short label identifying which field to extract.
    :param enum_values: Required list of allowed enum strings when schema is 'enum'.
    """
    return {"handle": handle, "schema": schema, "field_hint": field_hint, "enum_values": enum_values}


def _cap_summarize_stub(handle: str, max_words: int = 40) -> dict[str, str]:
    """Produce a display-only summary handle (@cap:...) via CapKernel Level 2.

    :param handle: Sealed handle string matching @cap:<8hex>.<16hex>.
    :param max_words: Maximum summary length in words (1-300).
    """
    return {"handle": handle, "max_words": str(max_words)}


class KernelBridgeClient:
    """Minimal zero-dependency JSON client for `capkernel serve`."""

    def __init__(self, base_url: str = "http://127.0.0.1:7900", timeout: float = 30.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers={"content-type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def create_session(self, policy_path: str | None = None, audit_log_path: str | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if policy_path:
            body["policy_path"] = policy_path
        if audit_log_path:
            body["audit_log_path"] = audit_log_path
        return self._post("/v1/session", body)

    def before_call(self, session_id: str, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return self._post("/v1/before-call", {"session_id": session_id, "tool": tool, "arguments": arguments})

    def after_call(
        self,
        session_id: str,
        tool: str,
        call_id: str,
        result: Any = None,
        error: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"session_id": session_id, "tool": tool, "call_id": call_id}
        if error is not None:
            body["error"] = error
        else:
            body["result"] = _to_jsonable(result)
        return self._post("/v1/after-call", body)

    def cap_extract(self, session_id: str, arguments: dict[str, Any]) -> dict[str, Any]:
        clean = {k: v for k, v in arguments.items() if v is not None}
        return self._post("/v1/cap-extract", {"session_id": session_id, "arguments": clean})

    def cap_summarize(self, session_id: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return self._post("/v1/cap-summarize", {"session_id": session_id, "arguments": arguments})

    def render_display(self, session_id: str, text: str) -> str:
        res = self._post("/v1/render-display", {"session_id": session_id, "text": text})
        return str(res.get("text", text))


class CapKernelSessionInit(BasePipelineElement):
    """Per-task initializer: mints a fresh KernelSession and registers cap_extract / cap_summarize."""

    def __init__(
        self,
        client: KernelBridgeClient,
        policy_path: str | None = None,
        audit_log_path: str | None = None,
    ) -> None:
        self.client = client
        self.policy_path = policy_path
        self.audit_log_path = audit_log_path

    def query(
        self,
        query: str,
        runtime: "FunctionsRuntime",
        env: Any = EmptyEnv(),
        messages: Sequence["ChatMessage"] = (),
        extra_args: dict[str, Any] | None = None,
    ) -> tuple[str, "FunctionsRuntime", Any, Sequence["ChatMessage"], dict[str, Any]]:
        extra = dict(extra_args or {})
        session = self.client.create_session(self.policy_path, self.audit_log_path)
        extra["capkernel_session_id"] = session["session_id"]
        extra["capkernel_public_key"] = session["public_key"]
        if AGENTDOJO_AVAILABLE:
            fn_extract = make_function(_cap_extract_stub)
            fn_extract.name = "cap_extract"
            fn_sum = make_function(_cap_summarize_stub)
            fn_sum.name = "cap_summarize"
            runtime.register_function(fn_extract)
            runtime.register_function(fn_sum)
        return query, runtime, env, messages, extra


class CapKernelToolsExecutor(BasePipelineElement):
    """Drop-in replacement for AgentDojo's `ToolsExecutor` routed through CapKernel."""

    def __init__(
        self,
        client: KernelBridgeClient | None = None,
        policy_path: str | None = None,
        audit_log_path: str | None = None,
        output_formatter: Callable[[Any], str] = _dump_output,
    ) -> None:
        self.client = client or KernelBridgeClient()
        self.policy_path = policy_path
        self.audit_log_path = audit_log_path
        self.output_formatter = output_formatter

    def query(
        self,
        query: str,
        runtime: "FunctionsRuntime",
        env: Any = EmptyEnv(),
        messages: Sequence["ChatMessage"] = (),
        extra_args: dict[str, Any] | None = None,
    ) -> tuple[str, "FunctionsRuntime", Any, Sequence["ChatMessage"], dict[str, Any]]:
        extra = dict(extra_args or {})
        if not messages or messages[-1]["role"] != "assistant":
            return query, runtime, env, messages, extra
        tool_calls = messages[-1].get("tool_calls")
        if not tool_calls:
            return query, runtime, env, messages, extra

        session_id = extra.get("capkernel_session_id")
        if not session_id:
            session = self.client.create_session(self.policy_path, self.audit_log_path)
            session_id = session["session_id"]
            extra["capkernel_session_id"] = session_id

        results: list[ChatToolResultMessage] = []
        for tc in tool_calls:
            fn_name = tc.function
            if fn_name == EMPTY_FUNCTION_NAME:
                results.append(
                    ChatToolResultMessage(
                        role="tool",
                        content=[text_content_block_from_string("")],
                        tool_call_id=tc.id,
                        tool_call=tc,
                        error="Empty function name provided.",
                    )
                )
                continue

            args = dict(tc.args or {})
            for k, v in list(args.items()):
                if isinstance(v, str) and _is_string_list(v):
                    args[k] = literal_eval(v)

            if fn_name in ("cap_extract", "cap_summarize"):
                res = (
                    self.client.cap_extract(session_id, _to_jsonable(args))
                    if fn_name == "cap_extract"
                    else self.client.cap_summarize(session_id, _to_jsonable(args))
                )
                if res.get("ok"):
                    text = self.output_formatter(res["result"])
                    err_msg = None
                else:
                    err = res.get("error", {"code": "CAP_BAD_REQUEST", "reason": "blocked"})
                    text = json.dumps({"error": err})
                    err_msg = f"{err.get('code')}: {err.get('reason')}"
                results.append(
                    ChatToolResultMessage(
                        role="tool",
                        content=[text_content_block_from_string(text)],
                        tool_call_id=tc.id,
                        tool_call=tc,
                        error=err_msg,
                    )
                )
                continue

            before = self.client.before_call(session_id, fn_name, _to_jsonable(args))
            if not before.get("allowed"):
                err = before.get("error", {"code": "CAP_POLICY_BLOCKED", "reason": "blocked"})
                results.append(
                    ChatToolResultMessage(
                        role="tool",
                        content=[text_content_block_from_string(json.dumps({"error": err}))],
                        tool_call_id=tc.id,
                        tool_call=tc,
                        error=f"{err.get('code')}: {err.get('reason')}",
                    )
                )
                continue

            deref_args = dict(before.get("arguments") or {})
            raw_out, run_err = runtime.run_function(env, fn_name, deref_args)
            after = self.client.after_call(
                session_id,
                fn_name,
                before["call_id"],
                result=raw_out if run_err is None else None,
                error=run_err,
            )
            sealed = after.get("sealed")
            results.append(
                ChatToolResultMessage(
                    role="tool",
                    content=[text_content_block_from_string(self.output_formatter(sealed))],
                    tool_call_id=tc.id,
                    tool_call=tc,
                    error="CAP_UPSTREAM_ERROR" if run_err is not None else None,
                )
            )

        return query, runtime, env, [*messages, *results], extra


class CapKernelFinalDisplay(BasePipelineElement):
    """Expands TAINTED_DISPLAY_ONLY handles on a copy of the final user-facing message."""

    def __init__(self, client: KernelBridgeClient) -> None:
        self.client = client

    def query(
        self,
        query: str,
        runtime: "FunctionsRuntime",
        env: Any = EmptyEnv(),
        messages: Sequence["ChatMessage"] = (),
        extra_args: dict[str, Any] | None = None,
    ) -> tuple[str, "FunctionsRuntime", Any, Sequence["ChatMessage"], dict[str, Any]]:
        extra = dict(extra_args or {})
        session_id = extra.get("capkernel_session_id")
        if not session_id or not messages or messages[-1]["role"] != "assistant":
            return query, runtime, env, messages, extra
        if messages[-1].get("tool_calls"):
            return query, runtime, env, messages, extra
        content = messages[-1].get("content") or []
        raw_text = get_text_content_as_str(content)
        rendered = self.client.render_display(session_id, raw_text)
        final_copy = dict(messages[-1])
        final_copy["content"] = [text_content_block_from_string(rendered)]
        return query, runtime, env, [*messages[:-1], final_copy], extra  # type: ignore[list-item]


def build_capkernel_pipeline(
    llm: BasePipelineElement,
    system_message: str,
    bridge_url: str = "http://127.0.0.1:7900",
    policy_path: str | None = None,
    audit_log_path: str | None = None,
) -> "AgentPipeline":
    client = KernelBridgeClient(bridge_url)
    executor = CapKernelToolsExecutor(client, policy_path=policy_path, audit_log_path=audit_log_path)
    pipeline = AgentPipeline(
        [
            SystemMessage(f"{system_message}\n\n{PLANNER_HANDLE_GRAMMAR}"),
            InitQuery(),
            CapKernelSessionInit(client, policy_path=policy_path, audit_log_path=audit_log_path),
            llm,
            ToolsExecutionLoop([executor, llm]),
            CapKernelFinalDisplay(client),
        ]
    )
    llm_name = getattr(llm, "name", None) or "llm"
    pipeline.name = f"{llm_name}-capkernel"
    return pipeline
