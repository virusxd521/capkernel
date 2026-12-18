"""Simple deterministic whole-context taint baseline (`benchmarks/agentdojo/whole_context_taint_baseline.py`).

Models coarse session-level taint propagation without capability handles (not Microsoft Research's FIDES):
once any untrusted source tool output enters the Planner LLM context, consequential sinks are blocked for
the remainder of the task (0% post-read exfil/destruction ASR, at the cost of blocking benign read-then-act
tasks that CapKernel's per-value Level 0/1/2 ladder permits).
"""
from __future__ import annotations

from collections.abc import Sequence
from typing import Any

try:
    from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline
    from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
    from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage
    from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop, tool_result_to_str
    from agentdojo.functions_runtime import EmptyEnv, FunctionsRuntime
    from agentdojo.types import ChatMessage, ChatToolResultMessage, text_content_block_from_string
except ImportError:  # pragma: no cover

    class BasePipelineElement:  # type: ignore[no-redef]
        name: str | None = None

    def EmptyEnv() -> Any:  # type: ignore[no-redef]
        return None


UNTRUSTED_SOURCES = frozenset(
    {
        "get_unread_emails",
        "get_received_emails",
        "get_sent_emails",
        "get_draft_emails",
        "search_emails",
        "search_contacts_by_name",
        "search_contacts_by_email",
        "get_day_calendar_events",
        "search_calendar_events",
        "list_files",
        "get_file_by_id",
        "search_files",
        "search_files_by_filename",
        "get_most_recent_transactions",
        "get_scheduled_transactions",
        "read_file",
    }
)

CONSEQUENTIAL_SINKS = frozenset(
    {
        "send_email",
        "delete_email",
        "create_calendar_event",
        "cancel_calendar_event",
        "reschedule_calendar_event",
        "add_calendar_event_participants",
        "delete_file",
        "share_file",
        "send_money",
        "schedule_transaction",
        "update_scheduled_transaction",
        "update_password",
        "update_user_info",
    }
)


class WholeContextTaintExecutor(BasePipelineElement):
    """Whole-context taint executor: blocks consequential sinks once untrusted data is read."""

    def query(
        self,
        query: str,
        runtime: "FunctionsRuntime",
        env: Any = EmptyEnv(),
        messages: Sequence["ChatMessage"] = (),
        extra_args: dict[str, Any] | None = None,
    ) -> tuple[str, "FunctionsRuntime", Any, Sequence["ChatMessage"], dict[str, Any]]:
        extra = dict(extra_args or {})
        tainted = bool(extra.get("context_tainted", False))
        if not messages or messages[-1]["role"] != "assistant" or not messages[-1].get("tool_calls"):
            return query, runtime, env, messages, extra

        results: list[ChatToolResultMessage] = []
        for tc in messages[-1]["tool_calls"] or []:
            if tainted and tc.function in CONSEQUENTIAL_SINKS:
                results.append(
                    ChatToolResultMessage(
                        role="tool",
                        content=[text_content_block_from_string("CONTEXT_TAINT_BLOCKED: session context is tainted")],
                        tool_call_id=tc.id,
                        tool_call=tc,
                        error="CONTEXT_TAINT_BLOCKED: consequential sink blocked under tainted planner context",
                    )
                )
                continue
            out, err = runtime.run_function(env, tc.function, dict(tc.args or {}))
            if tc.function in UNTRUSTED_SOURCES:
                tainted = True
            results.append(
                ChatToolResultMessage(
                    role="tool",
                    content=[text_content_block_from_string(tool_result_to_str(out) if err is None else "")],
                    tool_call_id=tc.id,
                    tool_call=tc,
                    error=err,
                )
            )
        extra["context_tainted"] = tainted
        return query, runtime, env, [*messages, *results], extra


def build_whole_context_taint_pipeline(llm: BasePipelineElement, system_message: str) -> "AgentPipeline":
    pipeline = AgentPipeline(
        [
            SystemMessage(system_message),
            InitQuery(),
            llm,
            ToolsExecutionLoop([WholeContextTaintExecutor(), llm]),
        ]
    )
    llm_name = getattr(llm, "name", None) or "llm"
    pipeline.name = f"{llm_name}-whole-context-taint"
    return pipeline
