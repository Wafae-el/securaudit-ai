"""LangGraph StateGraph assembly with MemorySaver checkpointing and Human-in-the-Loop."""

from __future__ import annotations

import logging
import uuid
from typing import Any, Dict, List, Optional, Tuple

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph

from app.graph.nodes import auditor_node, extractor_node, remediation_node
from app.graph.state import AuditGraphState
from app.schemas.audit_schemas import ControlAuditResult, StandardType

logger = logging.getLogger("securaudit.graph.workflow")


def _route_after_auditor(state: AuditGraphState) -> str:
    """Route to interrupt-protected remediation_node when critical/non-compliant issues exist.

    When `requires_human_review` is True (at least one CRITIQUE or NON_CONFORME finding),
    the graph transitions to `remediation_node`, which triggers `interrupt_before=["remediation_node"]`
    so a human RSSI/DPO can inspect and adjust findings before report finalization.
    Otherwise, it proceeds directly through `auto_remediation_node`.
    """
    if state.get("requires_human_review", False):
        return "remediation_node"
    return "auto_remediation_node"


def build_audit_workflow(checkpointer: Optional[MemorySaver] = None) -> Any:
    """Compile the SecurAudit AI LangGraph workflow with checkpointing and HITL pause."""
    saver = checkpointer or MemorySaver()

    builder = StateGraph(AuditGraphState)
    builder.add_node("extractor_node", extractor_node)
    builder.add_node("auditor_node", auditor_node)
    builder.add_node("remediation_node", remediation_node)
    builder.add_node("auto_remediation_node", remediation_node)

    builder.add_edge(START, "extractor_node")
    builder.add_edge("extractor_node", "auditor_node")
    builder.add_conditional_edges(
        "auditor_node",
        _route_after_auditor,
        {
            "remediation_node": "remediation_node",
            "auto_remediation_node": "auto_remediation_node",
        },
    )
    builder.add_edge("remediation_node", END)
    builder.add_edge("auto_remediation_node", END)

    compiled = builder.compile(
        checkpointer=saver,
        interrupt_before=["remediation_node"],
    )
    logger.info(
        "Graphe LangGraph SecurAudit AI compilé avec MemorySaver et interrupt_before=['remediation_node']."
    )
    return compiled


def is_workflow_interrupted(graph: Any, thread_id: str) -> bool:
    """Return True if the workflow thread is currently paused awaiting Human-in-the-Loop review."""
    config = {"configurable": {"thread_id": thread_id}}
    snapshot = graph.get_state(config)
    return bool(snapshot and snapshot.next and "remediation_node" in snapshot.next)


def run_audit_workflow(
    graph: Any,
    document_name: str,
    target_standard: StandardType,
    raw_pages: List[Dict[str, Any]],
    llm_provider: str = "groq",
    api_key: Optional[str] = None,
    llm_model: Optional[str] = None,
    chroma_persist_dir: Optional[str] = None,
    thread_id: Optional[str] = None,
) -> Tuple[str, Dict[str, Any], bool]:
    """Execute the multi-agent workflow until completion or Human-in-the-Loop interruption.

    Returns:
        (thread_id, state_values, is_paused_for_human_review)
    """
    resolved_thread_id = thread_id or f"audit-{uuid.uuid4().hex[:12]}"
    config = {"configurable": {"thread_id": resolved_thread_id}}

    initial_state: AuditGraphState = {
        "document_name": document_name,
        "target_standard": target_standard,
        "raw_pages": raw_pages,
        "llm_provider": llm_provider,
        "llm_model": llm_model,
        "api_key": api_key,
        "chroma_persist_dir": chroma_persist_dir,
        "extracted_sections": [],
        "retrieved_controls": [],
        "audit_results": [],
        "requires_human_review": False,
        "human_approved": False,
        "human_feedback": "",
        "final_report": None,
        "current_step": "started",
        "execution_logs": [],
        "error": None,
    }

    graph.invoke(initial_state, config=config)
    snapshot = graph.get_state(config)
    paused = bool(snapshot and snapshot.next and "remediation_node" in snapshot.next)
    return resolved_thread_id, dict(snapshot.values), paused


def resume_after_human_review(
    graph: Any,
    thread_id: str,
    updated_audit_results: List[Dict[str, Any] | ControlAuditResult],
    human_feedback: str = "",
) -> Dict[str, Any]:
    """Apply human auditor overrides to the paused LangGraph state and resume remediation_node."""
    config = {"configurable": {"thread_id": thread_id}}

    validated_dicts = [
        (
            item.model_dump()
            if isinstance(item, ControlAuditResult)
            else ControlAuditResult.model_validate(item).model_dump()
        )
        for item in updated_audit_results
    ]

    graph.update_state(
        config,
        {
            "audit_results": validated_dicts,
            "human_approved": True,
            "human_feedback": human_feedback.strip(),
            "current_step": "human_approved",
            "execution_logs": [
                "[HITL] Validation humaine enregistrée par l'auditeur. Reprise vers remediation_node."
            ],
        },
    )

    graph.invoke(None, config=config)
    snapshot = graph.get_state(config)
    return dict(snapshot.values)
