"""LangGraph shared State definition (TypedDict) for SecurAudit AI."""

from __future__ import annotations

import operator
from typing import Annotated, Any, Dict, List, Optional, TypedDict

from app.schemas.audit_schemas import StandardType


class AuditGraphState(TypedDict, total=False):
    """State persisted across LangGraph nodes and Human-in-the-Loop checkpoints."""

    # Input configuration
    document_name: str
    target_standard: StandardType
    raw_pages: List[Dict[str, Any]]
    llm_provider: str
    llm_model: Optional[str]
    api_key: Optional[str]
    chroma_persist_dir: Optional[str]

    # Agent 1 (Extractor) output
    extracted_sections: List[Dict[str, Any]]

    # Agent 2 (Compliance Auditor) outputs
    retrieved_controls: List[Dict[str, Any]]
    audit_results: List[Dict[str, Any]]

    # Human-in-the-Loop (HITL) control flags & analyst input
    requires_human_review: bool
    human_approved: bool
    human_feedback: str

    # Agent 3 (Remediation) output
    final_report: Optional[Dict[str, Any]]

    # Observability & workflow progress tracking
    current_step: str
    execution_logs: Annotated[List[str], operator.add]
    error: Optional[str]
