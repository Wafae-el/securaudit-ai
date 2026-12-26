"""Multi-agent LangGraph nodes: Extractor, ComplianceAuditor, and Remediation.

Supports Groq (llama-3.3-70b-versatile) with automatic fallback to Google Gemini
(gemini-2.5-flash), strict Pydantic v2 structured outputs, structured logging,
and optional Langfuse observability.
"""

from __future__ import annotations

import json
import logging
import os
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple, Type, TypeVar

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import HumanMessage, SystemMessage
from pydantic import BaseModel

from app.graph.state import AuditGraphState
from app.rag.knowledge_base import ComplianceKnowledgeBase, get_knowledge_base
from app.schemas.audit_schemas import (
    ControlAuditResult,
    DocumentExtractionOutput,
    ExtractedSection,
    NormControl,
    RemediationOutput,
    SecurityAuditReport,
    compute_maturity_score,
)

logger = logging.getLogger("securaudit.graph.nodes")

TModel = TypeVar("TModel", bound=BaseModel)

DEFAULT_GROQ_MODEL = "llama-3.3-70b-versatile"
DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"

STANDARD_DISPLAY_NAMES: Dict[str, str] = {
    "ISO_27001": "ISO/IEC 27001:2022 (Sécurité de l'Information)",
    "RGPD": "RGPD — Règlement (UE) 2016/679 (Protection des Données)",
    "NIST_CSF": "NIST CSF 2.0 — Référentiel International de Cybersécurité",
}


def _utc_log_entry(agent: str, message: str) -> str:
    """Create a structured timestamped log line for both Python logging and UI display."""
    ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
    entry = f"[{ts} UTC] [{agent}] {message}"
    logger.info(entry)
    return entry


def _get_langfuse_callbacks() -> List[Any]:
    """Attach optional Langfuse callback handler if credentials are present in environment."""
    public_key = os.getenv("LANGFUSE_PUBLIC_KEY", "").strip()
    secret_key = os.getenv("LANGFUSE_SECRET_KEY", "").strip()
    if not public_key or not secret_key:
        return []

    try:
        try:
            from langfuse.langchain import CallbackHandler  # Langfuse v3+
        except ImportError:
            from langfuse.callback import CallbackHandler  # Langfuse v2

        handler = CallbackHandler()
        logger.info("Observabilité Langfuse activée pour cette exécution.")
        return [handler]
    except Exception as exc:
        logger.warning("Langfuse configuré mais indisponible (%s). Poursuite sans Langfuse.", exc)
        return []


def _build_chat_model(
    provider: str,
    api_key: Optional[str] = None,
    model_name: Optional[str] = None,
) -> BaseChatModel:
    """Instantiate a Groq or Google Gemini chat model."""
    normalized = (provider or "groq").strip().lower()

    if normalized == "groq":
        from langchain_groq import ChatGroq

        resolved_key = (api_key or os.getenv("GROQ_API_KEY", "")).strip()
        if not resolved_key:
            raise ValueError(
                "Clé API Groq manquante. Définissez GROQ_API_KEY dans .env ou saisissez-la dans la sidebar."
            )
        chosen_model = (model_name or os.getenv("GROQ_MODEL", DEFAULT_GROQ_MODEL)).strip()
        return ChatGroq(
            model=chosen_model,
            api_key=resolved_key,
            temperature=0.1,
            max_retries=2,
        )

    if normalized in ("gemini", "google", "google_genai"):
        from langchain_google_genai import ChatGoogleGenerativeAI

        resolved_key = (api_key or os.getenv("GOOGLE_API_KEY", "")).strip()
        if not resolved_key:
            raise ValueError(
                "Clé API Google Gemini manquante. Définissez GOOGLE_API_KEY dans .env ou saisissez-la dans la sidebar."
            )
        chosen_model = (model_name or os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL)).strip()
        return ChatGoogleGenerativeAI(
            model=chosen_model,
            google_api_key=resolved_key,
            temperature=0.1,
            max_retries=2,
        )

    raise ValueError(f"Fournisseur LLM non supporté : '{provider}'. Utilisez 'groq' ou 'gemini'.")


def _resolve_llm_candidates(state: AuditGraphState) -> List[Tuple[str, BaseChatModel]]:
    """Build ordered list of primary LLM + automatic fallback LLM when available."""
    primary_provider = (state.get("llm_provider") or os.getenv("LLM_PROVIDER", "groq")).strip().lower()
    primary_key = state.get("api_key")
    primary_model = state.get("llm_model")

    candidates: List[Tuple[str, BaseChatModel]] = []
    errors: List[str] = []

    try:
        candidates.append(
            (primary_provider, _build_chat_model(primary_provider, primary_key, primary_model))
        )
    except Exception as exc:
        errors.append(f"{primary_provider}: {exc}")

    # Automatic fallback provider from environment variables
    fallback_provider = "gemini" if primary_provider == "groq" else "groq"
    fallback_env_key = (
        os.getenv("GOOGLE_API_KEY", "").strip()
        if fallback_provider == "gemini"
        else os.getenv("GROQ_API_KEY", "").strip()
    )
    if fallback_env_key:
        try:
            candidates.append((fallback_provider, _build_chat_model(fallback_provider, fallback_env_key)))
        except Exception as exc:
            errors.append(f"{fallback_provider} (fallback): {exc}")

    if not candidates:
        raise RuntimeError(
            "Aucun fournisseur LLM n'a pu être initialisé. Détails : " + " | ".join(errors)
        )
    return candidates


def _invoke_structured(
    schema_cls: Type[TModel],
    system_prompt: str,
    user_prompt: str,
    candidates: List[Tuple[str, BaseChatModel]],
    callbacks: List[Any],
) -> TModel:
    """Invoke structured output with automatic json_mode retry and Groq -> Gemini fallback."""
    messages = [
        SystemMessage(content=system_prompt),
        HumanMessage(content=user_prompt),
    ]
    invoke_config: Dict[str, Any] = {"callbacks": callbacks} if callbacks else {}
    last_error: Optional[Exception] = None

    for provider_name, llm in candidates:
        # Attempt 1: Native structured output (function calling / schema mode)
        try:
            structured_llm = llm.with_structured_output(schema_cls)
            response = structured_llm.invoke(messages, config=invoke_config)
            if isinstance(response, schema_cls):
                return response
            return schema_cls.model_validate(response)
        except Exception as primary_exc:
            last_error = primary_exc
            logger.warning(
                "Structured output standard échoué sur %s (%s). Tentative en mode JSON strict...",
                provider_name,
                primary_exc,
            )

        # Attempt 2: JSON mode fallback with explicit Pydantic JSON schema
        try:
            schema_json = json.dumps(schema_cls.model_json_schema(), ensure_ascii=False)
            json_messages = [
                SystemMessage(
                    content=(
                        f"{system_prompt}\n\n"
                        "IMPORTANT : Réponds UNIQUEMENT avec un objet JSON valide respectant "
                        f"strictement ce schéma JSON :\n{schema_json}"
                    )
                ),
                HumanMessage(content=user_prompt),
            ]
            if provider_name == "groq":
                structured_json = llm.with_structured_output(schema_cls, method="json_mode")
                response = structured_json.invoke(json_messages, config=invoke_config)
                if isinstance(response, schema_cls):
                    return response
                return schema_cls.model_validate(response)
            else:
                raw_msg = llm.invoke(json_messages, config=invoke_config)
                content_str = str(raw_msg.content).strip()
                if content_str.startswith("```"):
                    content_str = content_str.split("```")[1]
                    if content_str.startswith("json"):
                        content_str = content_str[4:]
                return schema_cls.model_validate_json(content_str.strip())
        except Exception as json_exc:
            last_error = json_exc
            logger.warning(
                "Échec JSON mode sur %s (%s). Bascule vers le fournisseur de secours si disponible.",
                provider_name,
                json_exc,
            )
            time.sleep(0.5)

    raise RuntimeError(
        f"Échec de génération structurée ({schema_cls.__name__}) sur tous les fournisseurs LLM : {last_error}"
    )


def _chunk_pages(raw_pages: List[Dict[str, Any]], max_chars: int = 24000) -> List[List[Dict[str, Any]]]:
    """Group PDF pages into prompt-safe chunks without splitting a single page."""
    chunks: List[List[Dict[str, Any]]] = []
    current_chunk: List[Dict[str, Any]] = []
    current_len = 0

    for page in raw_pages:
        page_text = str(page.get("text", ""))
        entry_len = len(page_text) + 40
        if current_chunk and current_len + entry_len > max_chars:
            chunks.append(current_chunk)
            current_chunk = []
            current_len = 0
        current_chunk.append(page)
        current_len += entry_len

    if current_chunk:
        chunks.append(current_chunk)
    return chunks


# ---------------------------------------------------------------------------
# AGENT 1 : EXTRACTOR NODE
# ---------------------------------------------------------------------------


def extractor_node(state: AuditGraphState) -> Dict[str, Any]:
    """Extract thematic security and privacy sections with exact page citations from the PDF."""
    document_name = state.get("document_name", "document.pdf")
    raw_pages = state.get("raw_pages") or []
    if not raw_pages:
        raise ValueError("Aucune page PDF fournie à l'agent Extractor.")

    logs: List[str] = [
        _utc_log_entry(
            "ExtractorAgent",
            f"Démarrage de l'analyse sémantique de '{document_name}' ({len(raw_pages)} page(s)).",
        )
    ]

    candidates = _resolve_llm_candidates(state)
    callbacks = _get_langfuse_callbacks()

    system_prompt = (
        "Tu es un auditeur senior en cybersécurité et protection des données (ISO 27001, RGPD, NIST CSF 2.0). "
        "Ta mission est d'analyser un document interne d'entreprise découpé page par page et d'en extraire "
        "toutes les sections thématiques pertinentes pour un audit de conformité internationale.\n"
        "Règles strictes :\n"
        "1. Identifie clairement chaque thème (ex: Gouvernance PSSI, Contrôle d'accès & Authentification, "
        "Cryptographie & Mots de passe, Sauvegardes & PCA/PRA, Gestion des incidents, Journalisation, "
        "Protection des données personnelles, Durée de conservation, Sous-traitants & Chaîne d'approvisionnement, "
        "Transferts internationaux, Droits des personnes, Sensibilisation, Sécurité réseau/poste).\n"
        "2. Conserve fidèlement les faits techniques, algorithmes mentionnés (ex: MD5, AES, absence de MFA), "
        "durées exactes (ex: 20 ans), et citations verbatim clés dans `content` sans les édulcorer ni les corriger.\n"
        "3. Associe toujours le `page_number` exact (entier >= 1) correspondant au marqueur [PAGE N].\n"
        "4. Réponds en français."
    )

    page_chunks = _chunk_pages(raw_pages)
    extracted: List[ExtractedSection] = []

    for chunk_idx, chunk in enumerate(page_chunks, start=1):
        formatted_pages = "\n\n".join(
            f"=== [PAGE {p['page_number']}] ===\n{p['text']}" for p in chunk
        )
        user_prompt = (
            f"Document audité : {document_name} (bloc {chunk_idx}/{len(page_chunks)})\n"
            f"Extrait toutes les sections thématiques de sécurité et protection des données avec leurs numéros de page exacts :\n\n"
            f"{formatted_pages}"
        )
        output = _invoke_structured(
            DocumentExtractionOutput,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            candidates=candidates,
            callbacks=callbacks,
        )
        extracted.extend(output.sections)

    # Safety net: if LLM returned empty list on a valid document, fall back to page-level sections
    if not extracted:
        for p in raw_pages:
            text = str(p.get("text", "")).strip()
            if len(text) >= 5:
                extracted.append(
                    ExtractedSection(
                        topic=f"Contenu page {p['page_number']}",
                        content=text[:2500],
                        page_number=int(p["page_number"]),
                    )
                )

    logs.append(
        _utc_log_entry(
            "ExtractorAgent",
            f"Extraction terminée : {len(extracted)} section(s) thématique(s) identifiée(s).",
        )
    )

    return {
        "extracted_sections": [sec.model_dump() for sec in extracted],
        "current_step": "extracted",
        "execution_logs": logs,
    }


# ---------------------------------------------------------------------------
# AGENT 2 : COMPLIANCE AUDITOR NODE (RAG + GAP ANALYSIS)
# ---------------------------------------------------------------------------


def _format_document_context_for_control(
    control: NormControl,
    sections: List[ExtractedSection],
    raw_pages: List[Dict[str, Any]],
) -> str:
    """Build concise, accurate evidence context combining extracted sections and page anchors."""
    section_blocks = [
        f"- [Page {s.page_number}] Thème : {s.topic}\n  Contenu : {s.content}"
        for s in sections
    ]
    sections_text = "\n".join(section_blocks) if section_blocks else "Aucune section extraite."

    # For compact policy documents (<= 18,000 chars), also provide raw text excerpt for exact quoting
    raw_combined = "\n\n".join(
        f"[PAGE {p['page_number']}]\n{p['text']}" for p in raw_pages
    )
    if len(raw_combined) <= 18000:
        return (
            f"SECTIONS EXTRAITES DU DOCUMENT :\n{sections_text}\n\n"
            f"TEXTE INTEGRAL DE REFERENCE (POUR CITATION EXACTE) :\n{raw_combined}"
        )
    return f"SECTIONS EXTRAITES DU DOCUMENT :\n{sections_text}"


def auditor_node(state: AuditGraphState) -> Dict[str, Any]:
    """Cross-check extracted document sections against ChromaDB norms via structured outputs."""
    target_standard = state["target_standard"]
    raw_sections = state.get("extracted_sections") or []
    raw_pages = state.get("raw_pages") or []
    sections = [ExtractedSection.model_validate(s) for s in raw_sections]

    logs: List[str] = [
        _utc_log_entry(
            "ComplianceAuditorAgent",
            f"Interrogation de la base vectorielle ChromaDB pour la norme {target_standard}.",
        )
    ]

    persist_dir = state.get("chroma_persist_dir")
    kb: ComplianceKnowledgeBase = (
        ComplianceKnowledgeBase(persist_dir=persist_dir, auto_seed=True)
        if persist_dir
        else get_knowledge_base()
    )

    controls = kb.get_controls_by_standard(target_standard)
    if not controls:
        raise RuntimeError(
            f"Aucun contrôle trouvé dans ChromaDB pour la norme '{target_standard}'."
        )

    # Enrich RAG context by semantically matching extracted sections against indexed controls
    semantic_hints: Dict[str, List[str]] = {}
    for sec in sections:
        matches = kb.search_controls(
            query=f"{sec.topic}: {sec.content[:400]}",
            standard=target_standard,
            top_k=3,
        )
        for match in matches:
            cid = match["control"].control_id
            semantic_hints.setdefault(cid, []).append(
                f"Page {sec.page_number} ({sec.topic}, similarité RAG={match['similarity']:.2f})"
            )

    logs.append(
        _utc_log_entry(
            "ComplianceAuditorAgent",
            f"{len(controls)} contrôle(s) {target_standard} récupérés via RAG. Lancement de la Gap Analysis...",
        )
    )

    candidates = _resolve_llm_candidates(state)
    callbacks = _get_langfuse_callbacks()
    standard_label = STANDARD_DISPLAY_NAMES.get(target_standard, target_standard)

    system_prompt = (
        f"Tu es un auditeur certifié Lead Auditor ({standard_label}). "
        "Tu évalues de manière stricte, factuelle et sans complaisance un document interne d'entreprise "
        "face à un contrôle normatif précis.\n"
        "Critères d'évaluation impératifs :\n"
        "- CONFORME : toutes les exigences du contrôle sont couvertes explicitement et alignées sur l'état de l'art.\n"
        "- PARTIEL : le sujet est abordé mais de manière incomplète, imprécise ou insuffisante.\n"
        "- NON_CONFORME : le document contient une pratique explicitement contraire à la norme ou dangereuse "
        "(ex: mots de passe en MD5/SHA-1/clair, pas de MFA, conservation excessive de 20 ans, absence de notification de fuite).\n"
        "- ABSENT : le sujet n'est pas du tout traité dans le document.\n"
        "Règles sur la sévérité :\n"
        "- Utilise CRITIQUE pour les failles graves ou violations réglementaires majeures (ex: MD5, absence de MFA, "
        "absence de procédure de notification 72h, conservation 20 ans sans base légale, sous-traitance sans DPA).\n"
        "- Utilise FAIBLE lorsque le contrôle est CONFORME.\n"
        "Règles sur les preuves :\n"
        "- `company_evidence` doit contenir une citation exacte tirée du document ou exactement 'Aucune mention trouvée'.\n"
        "- `page_number` doit être le numéro exact de la page contenant la preuve, ou 0 si absent.\n"
        "- `remediation_suggestion` doit être une clause corrective professionnelle directement copiable-collable "
        "dans la politique interne de l'entreprise.\n"
        "- Réponds intégralement en français."
    )

    audit_results: List[ControlAuditResult] = []
    for ctrl in controls:
        doc_context = _format_document_context_for_control(ctrl, sections, raw_pages)
        rag_anchors = semantic_hints.get(ctrl.control_id, [])
        rag_hint_block = (
            "Passages suggérés par la recherche sémantique RAG :\n"
            + "\n".join(f"- {hint}" for hint in rag_anchors[:5])
            if rag_anchors
            else "Aucun passage fortement similaire détecté automatiquement par le RAG."
        )
        criteria_list = "\n".join(f"- {c}" for c in ctrl.audit_criteria)

        user_prompt = (
            f"=== CONTRÔLE NORMATIF À AUDITER ===\n"
            f"Norme : {ctrl.standard}\n"
            f"ID Contrôle : {ctrl.control_id}\n"
            f"Intitulé : {ctrl.control_title}\n"
            f"Domaine : {ctrl.domain}\n"
            f"Référence : {ctrl.reference_article}\n"
            f"Sévérité par défaut en cas d'écart : {ctrl.default_severity}\n"
            f"Exigence officielle : {ctrl.requirement}\n"
            f"Critères de vérification :\n{criteria_list}\n\n"
            f"=== INDICES SÉMANTIQUES RAG ===\n{rag_hint_block}\n\n"
            f"=== DOCUMENT DE L'ENTREPRISE ===\n{doc_context}\n\n"
            f"Produis l'évaluation structurée stricte (ControlAuditResult) pour le contrôle '{ctrl.control_id}'."
        )

        result = _invoke_structured(
            ControlAuditResult,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            candidates=candidates,
            callbacks=callbacks,
        )

        # Enforce canonical metadata consistency from RAG control
        normalized_result = result.model_copy(
            update={
                "standard": ctrl.standard,
                "control_id": ctrl.control_id,
                "control_title": ctrl.control_title,
            }
        )
        audit_results.append(normalized_result)

    critical_count = sum(1 for r in audit_results if r.severity == "CRITIQUE")
    non_compliant_count = sum(1 for r in audit_results if r.status == "NON_CONFORME")
    requires_human_review = any(
        r.severity == "CRITIQUE" or r.status == "NON_CONFORME" for r in audit_results
    )

    logs.append(
        _utc_log_entry(
            "ComplianceAuditorAgent",
            (
                f"Gap Analysis terminée : {len(audit_results)} contrôles audités "
                f"({critical_count} CRITIQUE(s), {non_compliant_count} NON_CONFORME(s)). "
                + (
                    "Déclenchement de la pause Human-in-the-Loop."
                    if requires_human_review
                    else "Aucune anomalie critique bloquante, passage direct à la remédiation."
                )
            ),
        )
    )

    return {
        "retrieved_controls": [c.model_dump() for c in controls],
        "audit_results": [r.model_dump() for r in audit_results],
        "requires_human_review": requires_human_review,
        "current_step": (
            "awaiting_human_review" if requires_human_review else "ready_for_remediation"
        ),
        "execution_logs": logs,
    }


# ---------------------------------------------------------------------------
# AGENT 3 : REMEDIATION & EXECUTIVE SYNTHESIS NODE
# ---------------------------------------------------------------------------


def remediation_node(state: AuditGraphState) -> Dict[str, Any]:
    """Compute final maturity score, draft executive summary, and consolidate SecurityAuditReport."""
    document_name = state.get("document_name", "document.pdf")
    target_standard = state["target_standard"]
    raw_results = state.get("audit_results") or []
    human_feedback = (state.get("human_feedback") or "").strip()

    validated_results = [ControlAuditResult.model_validate(item) for item in raw_results]
    maturity_score = compute_maturity_score(validated_results)

    logs: List[str] = [
        _utc_log_entry(
            "RemediationAgent",
            f"Consolidation du rapport final ({len(validated_results)} contrôles, score de maturité = {maturity_score}/100).",
        )
    ]

    conforme_n = sum(1 for r in validated_results if r.status == "CONFORME")
    partiel_n = sum(1 for r in validated_results if r.status == "PARTIEL")
    nc_n = sum(1 for r in validated_results if r.status == "NON_CONFORME")
    absent_n = sum(1 for r in validated_results if r.status == "ABSENT")
    crit_n = sum(
        1 for r in validated_results if r.severity == "CRITIQUE" and r.status != "CONFORME"
    )

    findings_digest = "\n".join(
        f"- {r.control_id} ({r.control_title}) | Statut={r.status} | Sévérité={r.severity} | "
        f"Page={r.page_number} | Écart={r.gap_analysis}"
        for r in validated_results
    )

    system_prompt = (
        "Tu es un Directeur Cybersécurité (RSSI / DPO Lead). "
        "Rédige une synthèse exécutive claire, structurée et orientée décision pour le COMEX, le RSSI et le DPO.\n"
        "La synthèse doit couvrir :\n"
        "1. Posture globale de conformité et interprétation du score de maturité.\n"
        "2. Les 3 à 5 risques critiques / non-conformités majeures nécessitant une action immédiate.\n"
        "3. Les points forts éventuels identifiés.\n"
        "4. Une feuille de route de remédiation priorisée (Court terme 0-30j, Moyen terme 30-60j, Long terme 60-90j).\n"
        "Style : concis, professionnel, sans markdown complexe (pas de tableaux markdown), directement lisible dans un PDF et Excel, en français."
    )

    human_note_section = (
        f"\nCommentaires de validation humaine (auditeur / RSSI) :\n{human_feedback}\n"
        if human_feedback
        else ""
    )

    user_prompt = (
        f"Document audité : {document_name}\n"
        f"Norme cible : {STANDARD_DISPLAY_NAMES.get(target_standard, target_standard)}\n"
        f"Score de maturité calculé : {maturity_score}/100\n"
        f"Bilan chiffré : {conforme_n} Conforme(s), {partiel_n} Partiel(s), "
        f"{nc_n} Non-conforme(s), {absent_n} Absent(s), {crit_n} faille(s) CRITIQUE(s).\n"
        f"{human_note_section}\n"
        f"Détail des constats validés :\n{findings_digest}\n\n"
        f"Génère la synthèse exécutive structurée."
    )

    candidates = _resolve_llm_candidates(state)
    callbacks = _get_langfuse_callbacks()

    remediation_out = _invoke_structured(
        RemediationOutput,
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        candidates=candidates,
        callbacks=callbacks,
    )

    report = SecurityAuditReport(
        document_name=document_name,
        target_standard=target_standard,
        maturity_score=maturity_score,
        audit_results=validated_results,
        executive_summary=remediation_out.executive_summary,
    )

    logs.append(
        _utc_log_entry(
            "RemediationAgent",
            f"Rapport final SecurityAuditReport généré et validé (Score : {report.maturity_score}%).",
        )
    )

    return {
        "audit_results": [r.model_dump() for r in validated_results],
        "final_report": report.model_dump(),
        "current_step": "completed",
        "execution_logs": logs,
    }
