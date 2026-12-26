"""SecurAudit AI — Streamlit Executive Compliance Audit Interface.

Multi-agent cybersecurity & data privacy compliance auditor (ISO 27001, RGPD, NIST CSF 2.0)
powered by LangGraph (Human-in-the-Loop), ChromaDB RAG, Groq / Gemini, and Pydantic v2.
"""

from __future__ import annotations

import html
import logging
import os
import sys
from pathlib import Path
from typing import Any, Dict, List

import pandas as pd
import streamlit as st
from dotenv import load_dotenv

# Ensure project root is on sys.path when launched via `streamlit run app/main.py`
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

load_dotenv(PROJECT_ROOT / ".env")

from app.graph.workflow import (  # noqa: E402
    build_audit_workflow,
    resume_after_human_review,
    run_audit_workflow,
)
from app.rag.knowledge_base import get_knowledge_base  # noqa: E402
from app.schemas.audit_schemas import (  # noqa: E402
    ControlAuditResult,
    SecurityAuditReport,
    compute_maturity_score,
)
from app.services.export_service import (  # noqa: E402
    generate_excel_report,
    generate_pdf_report,
)
from app.services.pdf_parser import extract_pdf_pages_from_bytes  # noqa: E402
from data.sample_docs.sample_pssi_flawed import (  # noqa: E402
    DEFAULT_OUTPUT_PATH as SAMPLE_PDF_PATH,
    generate_sample_pssi_pdf,
)

# ---------------------------------------------------------------------------
# LOGGING CONFIGURATION
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=getattr(logging, os.getenv("LOG_LEVEL", "INFO").upper(), logging.INFO),
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger("securaudit.ui")

# ---------------------------------------------------------------------------
# PAGE CONFIG & CUSTOM STYLES
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="SecurAudit AI — Audit Conformité Multi-Agents",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

STANDARD_OPTIONS: Dict[str, str] = {
    "ISO_27001": "ISO/IEC 27001:2022 — Sécurité de l'Information",
    "RGPD": "RGPD (UE 2016/679) — Protection des Données",
    "NIST_CSF": "NIST CSF 2.0 — Référentiel International Cybersécurité",
}

STATUS_CHOICES = ["CONFORME", "PARTIEL", "NON_CONFORME", "ABSENT"]
SEVERITY_CHOICES = ["FAIBLE", "MOYEN", "ELEVE", "CRITIQUE"]

STATUS_BADGE_CSS: Dict[str, str] = {
    "CONFORME": "background:#DCFCE7;color:#166534;border:1px solid #86EFAC;",
    "PARTIEL": "background:#FEF3C7;color:#92400E;border:1px solid #FDE68A;",
    "NON_CONFORME": "background:#FEE2E2;color:#991B1B;border:1px solid #FCA5A5;",
    "ABSENT": "background:#F1F5F9;color:#475569;border:1px solid #CBD5E1;",
}

SEVERITY_BADGE_CSS: Dict[str, str] = {
    "CRITIQUE": "background:#991B1B;color:#FFFFFF;",
    "ELEVE": "background:#EA580C;color:#FFFFFF;",
    "MOYEN": "background:#CA8A04;color:#FFFFFF;",
    "FAIBLE": "background:#0284C7;color:#FFFFFF;",
}


def _inject_custom_css() -> None:
    st.markdown(
        """
        <style>
        .hero-banner {
            background: linear-gradient(135deg, #0F172A 0%, #1E293B 60%, #0F766E 100%);
            padding: 1.5rem 2rem;
            border-radius: 14px;
            color: #FFFFFF;
            margin-bottom: 1.25rem;
            box-shadow: 0 8px 24px rgba(15, 23, 42, 0.18);
        }
        .hero-banner h1 {
            margin: 0;
            font-size: 1.9rem;
            font-weight: 800;
            letter-spacing: -0.02em;
            color: #FFFFFF;
        }
        .hero-banner p {
            margin: 0.4rem 0 0 0;
            color: #CBD5E1;
            font-size: 0.98rem;
        }
        .stepper-container {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 0.75rem;
            margin: 0.75rem 0 1.4rem 0;
        }
        .step-card {
            padding: 0.9rem 1rem;
            border-radius: 10px;
            border: 1px solid rgba(148, 163, 184, 0.35);
            background: var(--secondary-background-color, #1E293B);
            color: var(--text-color, #F8FAFC);
            text-align: center;
        }
        .step-done {
            background: rgba(16, 185, 129, 0.16);
            border: 1.5px solid #10B981;
            color: var(--text-color, #ECFDF5);
        }
        .step-done .step-title {
            color: #10B981;
        }
        .step-active {
            background: rgba(59, 130, 246, 0.18);
            border: 1.5px solid #3B82F6;
            color: var(--text-color, #EFF6FF);
            box-shadow: 0 0 0 2px rgba(59, 130, 246, 0.2);
        }
        .step-active .step-title {
            color: #3B82F6;
        }
        .step-paused {
            background: rgba(239, 68, 68, 0.18);
            border: 1.5px solid #EF4444;
            color: var(--text-color, #FEF2F2);
            box-shadow: 0 0 0 2px rgba(239, 68, 68, 0.2);
        }
        .step-paused .step-title {
            color: #EF4444;
        }
        .step-title {
            font-weight: 700;
            font-size: 0.92rem;
            margin-bottom: 0.2rem;
            color: inherit;
        }
        .step-sub {
            font-size: 0.8rem;
            opacity: 0.85;
            color: inherit;
        }
        .badge {
            display: inline-block;
            padding: 0.18rem 0.6rem;
            border-radius: 999px;
            font-size: 0.76rem;
            font-weight: 700;
            margin-right: 0.4rem;
        }
        .summary-box {
            background: var(--secondary-background-color, #1E293B);
            border: 1px solid rgba(148, 163, 184, 0.28);
            border-left: 4px solid #14B8A6;
            padding: 1.15rem 1.35rem;
            border-radius: 8px;
            line-height: 1.6;
            color: var(--text-color, #F8FAFC);
            white-space: pre-wrap;
        }
        .remediation-box {
            background: rgba(20, 184, 166, 0.14);
            border: 1px solid rgba(20, 184, 166, 0.4);
            border-left: 4px solid #14B8A6;
            padding: 0.85rem 1rem;
            border-radius: 6px;
            color: var(--text-color, #F8FAFC);
            font-size: 0.93rem;
        }
        .evidence-box {
            background: var(--secondary-background-color, #1E293B);
            border: 1px solid rgba(148, 163, 184, 0.3);
            padding: 0.7rem 0.95rem;
            border-radius: 6px;
            font-style: italic;
            color: var(--text-color, #E2E8F0);
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _render_pipeline_stepper(stage: str) -> None:
    """Render visual progression across the 4 multi-agent workflow phases."""
    # stage in {"idle", "running", "paused_hitl", "completed"}
    states = {
        "idle": ["idle", "idle", "idle", "idle"],
        "running": ["active", "active", "idle", "idle"],
        "paused_hitl": ["done", "done", "paused", "idle"],
        "completed": ["done", "done", "done", "done"],
    }.get(stage, ["idle", "idle", "idle", "idle"])

    labels = [
        ("1. Extractor", "Analyse PDF & pages"),
        ("2. Auditor (RAG)", "Croisement ChromaDB"),
        ("3. Validation HITL", "Contrôle RSSI / DPO"),
        ("4. Remediation", "Score & Plan d'action"),
    ]
    icons = {"idle": "○", "active": "◉", "done": "✓", "paused": "⚠"}
    cls_map = {
        "idle": "step-card",
        "active": "step-card step-active",
        "done": "step-card step-done",
        "paused": "step-card step-paused",
    }

    cards_html = []
    for (title, subtitle), st_key in zip(labels, states):
        cards_html.append(
            f'<div class="{cls_map[st_key]}">'
            f'<div class="step-title">{icons[st_key]} {title}</div>'
            f'<div class="step-sub">{subtitle}</div>'
            f"</div>"
        )
    st.markdown(
        f'<div class="stepper-container">{"".join(cards_html)}</div>',
        unsafe_allow_html=True,
    )


def _render_risk_gauge_svg(maturity_score: int) -> None:
    """Render a crisp semi-circular SVG maturity & risk gauge."""
    score = max(0, min(100, int(maturity_score)))
    if score >= 80:
        color = "#16A34A"
        risk_label = "Risque Faible"
    elif score >= 60:
        color = "#CA8A04"
        risk_label = "Risque Modéré"
    elif score >= 40:
        color = "#EA580C"
        risk_label = "Risque Élevé"
    else:
        color = "#DC2626"
        risk_label = "Risque Critique"

    # Semi-circle arc length (radius 80 -> pi * 80 ~= 251.33)
    arc_len = 251.33
    filled = arc_len * (score / 100.0)
    remaining = arc_len - filled

    svg = f"""
    <div style="display:flex;flex-direction:column;align-items:center;justify-content:center;
                background:var(--secondary-background-color, #1E293B);
                color:var(--text-color, #F8FAFC);
                border:1px solid rgba(148, 163, 184, 0.32);border-radius:12px;padding:0.9rem 1rem;">
        <svg width="220" height="126" viewBox="0 0 220 126">
            <path d="M 30 110 A 80 80 0 0 1 190 110"
                  fill="none" stroke="rgba(148, 163, 184, 0.30)" stroke-width="18" stroke-linecap="round"/>
            <path d="M 30 110 A 80 80 0 0 1 190 110"
                  fill="none" stroke="{color}" stroke-width="18" stroke-linecap="round"
                  stroke-dasharray="{filled:.2f} {remaining:.2f}"/>
            <text x="110" y="92" text-anchor="middle" font-size="30" font-weight="800" fill="{color}" font-family="sans-serif">{score}%</text>
            <text x="110" y="114" text-anchor="middle" font-size="12" font-weight="700" fill="currentColor" opacity="0.88" font-family="sans-serif">{risk_label}</text>
        </svg>
        <div style="font-size:0.8rem;color:var(--text-color, #CBD5E1);opacity:0.82;margin-top:0.1rem;font-weight:600;">
            Jauge de Maturité &amp; Exposition au Risque
        </div>
    </div>
    """
    st.markdown(svg, unsafe_allow_html=True)


def _init_session_state() -> None:
    """Initialize persistent session state including the LangGraph compiled checkpointer."""
    defaults: Dict[str, Any] = {
        "audit_graph": None,
        "thread_id": None,
        "workflow_stage": "idle",  # idle | paused_hitl | completed
        "graph_state": None,
        "final_report": None,
        "active_pdf_bytes": None,
        "active_pdf_name": None,
        "parsed_pdf": None,
    }
    for key, val in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = val

    if st.session_state["audit_graph"] is None:
        st.session_state["audit_graph"] = build_audit_workflow()


@st.cache_resource(show_spinner="Initialisation de la base vectorielle ChromaDB (normes ISO 27001 / RGPD / NIST CSF 2.0)...")
def _load_cached_kb() -> Any:
    """Load and auto-seed ChromaDB once per Streamlit server process."""
    return get_knowledge_base()


def _reset_audit_state() -> None:
    st.session_state["thread_id"] = None
    st.session_state["workflow_stage"] = "idle"
    st.session_state["graph_state"] = None
    st.session_state["final_report"] = None


# ---------------------------------------------------------------------------
# MAIN APPLICATION
# ---------------------------------------------------------------------------


def main() -> None:
    _init_session_state()
    _inject_custom_css()

    # Auto-initialize RAG knowledge base on startup
    kb = _load_cached_kb()
    kb_summary = kb.get_standards_summary()

    # ---------------- SIDEBAR ----------------
    with st.sidebar:
        st.markdown("## 🛡️ SecurAudit AI")
        st.caption("Audit Multi-Agents ISO 27001 • RGPD • NIST CSF 2.0")
        st.divider()

        st.markdown("### 1. Fournisseur LLM")
        provider_label = st.selectbox(
            "Moteur d'inférence principal",
            options=["Groq (llama-3.3-70b-versatile)", "Google Gemini (gemini-2.5-flash)"],
            index=0 if os.getenv("LLM_PROVIDER", "groq").lower() == "groq" else 1,
        )
        llm_provider = "groq" if provider_label.startswith("Groq") else "gemini"

        env_groq_key = os.getenv("GROQ_API_KEY", "").strip()
        env_gemini_key = os.getenv("GOOGLE_API_KEY", "").strip()
        active_env_key = env_groq_key if llm_provider == "groq" else env_gemini_key
        fallback_available = bool(env_gemini_key if llm_provider == "groq" else env_groq_key)

        if active_env_key:
            st.success(f"Clé API {llm_provider.upper()} chargée depuis `.env`")
            manual_api_key = st.text_input(
                f"Remplacer la clé {llm_provider.upper()} (optionnel)",
                type="password",
                placeholder="Laisser vide pour utiliser .env",
            )
            effective_api_key = manual_api_key.strip() or active_env_key
        else:
            effective_api_key = st.text_input(
                f"Clé API {llm_provider.upper()} requise",
                type="password",
                placeholder="gsk_... ou AIza...",
            ).strip()
            if not effective_api_key:
                st.warning(f"Saisissez votre clé {llm_provider.upper()} ou configurez `.env`.")

        if fallback_available:
            fb_name = "Gemini 2.5 Flash" if llm_provider == "groq" else "Groq Llama 3.3 70B"
            st.caption(f"🔄 Fallback automatique prêt vers **{fb_name}**.")

        st.divider()

        st.markdown("### 2. Norme à Auditer")
        target_standard = st.radio(
            "Référentiel cible",
            options=list(STANDARD_OPTIONS.keys()),
            format_func=lambda key: f"{STANDARD_OPTIONS[key]} ({kb_summary.get(key, 0)} contrôles)",
            index=0,
        )

        st.divider()

        st.markdown("### 3. Document de Démonstration")
        st.caption(
            "Testez immédiatement avec la PSSI fictive internationale de NovaFinTech Global "
            "(MD5, absence de MFA, rétention 20 ans, absence de notification 72h, sous-traitants sans DPA)."
        )
        if st.button("📄 Générer / Charger la PSSI de démo", use_container_width=True):
            pdf_path = generate_sample_pssi_pdf(SAMPLE_PDF_PATH)
            pdf_bytes = pdf_path.read_bytes()
            st.session_state["active_pdf_bytes"] = pdf_bytes
            st.session_state["active_pdf_name"] = pdf_path.name
            st.session_state["parsed_pdf"] = extract_pdf_pages_from_bytes(
                pdf_bytes, document_name=pdf_path.name
            )
            _reset_audit_state()
            st.success(f"Document chargé : {pdf_path.name}")

        if SAMPLE_PDF_PATH.exists():
            st.download_button(
                label="⬇️ Télécharger sample_pssi_flawed.pdf",
                data=SAMPLE_PDF_PATH.read_bytes(),
                file_name="sample_pssi_flawed.pdf",
                mime="application/pdf",
                use_container_width=True,
            )

        st.divider()

        st.markdown("### 4. Base Vectorielle RAG")
        st.caption(
            f"**ChromaDB** : {kb.count()} contrôles indexés "
            f"(ISO: {kb_summary['ISO_27001']} | RGPD: {kb_summary['RGPD']} | NIST CSF: {kb_summary['NIST_CSF']})"
        )
        if st.button("🔄 Ré-indexer les normes", use_container_width=True):
            kb.reset_collection()
            total = kb.seed_from_json()
            st.success(f"{total} contrôles ré-indexés dans ChromaDB.")

    # ---------------- HERO BANNER ----------------
    st.markdown(
        """
        <div class="hero-banner">
            <h1>🛡️ SecurAudit AI — Audit de Conformité Cybersécurité &amp; Protection des Données</h1>
            <p>Orchestration Multi-Agents LangGraph • RAG Normatif International (ISO 27001, RGPD, NIST CSF 2.0) • Validation Humaine (HITL) • Exports Excel &amp; PDF</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    _render_pipeline_stepper(st.session_state["workflow_stage"])

    # ---------------- DOCUMENT UPLOAD SECTION ----------------
    upload_col, action_col = st.columns([2.2, 1.0], gap="large")

    with upload_col:
        uploaded_file = st.file_uploader(
            "Importez un document interne d'entreprise (PSSI, Politique de Confidentialité, Charte IT — format PDF)",
            type=["pdf"],
            help="Le texte est extrait page par page via PyMuPDF avec conservation exacte des numéros de page.",
        )
        if uploaded_file is not None:
            file_bytes = uploaded_file.getvalue()
            if (
                st.session_state["active_pdf_name"] != uploaded_file.name
                or st.session_state["active_pdf_bytes"] != file_bytes
            ):
                try:
                    parsed = extract_pdf_pages_from_bytes(
                        file_bytes, document_name=uploaded_file.name
                    )
                    st.session_state["active_pdf_bytes"] = file_bytes
                    st.session_state["active_pdf_name"] = uploaded_file.name
                    st.session_state["parsed_pdf"] = parsed
                    _reset_audit_state()
                except Exception as exc:
                    st.error(f"Impossible de lire le PDF : {exc}")

    with action_col:
        st.markdown("#### Document actif")
        parsed_pdf = st.session_state.get("parsed_pdf")
        if parsed_pdf is not None:
            st.info(
                f"**{parsed_pdf.document_name}**\n\n"
                f"Pages extraites : **{parsed_pdf.total_pages}** | "
                f"Norme : **{target_standard}**"
            )
            launch_disabled = not bool(effective_api_key)
            if st.button(
                "🚀 Lancer l'Audit Multi-Agents",
                type="primary",
                use_container_width=True,
                disabled=launch_disabled,
            ):
                with st.spinner(
                    f"Exécution des agents Extractor & ComplianceAuditor sur {target_standard}..."
                ):
                    try:
                        thread_id, state_vals, paused = run_audit_workflow(
                            graph=st.session_state["audit_graph"],
                            document_name=parsed_pdf.document_name,
                            target_standard=target_standard,
                            raw_pages=parsed_pdf.to_raw_pages(),
                            llm_provider=llm_provider,
                            api_key=effective_api_key,
                        )
                        st.session_state["thread_id"] = thread_id
                        st.session_state["graph_state"] = state_vals
                        if paused:
                            st.session_state["workflow_stage"] = "paused_hitl"
                            st.session_state["final_report"] = None
                        else:
                            st.session_state["workflow_stage"] = "completed"
                            st.session_state["final_report"] = (
                                SecurityAuditReport.model_validate(
                                    state_vals["final_report"]
                                )
                                if state_vals.get("final_report")
                                else None
                            )
                        st.rerun()
                    except Exception as exc:
                        logger.exception("Erreur lors de l'exécution du workflow LangGraph.")
                        st.error(f"Erreur pendant l'audit : {exc}")
        else:
            st.warning(
                "Aucun document chargé. Uploadez un PDF à gauche ou cliquez sur "
                "**Générer / Charger la PSSI de démo** dans la barre latérale."
            )

    # Preview extracted PDF pages
    if st.session_state.get("parsed_pdf") is not None:
        with st.expander("👁️ Aperçu du texte extrait du PDF (page par page)", expanded=False):
            parsed_doc = st.session_state["parsed_pdf"]
            page_tabs = st.tabs([f"Page {p.page_number}" for p in parsed_doc.pages])
            for tab, page_obj in zip(page_tabs, parsed_doc.pages):
                with tab:
                    st.text(page_obj.text)

    # ---------------- HUMAN-IN-THE-LOOP (HITL) INTERACTIVE VALIDATION ----------------
    if st.session_state["workflow_stage"] == "paused_hitl":
        state_vals = st.session_state["graph_state"] or {}
        raw_results = state_vals.get("audit_results") or []
        results = [ControlAuditResult.model_validate(r) for r in raw_results]

        flagged = [
            r for r in results if r.severity == "CRITIQUE" or r.status == "NON_CONFORME"
        ]

        preliminary_score = compute_maturity_score(results)
        st.divider()
        st.error(
            f"⚠️ **Interruption Human-in-the-Loop activée (`interrupt_before=['remediation_node']`)** — "
            f"**{len(flagged)} alerte(s) critique(s) ou non-conformité(s) majeure(s)** détectée(s) sur "
            f"{len(results)} contrôles audités (score préliminaire estimé : **{preliminary_score}/100**). "
            f"En tant que RSSI / DPO, vérifiez, ajustez si besoin les statuts/sévérités et validez pour "
            f"générer le plan de remédiation final."
        )

        # Show quick alerts summary
        alert_cols = st.columns(min(4, max(1, len(flagged))))
        for idx, item in enumerate(flagged[:4]):
            with alert_cols[idx]:
                st.metric(
                    label=f"{item.control_id} (p.{item.page_number or 'N/A'})",
                    value=item.status,
                    delta=f"Sévérité : {item.severity}",
                    delta_color="inverse",
                )

        st.markdown("### 🔍 Revue & Ajustement des Constats Avant Remédiation")
        show_only_flagged = st.checkbox(
            "Afficher uniquement les alertes CRITIQUE / NON_CONFORME",
            value=True,
        )

        with st.form("hitl_validation_form"):
            edited_map: Dict[str, Dict[str, Any]] = {}
            for idx, item in enumerate(results):
                is_flagged = item.severity == "CRITIQUE" or item.status == "NON_CONFORME"
                if show_only_flagged and not is_flagged:
                    continue

                icon = "🚨" if item.severity == "CRITIQUE" else ("❌" if item.status == "NON_CONFORME" else "📋")
                st.markdown(f"#### {icon} {item.control_id} — {item.control_title}")
                st.markdown(
                    f'<div class="evidence-box"><strong>Extrait PDF (Page {item.page_number if item.page_number > 0 else "N/A"}) :</strong> "{html.escape(item.company_evidence)}"</div>',
                    unsafe_allow_html=True,
                )

                c1, c2 = st.columns(2)
                with c1:
                    new_status = st.selectbox(
                        "Statut validé",
                        options=STATUS_CHOICES,
                        index=STATUS_CHOICES.index(item.status),
                        key=f"hitl_status_{idx}_{item.control_id}",
                    )
                with c2:
                    new_severity = st.selectbox(
                        "Sévérité validée",
                        options=SEVERITY_CHOICES,
                        index=SEVERITY_CHOICES.index(item.severity),
                        key=f"hitl_sev_{idx}_{item.control_id}",
                    )

                new_gap = st.text_area(
                    "Analyse d'écart (modifiable)",
                    value=item.gap_analysis,
                    height=78,
                    key=f"hitl_gap_{idx}_{item.control_id}",
                )
                new_rem = st.text_area(
                    "Clause corrective recommandée (modifiable)",
                    value=item.remediation_suggestion,
                    height=78,
                    key=f"hitl_rem_{idx}_{item.control_id}",
                )
                st.markdown("---")

                edited_map[item.control_id] = {
                    "status": new_status,
                    "severity": new_severity,
                    "gap_analysis": new_gap,
                    "remediation_suggestion": new_rem,
                }

            human_feedback = st.text_area(
                "Commentaire global de validation RSSI / DPO (intégré dans la synthèse exécutive)",
                placeholder="Ex: Prioriser la migration MD5 -> Argon2id et le déploiement MFA dès le Q1, puis contractualiser les DPA fournisseurs.",
                height=90,
            )

            submitted = st.form_submit_button(
                "✅ Valider et Générer le Plan de Remédiation",
                type="primary",
                use_container_width=True,
            )

        if submitted:
            updated_results: List[Dict[str, Any]] = []
            for item in results:
                edits = edited_map.get(item.control_id)
                if edits:
                    updated_item = item.model_copy(update=edits)
                else:
                    updated_item = item
                updated_results.append(updated_item.model_dump())

            with st.spinner("Reprise du graphe LangGraph — Agent Remediation en cours..."):
                try:
                    final_state = resume_after_human_review(
                        graph=st.session_state["audit_graph"],
                        thread_id=st.session_state["thread_id"],
                        updated_audit_results=updated_results,
                        human_feedback=human_feedback,
                    )
                    st.session_state["graph_state"] = final_state
                    st.session_state["final_report"] = SecurityAuditReport.model_validate(
                        final_state["final_report"]
                    )
                    st.session_state["workflow_stage"] = "completed"
                    st.rerun()
                except Exception as exc:
                    logger.exception("Erreur lors de la reprise HITL.")
                    st.error(f"Impossible de reprendre le workflow : {exc}")

    # ---------------- FINAL EXECUTIVE DASHBOARD ----------------
    if (
        st.session_state["workflow_stage"] == "completed"
        and st.session_state.get("final_report") is not None
    ):
        report: SecurityAuditReport = st.session_state["final_report"]
        results = report.audit_results

        conforme_n = sum(1 for r in results if r.status == "CONFORME")
        partiel_n = sum(1 for r in results if r.status == "PARTIEL")
        nc_n = sum(1 for r in results if r.status == "NON_CONFORME")
        absent_n = sum(1 for r in results if r.status == "ABSENT")
        crit_n = sum(
            1 for r in results if r.severity == "CRITIQUE" and r.status != "CONFORME"
        )

        st.divider()
        st.markdown("## 📊 Tableau de Bord d'Audit & Plan de Remédiation")

        # Top KPIs + Gauge
        gauge_col, kpi_col = st.columns([1.15, 2.35], gap="large")
        with gauge_col:
            _render_risk_gauge_svg(report.maturity_score)

        with kpi_col:
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Score de Maturité", f"{report.maturity_score}%")
            m2.metric("Contrôles Conformes", f"{conforme_n} / {len(results)}")
            m3.metric("Partiels / Absents", f"{partiel_n} / {absent_n}")
            m4.metric(
                "Failles Critiques",
                f"{crit_n}",
                delta=f"{nc_n} non-conforme(s)",
                delta_color="inverse" if crit_n > 0 or nc_n > 0 else "normal",
            )

            # Export Buttons
            st.markdown("#### 📥 Exporter le Rapport Complet")
            excel_bytes = generate_excel_report(report)
            pdf_bytes = generate_pdf_report(report)
            safe_stem = Path(report.document_name).stem.replace(" ", "_")

            exp1, exp2 = st.columns(2)
            with exp1:
                st.download_button(
                    label="📊 Télécharger Rapport Excel (.xlsx)",
                    data=excel_bytes,
                    file_name=f"SecurAudit_{report.target_standard}_{safe_stem}.xlsx",
                    mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    use_container_width=True,
                )
            with exp2:
                st.download_button(
                    label="📑 Télécharger Rapport PDF (.pdf)",
                    data=pdf_bytes,
                    file_name=f"SecurAudit_{report.target_standard}_{safe_stem}.pdf",
                    mime="application/pdf",
                    use_container_width=True,
                )

        # Executive Summary Card
        st.markdown("### 📝 Synthèse Exécutive")
        st.markdown(
            f'<div class="summary-box">{html.escape(report.executive_summary)}</div>',
            unsafe_allow_html=True,
        )

        # Distribution Chart
        st.markdown("### 📈 Répartition par Statut de Conformité")
        chart_df = pd.DataFrame(
            {
                "Statut": ["CONFORME", "PARTIEL", "NON_CONFORME", "ABSENT"],
                "Nombre de contrôles": [conforme_n, partiel_n, nc_n, absent_n],
            }
        ).set_index("Statut")
        st.bar_chart(chart_df, height=220)

        # Filterable Interactive Results Table
        st.markdown("### 🔎 Matrice Détaillée des Contrôles Audités")
        f1, f2, f3 = st.columns([1.2, 1.2, 1.6])
        with f1:
            selected_statuses = st.multiselect(
                "Filtrer par statut",
                options=STATUS_CHOICES,
                default=STATUS_CHOICES,
            )
        with f2:
            selected_severities = st.multiselect(
                "Filtrer par sévérité",
                options=SEVERITY_CHOICES,
                default=SEVERITY_CHOICES,
            )
        with f3:
            search_term = st.text_input(
                "Rechercher un contrôle, mot-clé ou extrait",
                placeholder="Ex: MD5, MFA, NIST, DPA, 72h, A.8.24...",
            ).strip().lower()

        filtered_results = [
            r
            for r in results
            if r.status in selected_statuses
            and r.severity in selected_severities
            and (
                not search_term
                or search_term in r.control_id.lower()
                or search_term in r.control_title.lower()
                or search_term in r.company_evidence.lower()
                or search_term in r.gap_analysis.lower()
                or search_term in r.remediation_suggestion.lower()
            )
        ]

        table_df = pd.DataFrame(
            [
                {
                    "ID Contrôle": r.control_id,
                    "Intitulé": r.control_title,
                    "Statut": r.status,
                    "Sévérité": r.severity,
                    "Page": r.page_number if r.page_number > 0 else "N/A",
                    "Extrait Document": (
                        r.company_evidence[:120] + "..."
                        if len(r.company_evidence) > 120
                        else r.company_evidence
                    ),
                }
                for r in filtered_results
            ]
        )
        st.dataframe(table_df, use_container_width=True, hide_index=True)

        # Expandable Control Details with Citations & Ready-to-Insert Clauses
        st.markdown(f"### 📋 Fiches Détaillées & Clauses Correctives ({len(filtered_results)} affiché(s))")
        for r in filtered_results:
            status_icon = {
                "CONFORME": "✅",
                "PARTIEL": "🟡",
                "NON_CONFORME": "🔴",
                "ABSENT": "⚪",
            }.get(r.status, "📌")
            page_txt = f"Page {r.page_number}" if r.page_number > 0 else "Absent"

            with st.expander(
                f"{status_icon} {r.control_id} — {r.control_title} | {r.status} | Sévérité : {r.severity} ({page_txt})",
                expanded=(r.severity == "CRITIQUE" and r.status != "CONFORME"),
            ):
                st.markdown(
                    f'<span class="badge" style="{STATUS_BADGE_CSS[r.status]}">{r.status}</span>'
                    f'<span class="badge" style="{SEVERITY_BADGE_CSS[r.severity]}">Sévérité : {r.severity}</span>'
                    f'<span class="badge" style="background:#E2E8F0;color:#1E293B;">Référence PDF : {page_txt}</span>',
                    unsafe_allow_html=True,
                )
                st.markdown("**Extrait constaté dans le document :**")
                st.markdown(
                    f'<div class="evidence-box">"{html.escape(r.company_evidence)}"</div>',
                    unsafe_allow_html=True,
                )
                st.markdown("**Analyse d'écart (Gap Analysis) :**")
                st.write(r.gap_analysis)
                st.markdown("**Clause corrective prête à être intégrée :**")
                st.markdown(
                    f'<div class="remediation-box">{html.escape(r.remediation_suggestion)}</div>',
                    unsafe_allow_html=True,
                )

        # Execution Logs & Observability
        graph_state = st.session_state.get("graph_state") or {}
        exec_logs = graph_state.get("execution_logs") or []
        if exec_logs:
            with st.expander("🧾 Journal d'exécution & Observabilité Multi-Agents", expanded=False):
                st.code("\n".join(exec_logs), language="text")


if __name__ == "__main__":
    main()
