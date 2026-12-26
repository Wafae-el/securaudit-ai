"""Unit and integration tests for SecurAudit AI (Pydantic v2, RAG, PDF, Exports, LangGraph HITL)."""

from __future__ import annotations

import hashlib
import io
import math
import sys
from pathlib import Path
from typing import Any, List
from unittest.mock import patch

import pymupdf as fitz
import openpyxl
import pytest
from chromadb.api.types import Documents, EmbeddingFunction, Embeddings
from pydantic import ValidationError

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.graph.workflow import (  # noqa: E402
    build_audit_workflow,
    is_workflow_interrupted,
    resume_after_human_review,
    run_audit_workflow,
)
from app.rag.knowledge_base import ComplianceKnowledgeBase  # noqa: E402
from app.rag.seed_norms import DEFAULT_NORMS_PATH, load_norms_from_json  # noqa: E402
from app.schemas.audit_schemas import (  # noqa: E402
    ControlAuditResult,
    DocumentExtractionOutput,
    ExtractedSection,
    RemediationOutput,
    SecurityAuditReport,
    compute_maturity_score,
)
from app.services.export_service import (  # noqa: E402
    generate_excel_report,
    generate_pdf_report,
)
from app.services.pdf_parser import (  # noqa: E402
    extract_pdf_pages,
    extract_pdf_pages_from_bytes,
)
from data.sample_docs.sample_pssi_flawed import generate_sample_pssi_pdf  # noqa: E402


class _DeterministicBagOfWordsEmbedding(EmbeddingFunction):
    """Fast local deterministic embedding function for isolated offline RAG unit tests."""

    DIM = 256

    def __init__(self) -> None:
        super().__init__()

    @staticmethod
    def name() -> str:
        return "deterministic_bow_test"

    def __call__(self, input: Documents) -> Embeddings:
        vectors: List[List[float]] = []
        for text in input:
            vec = [0.0] * self.DIM
            tokens = [
                tok.strip(".,;:!?()[]\"'").lower()
                for tok in str(text).split()
                if len(tok.strip(".,;:!?()[]\"'")) >= 2
            ]
            for token in tokens:
                digest = int(hashlib.md5(token.encode("utf-8")).hexdigest(), 16)
                vec[digest % self.DIM] += 1.0
            norm = math.sqrt(sum(v * v for v in vec)) or 1.0
            vectors.append([v / norm for v in vec])
        return vectors


# ---------------------------------------------------------------------------
# 1. PYDANTIC V2 SCHEMAS TESTS
# ---------------------------------------------------------------------------


def test_extracted_section_valid_and_invalid() -> None:
    sec = ExtractedSection(
        topic="Cryptographie",
        content="Les mots de passe sont stockés en MD5 sans sel.",
        page_number=2,
    )
    assert sec.page_number == 2
    assert sec.topic == "Cryptographie"

    with pytest.raises(ValidationError):
        ExtractedSection(topic="Test", content="Contenu valide", page_number=0)


def test_control_audit_result_validation_and_defaults() -> None:
    res = ControlAuditResult(
        standard="ISO_27001",
        control_id="ISO A.8.24",
        control_title="Utilisation de la cryptographie",
        status="NON_CONFORME",
        severity="CRITIQUE",
        company_evidence="",
        page_number=2,
        gap_analysis="Stockage MD5 obsolète non conforme à l'état de l'art.",
        remediation_suggestion="Migrer immédiatement vers Argon2id ou bcrypt avec sel unique.",
    )
    assert res.company_evidence == "Aucune mention trouvée"

    with pytest.raises(ValidationError):
        ControlAuditResult(
            standard="SOC2",  # type: ignore[arg-type]
            control_id="SOC2-1",
            control_title="Test",
            status="NON_CONFORME",
            severity="CRITIQUE",
            company_evidence="N/A",
            page_number=0,
            gap_analysis="Gap valide",
            remediation_suggestion="Remédiation valide",
        )

    with pytest.raises(ValidationError):
        ControlAuditResult(
            standard="RGPD",
            control_id="RGPD Art. 32",
            control_title="Sécurité du traitement",
            status="INVALID_STATUS",  # type: ignore[arg-type]
            severity="CRITIQUE",
            company_evidence="N/A",
            page_number=0,
            gap_analysis="Gap valide",
            remediation_suggestion="Remédiation valide",
        )


def test_security_audit_report_and_maturity_score() -> None:
    c_ok = ControlAuditResult(
        standard="ISO_27001",
        control_id="ISO A.5.1",
        control_title="Politiques de sécurité",
        status="CONFORME",
        severity="FAIBLE",
        company_evidence="Validée par la Direction Générale.",
        page_number=1,
        gap_analysis="Aucun écart majeur identifié.",
        remediation_suggestion="Maintenir la revue annuelle.",
    )
    c_crit = ControlAuditResult(
        standard="ISO_27001",
        control_id="ISO A.8.24",
        control_title="Cryptographie",
        status="NON_CONFORME",
        severity="CRITIQUE",
        company_evidence="Stockage MD5 sans sel.",
        page_number=2,
        gap_analysis="Algorithme MD5 compromis.",
        remediation_suggestion="Adopter Argon2id et AES-256.",
    )

    assert compute_maturity_score([c_ok]) == 100
    assert compute_maturity_score([c_crit]) == 0
    mixed_score = compute_maturity_score([c_ok, c_crit])
    assert 0 < mixed_score < 50  # Critical non-conformity weights heavily

    report = SecurityAuditReport(
        document_name="sample_pssi_flawed.pdf",
        target_standard="ISO_27001",
        maturity_score=mixed_score,
        audit_results=[c_ok, c_crit],
        executive_summary="Synthèse exécutive de test couvrant les risques majeurs identifiés.",
    )
    assert report.maturity_score == mixed_score

    with pytest.raises(ValidationError):
        SecurityAuditReport(
            document_name="test.pdf",
            target_standard="ISO_27001",
            maturity_score=105,
            audit_results=[],
            executive_summary="Score hors bornes.",
        )


# ---------------------------------------------------------------------------
# 2. NORMS JSON & CHROMADB RAG TESTS
# ---------------------------------------------------------------------------


def test_norms_json_contains_all_required_standards() -> None:
    controls = load_norms_from_json(DEFAULT_NORMS_PATH)
    assert len(controls) >= 25

    iso = [c for c in controls if c.standard == "ISO_27001"]
    rgpd = [c for c in controls if c.standard == "RGPD"]
    nist = [c for c in controls if c.standard == "NIST_CSF"]

    assert len(iso) >= 10
    assert len(rgpd) >= 10
    assert len(nist) >= 5


def test_rag_knowledge_base_auto_seed_and_semantic_search(tmp_path: Path) -> None:
    chroma_dir = tmp_path / "chroma_test_db"
    kb = ComplianceKnowledgeBase(
        persist_dir=chroma_dir,
        embedding_function=_DeterministicBagOfWordsEmbedding(),
        auto_seed=True,
    )

    assert kb.count() >= 25
    summary = kb.get_standards_summary()
    assert summary["ISO_27001"] >= 10
    assert summary["RGPD"] >= 10
    assert summary["NIST_CSF"] >= 5

    # Verify standard filtering
    iso_controls = kb.get_controls_by_standard("ISO_27001")
    assert all(c.standard == "ISO_27001" for c in iso_controls)

    # Verify semantic search hits expected norms
    crypto_hits = kb.search_controls(
        query="cryptographie chiffrement MD5 algorithmes clés AES-256",
        standard="ISO_27001",
        top_k=3,
    )
    assert len(crypto_hits) >= 1
    top_crypto_ids = [hit["control"].control_id for hit in crypto_hits]
    assert "ISO A.8.24" in top_crypto_ids or "ISO A.5.17" in top_crypto_ids

    breach_hits = kb.search_controls(
        query="notification violation données personnelles 72 heures CNIL",
        standard="RGPD",
        top_k=3,
    )
    assert any(hit["control"].control_id == "RGPD Art. 33/34" for hit in breach_hits)

    nist_hits = kb.search_controls(
        query="chaîne approvisionnement fournisseurs cloud DPA risques tiers",
        standard="NIST_CSF",
        top_k=3,
    )
    assert any(hit["control"].control_id == "NIST GV.SC-01" for hit in nist_hits)


# ---------------------------------------------------------------------------
# 3. PDF PARSER & SAMPLE FLAWED PSSI TESTS
# ---------------------------------------------------------------------------


def test_sample_pssi_generation_and_pdf_parser(tmp_path: Path) -> None:
    pdf_path = generate_sample_pssi_pdf(tmp_path / "test_pssi.pdf")
    assert pdf_path.exists()

    parsed_disk = extract_pdf_pages(pdf_path)
    assert parsed_disk.total_pages == 4
    full_text = parsed_disk.format_with_page_markers()

    # Confirm the 5 deliberate international flaws exist in extracted text with page numbers
    assert "MD5" in full_text
    assert "MFA" in full_text
    assert "72 heures" in full_text
    assert "20 ans" in full_text
    assert "DPA" in full_text
    assert "Maroc" not in full_text
    assert "CNDP" not in full_text

    parsed_mem = extract_pdf_pages_from_bytes(pdf_path.read_bytes(), document_name="mem.pdf")
    assert parsed_mem.total_pages == parsed_disk.total_pages
    assert parsed_mem.pages[1].page_number == 2
    assert "MD5" in parsed_mem.pages[1].text


# ---------------------------------------------------------------------------
# 4. EXCEL & PDF EXPORT TESTS
# ---------------------------------------------------------------------------


def test_excel_and_pdf_export_services() -> None:
    report = SecurityAuditReport(
        document_name="sample_pssi_flawed.pdf",
        target_standard="RGPD",
        maturity_score=35,
        audit_results=[
            ControlAuditResult(
                standard="RGPD",
                control_id="RGPD Art. 32",
                control_title="Sécurité du traitement",
                status="NON_CONFORME",
                severity="CRITIQUE",
                company_evidence="Les mots de passe sont stockés en MD5 sans sel et la MFA n'est pas déployée.",
                page_number=2,
                gap_analysis="Non-respect de l'état de l'art cryptographique et authentification faible.",
                remediation_suggestion="Déployer la MFA généralisée et migrer vers Argon2id + TLS 1.3.",
            ),
            ControlAuditResult(
                standard="RGPD",
                control_id="RGPD Art. 5",
                control_title="Limitation de la conservation",
                status="NON_CONFORME",
                severity="CRITIQUE",
                company_evidence="Conservation forfaitaire de 20 ans après clôture du compte client.",
                page_number=4,
                gap_analysis="Durée de conservation manifestement excessive et disproportionnée.",
                remediation_suggestion="Définir une matrice des durées légales (3 à 5 ans max) avec purge automatique.",
            ),
        ],
        executive_summary="Posture critique (35/100). Actions immédiates requises sur Art. 32 et Art. 5.",
    )

    # Validate Excel multi-tab structure
    xlsx_bytes = generate_excel_report(report)
    wb = openpyxl.load_workbook(io.BytesIO(xlsx_bytes))
    assert wb.sheetnames == [
        "Synthèse Exécutive",
        "Détail Audit & Écarts",
        "Plan de Remédiation",
    ]
    ws_detail = wb["Détail Audit & Écarts"]
    assert ws_detail.max_row == 3  # Header + 2 audit results

    # Validate PDF structure & readability via PyMuPDF
    pdf_bytes = generate_pdf_report(report)
    assert pdf_bytes.startswith(b"%PDF-")
    with fitz.open(stream=pdf_bytes, filetype="pdf") as doc:
        assert len(doc) >= 2
        extracted = "\n".join(doc[i].get_text("text") for i in range(len(doc)))
        assert "SECURAUDIT AI" in extracted
        assert "RGPD Art. 32" in extracted


# ---------------------------------------------------------------------------
# 5. LANGGRAPH WORKFLOW & HUMAN-IN-THE-LOOP (HITL) INTEGRATION TEST
# ---------------------------------------------------------------------------


def test_langgraph_hitl_pause_and_resume(tmp_path: Path) -> None:
    chroma_dir = tmp_path / "chroma_hitl"
    kb = ComplianceKnowledgeBase(
        persist_dir=chroma_dir,
        embedding_function=_DeterministicBagOfWordsEmbedding(),
        auto_seed=True,
    )

    def fake_invoke_structured(schema_cls: Any, **kwargs: Any) -> Any:
        if schema_cls is DocumentExtractionOutput:
            return DocumentExtractionOutput(
                sections=[
                    ExtractedSection(
                        topic="Cryptographie & Authentification",
                        content="Stockage des mots de passe en MD5 sans sel, pas de MFA.",
                        page_number=2,
                    ),
                    ExtractedSection(
                        topic="Conservation & Sous-traitants",
                        content="Conservation 20 ans et transfert cloud sans DPA.",
                        page_number=4,
                    ),
                ]
            )
        if schema_cls is ControlAuditResult:
            return ControlAuditResult(
                standard="NIST_CSF",
                control_id="NIST PR.DS-01",
                control_title="Sécurité des données au repos et en transit",
                status="NON_CONFORME",
                severity="CRITIQUE",
                company_evidence="Stockage MD5 sans sel et absence de MFA.",
                page_number=2,
                gap_analysis="Mesures techniques insuffisantes face aux exigences NIST CSF 2.0.",
                remediation_suggestion="Imposer MFA et Argon2id dans la PSSI.",
            )
        if schema_cls is RemediationOutput:
            return RemediationOutput(
                executive_summary="Synthèse validée après revue humaine RSSI/DPO avec plan d'action prioritaire."
            )
        raise AssertionError(f"Schéma inattendu : {schema_cls}")

    graph = build_audit_workflow()
    raw_pages = [
        {"page_number": 2, "text": "Mots de passe MD5 sans sel et pas de MFA."},
        {"page_number": 4, "text": "Conservation 20 ans et sous-traitants sans DPA."},
    ]

    with (
        patch("app.graph.nodes._resolve_llm_candidates", return_value=[("mock", object())]),
        patch("app.graph.nodes._invoke_structured", side_effect=fake_invoke_structured),
        patch("app.graph.nodes.ComplianceKnowledgeBase", return_value=kb),
    ):
        thread_id, state_vals, paused = run_audit_workflow(
            graph=graph,
            document_name="sample_pssi_flawed.pdf",
            target_standard="NIST_CSF",
            raw_pages=raw_pages,
            chroma_persist_dir=str(chroma_dir),
        )

        # Must pause before remediation_node because CRITIQUE / NON_CONFORME was found
        assert paused is True
        assert is_workflow_interrupted(graph, thread_id) is True
        assert state_vals.get("final_report") is None
        assert len(state_vals["audit_results"]) >= 5

        # Human auditor overrides first control to CONFORME and approves
        modified = list(state_vals["audit_results"])
        modified[0] = {**modified[0], "status": "CONFORME", "severity": "FAIBLE"}

        final_state = resume_after_human_review(
            graph=graph,
            thread_id=thread_id,
            updated_audit_results=modified,
            human_feedback="Override validé par le DPO pour le premier contrôle.",
        )

        assert is_workflow_interrupted(graph, thread_id) is False
        assert final_state["current_step"] == "completed"
        assert final_state["human_approved"] is True
        report = SecurityAuditReport.model_validate(final_state["final_report"])
        assert report.maturity_score > 0
        assert report.audit_results[0].status == "CONFORME"


def test_langgraph_completes_without_pause_when_fully_compliant(tmp_path: Path) -> None:
    chroma_dir = tmp_path / "chroma_compliant"
    kb = ComplianceKnowledgeBase(
        persist_dir=chroma_dir,
        embedding_function=_DeterministicBagOfWordsEmbedding(),
        auto_seed=True,
    )

    def fake_compliant_invoke(schema_cls: Any, **kwargs: Any) -> Any:
        if schema_cls is DocumentExtractionOutput:
            return DocumentExtractionOutput(
                sections=[
                    ExtractedSection(
                        topic="Conformité complète NIST CSF 2.0",
                        content="Gouvernance tiers DPA, MFA et Argon2id en place, durées limitées.",
                        page_number=1,
                    )
                ]
            )
        if schema_cls is ControlAuditResult:
            return ControlAuditResult(
                standard="NIST_CSF",
                control_id="NIST PR.DS-01",
                control_title="Sécurité des données au repos et en transit",
                status="CONFORME",
                severity="FAIBLE",
                company_evidence="MFA et Argon2id obligatoires, gouvernance tiers DPA à jour.",
                page_number=1,
                gap_analysis="Aucun écart identifié par rapport aux exigences NIST CSF 2.0.",
                remediation_suggestion="Maintenir les revues annuelles de conformité.",
            )
        if schema_cls is RemediationOutput:
            return RemediationOutput(
                executive_summary="Posture exemplaire (100/100) : l'ensemble des contrôles NIST CSF 2.0 sont conformes."
            )
        raise AssertionError(f"Schéma inattendu : {schema_cls}")

    graph = build_audit_workflow()
    raw_pages = [{"page_number": 1, "text": "Politique entièrement conforme NIST CSF 2.0."}]

    with (
        patch("app.graph.nodes._resolve_llm_candidates", return_value=[("mock", object())]),
        patch("app.graph.nodes._invoke_structured", side_effect=fake_compliant_invoke),
        patch("app.graph.nodes.ComplianceKnowledgeBase", return_value=kb),
    ):
        thread_id, state_vals, paused = run_audit_workflow(
            graph=graph,
            document_name="pssi_exemplaire.pdf",
            target_standard="NIST_CSF",
            raw_pages=raw_pages,
            chroma_persist_dir=str(chroma_dir),
        )

        assert paused is False
        assert is_workflow_interrupted(graph, thread_id) is False
        assert state_vals["current_step"] == "completed"
        report = SecurityAuditReport.model_validate(state_vals["final_report"])
        assert report.maturity_score == 100
