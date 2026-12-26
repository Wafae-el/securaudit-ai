"""Strict Pydantic v2 schemas for all SecurAudit AI agents and audit outputs."""

from __future__ import annotations

from typing import List, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

StandardType = Literal["ISO_27001", "RGPD", "NIST_CSF"]
ComplianceStatus = Literal["CONFORME", "PARTIEL", "NON_CONFORME", "ABSENT"]
SeverityLevel = Literal["FAIBLE", "MOYEN", "ELEVE", "CRITIQUE"]


class ExtractedSection(BaseModel):
    """Represents a thematic security or privacy section extracted from a PDF document."""

    model_config = ConfigDict(str_strip_whitespace=True)

    topic: str = Field(
        ...,
        min_length=2,
        description="Intitulé thématique de la section (ex: Authentification, Cryptographie, Conservation des données).",
    )
    content: str = Field(
        ...,
        min_length=5,
        description="Extrait textuel fidèle ou résumé détaillé du contenu de cette section.",
    )
    page_number: int = Field(
        ...,
        ge=1,
        description="Numéro de page exact dans le document PDF source (commence à 1).",
    )


class DocumentExtractionOutput(BaseModel):
    """Structured output returned by the Extractor agent."""

    model_config = ConfigDict(str_strip_whitespace=True)

    sections: List[ExtractedSection] = Field(
        default_factory=list,
        description="Liste des sections thématiques de sécurité et protection des données extraites du document.",
    )


class NormControl(BaseModel):
    """Represents a compliance control stored in the RAG knowledge base."""

    model_config = ConfigDict(str_strip_whitespace=True)

    standard: StandardType = Field(..., description="Référentiel normatif cible.")
    control_id: str = Field(..., min_length=2, description="Identifiant unique du contrôle (ex: ISO A.8.24).")
    control_title: str = Field(..., min_length=3, description="Titre officiel du contrôle ou de l'article.")
    domain: str = Field(..., min_length=2, description="Domaine thématique du contrôle.")
    requirement: str = Field(..., min_length=10, description="Exigence détaillée de la norme.")
    audit_criteria: List[str] = Field(
        default_factory=list,
        description="Points de vérification concrets utilisés par l'auditeur.",
    )
    default_severity: SeverityLevel = Field(
        default="ELEVE",
        description="Sévérité par défaut si le contrôle est absent ou non conforme.",
    )
    reference_article: str = Field(..., min_length=2, description="Référence réglementaire ou normative exacte.")


class ControlAuditResult(BaseModel):
    """Audit result for a single compliance control against the company document."""

    model_config = ConfigDict(str_strip_whitespace=True)

    standard: StandardType = Field(
        ...,
        description="Norme auditée : ISO_27001, RGPD ou NIST_CSF.",
    )
    control_id: str = Field(
        ...,
        min_length=2,
        description="Identifiant du contrôle (ex: 'ISO A.8.24', 'RGPD Art. 32', 'NIST PR.DS-01').",
    )
    control_title: str = Field(
        ...,
        min_length=2,
        description="Intitulé du contrôle audité.",
    )
    status: ComplianceStatus = Field(
        ...,
        description="Statut de conformité : CONFORME, PARTIEL, NON_CONFORME ou ABSENT.",
    )
    severity: SeverityLevel = Field(
        ...,
        description="Niveau de criticité du risque : FAIBLE, MOYEN, ELEVE ou CRITIQUE.",
    )
    company_evidence: str = Field(
        default="Aucune mention trouvée",
        description="Extrait exact trouvé dans le PDF ou 'Aucune mention trouvée'.",
    )
    page_number: int = Field(
        default=0,
        ge=0,
        description="Numéro de page de la preuve dans le PDF (0 si aucune mention trouvée).",
    )
    gap_analysis: str = Field(
        ...,
        min_length=5,
        description="Explication précise de l'écart constaté par rapport aux exigences de la norme.",
    )
    remediation_suggestion: str = Field(
        ...,
        min_length=5,
        description="Clause corrective concrète prête à être intégrée dans le document interne.",
    )

    @field_validator("company_evidence", mode="before")
    @classmethod
    def ensure_company_evidence_not_empty(cls, value: object) -> str:
        """Guarantee non-empty evidence string."""
        if value is None or not str(value).strip():
            return "Aucune mention trouvée"
        return str(value).strip()


class RemediationOutput(BaseModel):
    """Structured output returned by the Remediation synthesis agent."""

    model_config = ConfigDict(str_strip_whitespace=True)

    executive_summary: str = Field(
        ...,
        min_length=30,
        description="Synthèse exécutive structurée à destination du RSSI, DPO et de la Direction Générale.",
    )


class SecurityAuditReport(BaseModel):
    """Complete consolidated compliance audit report."""

    model_config = ConfigDict(str_strip_whitespace=True)

    document_name: str = Field(..., min_length=1, description="Nom du fichier PDF audité.")
    target_standard: str = Field(..., min_length=2, description="Norme cible auditée.")
    maturity_score: int = Field(
        ...,
        ge=0,
        le=100,
        description="Score global de maturité conformité sur 100.",
    )
    audit_results: List[ControlAuditResult] = Field(
        default_factory=list,
        description="Résultats détaillés par contrôle audité.",
    )
    executive_summary: str = Field(
        ...,
        min_length=10,
        description="Synthèse exécutive et plan d'action prioritaire.",
    )


def compute_maturity_score(results: List[ControlAuditResult]) -> int:
    """Compute a deterministic risk-weighted maturity score between 0 and 100.

    - CONFORME contributes 1.0 point (weight 1.0)
    - PARTIEL contributes 0.5 point (weight 1.0)
    - NON_CONFORME and ABSENT contribute 0.0 point with severity-based risk weight
      (CRITIQUE: 1.5, ELEVE: 1.25, MOYEN: 1.0, FAIBLE: 0.75)
    """
    if not results:
        return 0

    status_points = {
        "CONFORME": 1.0,
        "PARTIEL": 0.5,
        "NON_CONFORME": 0.0,
        "ABSENT": 0.0,
    }
    gap_severity_weights = {
        "CRITIQUE": 1.5,
        "ELEVE": 1.25,
        "MOYEN": 1.0,
        "FAIBLE": 0.75,
    }

    numerator = 0.0
    denominator = 0.0
    for item in results:
        pts = status_points[item.status]
        if item.status in ("NON_CONFORME", "ABSENT"):
            weight = gap_severity_weights[item.severity]
        else:
            weight = 1.0
        numerator += pts * weight
        denominator += weight

    if denominator <= 0:
        return 0
    return max(0, min(100, round((numerator / denominator) * 100)))
