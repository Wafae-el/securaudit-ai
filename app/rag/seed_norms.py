"""Seed script to populate ChromaDB with ISO 27001, RGPD, and NIST CSF 2.0 controls."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any, List, Optional

# Ensure project root is importable when running this script directly.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.schemas.audit_schemas import NormControl  # noqa: E402

logger = logging.getLogger("securaudit.rag.seed")

DEFAULT_NORMS_PATH = PROJECT_ROOT / "data" / "norms" / "norms_controls.json"


def load_norms_from_json(json_path: Optional[Path | str] = None) -> List[NormControl]:
    """Load and validate compliance controls from the structured JSON file."""
    path = Path(json_path) if json_path else DEFAULT_NORMS_PATH
    if not path.exists():
        raise FileNotFoundError(f"Fichier de normes introuvable : {path}")

    with path.open("r", encoding="utf-8") as fh:
        raw_items = json.load(fh)

    if not isinstance(raw_items, list) or not raw_items:
        raise ValueError(f"Le fichier de normes {path} est vide ou mal formé.")

    controls = [NormControl.model_validate(item) for item in raw_items]
    logger.info("Chargement validé de %d contrôles depuis %s", len(controls), path)
    return controls


def build_control_document_text(control: NormControl) -> str:
    """Create a rich searchable text representation for vector indexing."""
    criteria_block = "\n".join(f"- {criterion}" for criterion in control.audit_criteria)
    return (
        f"Norme: {control.standard}\n"
        f"Contrôle: {control.control_id} - {control.control_title}\n"
        f"Domaine: {control.domain}\n"
        f"Référence: {control.reference_article}\n"
        f"Exigence: {control.requirement}\n"
        f"Critères d'audit:\n{criteria_block}"
    )


def build_control_metadata(control: NormControl) -> dict[str, Any]:
    """Build ChromaDB-compatible flat metadata (str, int, float, bool only)."""
    return {
        "standard": control.standard,
        "control_id": control.control_id,
        "control_title": control.control_title,
        "domain": control.domain,
        "requirement": control.requirement,
        "audit_criteria_json": json.dumps(control.audit_criteria, ensure_ascii=False),
        "default_severity": control.default_severity,
        "reference_article": control.reference_article,
    }


def seed_knowledge_base(
    persist_dir: Optional[str | Path] = None,
    norms_path: Optional[str | Path] = None,
    embedding_model: Optional[str] = None,
    reset: bool = False,
) -> int:
    """Populate the ChromaDB compliance collection from norms_controls.json."""
    from app.rag.knowledge_base import ComplianceKnowledgeBase

    kb = ComplianceKnowledgeBase(
        persist_dir=persist_dir,
        norms_path=norms_path,
        embedding_model=embedding_model,
        auto_seed=False,
    )
    if reset:
        kb.reset_collection()
    return kb.seed_from_json(norms_path or DEFAULT_NORMS_PATH)


def main() -> None:
    """CLI entry point for seeding ChromaDB."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    )
    parser = argparse.ArgumentParser(
        description="Peuple la base vectorielle ChromaDB avec les contrôles ISO 27001, RGPD et NIST CSF 2.0."
    )
    parser.add_argument(
        "--persist-dir",
        default=os.getenv("CHROMA_PERSIST_DIR", str(PROJECT_ROOT / "chroma_db")),
        help="Répertoire de persistance ChromaDB.",
    )
    parser.add_argument(
        "--norms-path",
        default=str(DEFAULT_NORMS_PATH),
        help="Chemin vers le fichier norms_controls.json.",
    )
    parser.add_argument(
        "--embedding-model",
        default=os.getenv("EMBEDDING_MODEL", "all-MiniLM-L6-v2"),
        help="Modèle sentence-transformers local (ex: all-MiniLM-L6-v2 ou BAAI/bge-m3).",
    )
    parser.add_argument(
        "--reset",
        action="store_true",
        help="Réinitialise la collection avant ré-indexation complète.",
    )
    args = parser.parse_args()

    count = seed_knowledge_base(
        persist_dir=args.persist_dir,
        norms_path=args.norms_path,
        embedding_model=args.embedding_model,
        reset=args.reset,
    )
    logger.info("Base de connaissances ChromaDB prête : %d contrôles indexés.", count)


if __name__ == "__main__":
    main()
