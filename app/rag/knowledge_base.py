"""ChromaDB vector knowledge base for ISO 27001, RGPD, and NIST CSF 2.0 compliance controls."""

from __future__ import annotations

import json
import logging
import os
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional

import chromadb
from chromadb.api.types import EmbeddingFunction
from chromadb.utils import embedding_functions

from app.rag.seed_norms import (
    DEFAULT_NORMS_PATH,
    PROJECT_ROOT,
    build_control_document_text,
    build_control_metadata,
    load_norms_from_json,
)
from app.schemas.audit_schemas import NormControl

logger = logging.getLogger("securaudit.rag.kb")

DEFAULT_COLLECTION_NAME = "securaudit_compliance_norms"
DEFAULT_EMBEDDING_MODEL = "all-MiniLM-L6-v2"


class ComplianceKnowledgeBase:
    """Manages ChromaDB persistence, auto-seeding, and semantic retrieval of compliance norms."""

    def __init__(
        self,
        persist_dir: Optional[str | Path] = None,
        collection_name: str = DEFAULT_COLLECTION_NAME,
        embedding_model: Optional[str] = None,
        norms_path: Optional[str | Path] = None,
        embedding_function: Optional[EmbeddingFunction] = None,
        auto_seed: bool = True,
    ) -> None:
        self.persist_dir = Path(
            persist_dir or os.getenv("CHROMA_PERSIST_DIR", str(PROJECT_ROOT / "chroma_db"))
        )
        self.persist_dir.mkdir(parents=True, exist_ok=True)
        self.collection_name = collection_name
        self.embedding_model_name = embedding_model or os.getenv(
            "EMBEDDING_MODEL", DEFAULT_EMBEDDING_MODEL
        )
        self.norms_path = Path(norms_path) if norms_path else DEFAULT_NORMS_PATH

        if embedding_function is not None:
            self._embedding_function = embedding_function
        else:
            logger.info(
                "Initialisation des embeddings locaux sentence-transformers (%s)",
                self.embedding_model_name,
            )
            self._embedding_function = (
                embedding_functions.SentenceTransformerEmbeddingFunction(
                    model_name=self.embedding_model_name
                )
            )

        self._client = chromadb.PersistentClient(path=str(self.persist_dir))
        self._collection = self._client.get_or_create_collection(
            name=self.collection_name,
            embedding_function=self._embedding_function,
            metadata={"hnsw:space": "cosine"},
        )

        if auto_seed:
            self.ensure_seeded()

    @property
    def collection(self) -> Any:
        """Expose the underlying ChromaDB collection."""
        return self._collection

    def count(self) -> int:
        """Return total number of controls currently indexed in ChromaDB."""
        return int(self._collection.count())

    def ensure_seeded(self) -> int:
        """Automatically populate ChromaDB from norms_controls.json if the collection is empty."""
        current_count = self.count()
        if current_count == 0:
            logger.info(
                "Collection ChromaDB '%s' vide : initialisation automatique depuis %s",
                self.collection_name,
                self.norms_path,
            )
            return self.seed_from_json(self.norms_path)
        logger.debug(
            "Collection ChromaDB '%s' déjà initialisée (%d contrôles).",
            self.collection_name,
            current_count,
        )
        return current_count

    def reset_collection(self) -> None:
        """Drop and recreate the ChromaDB collection."""
        try:
            self._client.delete_collection(name=self.collection_name)
        except Exception:
            logger.debug("Collection '%s' absente lors du reset.", self.collection_name)
        self._collection = self._client.get_or_create_collection(
            name=self.collection_name,
            embedding_function=self._embedding_function,
            metadata={"hnsw:space": "cosine"},
        )

    def seed_from_json(self, norms_path: Optional[str | Path] = None) -> int:
        """Load controls from JSON and upsert them into ChromaDB."""
        controls = load_norms_from_json(norms_path or self.norms_path)

        ids: List[str] = []
        documents: List[str] = []
        metadatas: List[Dict[str, Any]] = []

        for ctrl in controls:
            doc_id = f"{ctrl.standard}::{ctrl.control_id}"
            ids.append(doc_id)
            documents.append(build_control_document_text(ctrl))
            metadatas.append(build_control_metadata(ctrl))

        self._collection.upsert(
            ids=ids,
            documents=documents,
            metadatas=metadatas,
        )
        total = self.count()
        logger.info("Upsert terminé : %d contrôles présents dans ChromaDB.", total)
        return total

    @staticmethod
    def _metadata_to_norm_control(metadata: Dict[str, Any]) -> NormControl:
        """Reconstruct a validated NormControl model from ChromaDB metadata."""
        raw_criteria = metadata.get("audit_criteria_json", "[]")
        try:
            audit_criteria = json.loads(raw_criteria)
        except (TypeError, json.JSONDecodeError):
            audit_criteria = []

        return NormControl(
            standard=metadata["standard"],
            control_id=metadata["control_id"],
            control_title=metadata["control_title"],
            domain=metadata["domain"],
            requirement=metadata["requirement"],
            audit_criteria=audit_criteria,
            default_severity=metadata.get("default_severity", "ELEVE"),
            reference_article=metadata.get("reference_article", metadata["control_id"]),
        )

    def get_controls_by_standard(self, standard: str) -> List[NormControl]:
        """Retrieve all compliance controls belonging to a specific standard."""
        self.ensure_seeded()
        result = self._collection.get(
            where={"standard": standard},
            include=["metadatas"],
        )
        metadatas = result.get("metadatas") or []
        controls = [self._metadata_to_norm_control(meta) for meta in metadatas]
        controls.sort(key=lambda c: c.control_id)
        return controls

    def search_controls(
        self,
        query: str,
        standard: Optional[str] = None,
        top_k: int = 5,
    ) -> List[Dict[str, Any]]:
        """Perform semantic vector search over indexed compliance controls."""
        self.ensure_seeded()
        if not query or not query.strip():
            return []

        where_filter = {"standard": standard} if standard else None
        available = (
            len(self.get_controls_by_standard(standard))
            if standard
            else self.count()
        )
        if available == 0:
            return []

        n_results = max(1, min(top_k, available))
        query_kwargs: Dict[str, Any] = {
            "query_texts": [query.strip()],
            "n_results": n_results,
            "include": ["metadatas", "documents", "distances"],
        }
        if where_filter:
            query_kwargs["where"] = where_filter

        raw = self._collection.query(**query_kwargs)
        metadatas = (raw.get("metadatas") or [[]])[0]
        documents = (raw.get("documents") or [[]])[0]
        distances = (raw.get("distances") or [[]])[0]

        matches: List[Dict[str, Any]] = []
        for meta, doc, dist in zip(metadatas, documents, distances):
            control = self._metadata_to_norm_control(meta)
            # Cosine distance in ChromaDB is in [0, 2]; convert to similarity score in [0, 1].
            similarity = max(0.0, min(1.0, 1.0 - float(dist)))
            matches.append(
                {
                    "control": control,
                    "document": doc,
                    "distance": float(dist),
                    "similarity": round(similarity, 4),
                }
            )
        return matches

    def get_standards_summary(self) -> Dict[str, int]:
        """Return the number of indexed controls per standard."""
        self.ensure_seeded()
        summary: Dict[str, int] = {}
        for std in ("ISO_27001", "RGPD", "NIST_CSF"):
            summary[std] = len(self.get_controls_by_standard(std))
        return summary


@lru_cache(maxsize=2)
def get_knowledge_base(
    persist_dir: Optional[str] = None,
    embedding_model: Optional[str] = None,
) -> ComplianceKnowledgeBase:
    """Return a cached ComplianceKnowledgeBase instance for reuse across requests."""
    return ComplianceKnowledgeBase(
        persist_dir=persist_dir,
        embedding_model=embedding_model,
        auto_seed=True,
    )
