"""RAG knowledge base layer powered by ChromaDB and local sentence-transformers."""

from app.rag.knowledge_base import ComplianceKnowledgeBase, get_knowledge_base
from app.rag.seed_norms import DEFAULT_NORMS_PATH, load_norms_from_json, seed_knowledge_base

__all__ = [
    "ComplianceKnowledgeBase",
    "DEFAULT_NORMS_PATH",
    "get_knowledge_base",
    "load_norms_from_json",
    "seed_knowledge_base",
]
