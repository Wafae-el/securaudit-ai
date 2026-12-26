"""PDF text extraction service using PyMuPDF (fitz) with exact page tracking."""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any, Dict, List

import pymupdf as fitz  # PyMuPDF
from pydantic import BaseModel, Field

logger = logging.getLogger("securaudit.services.pdf_parser")


class PDFPageContent(BaseModel):
    """Extracted text content for a single PDF page."""

    page_number: int = Field(..., ge=1, description="Numéro de page 1-indexé.")
    text: str = Field(..., description="Texte nettoyé extrait de la page.")
    char_count: int = Field(..., ge=0, description="Nombre de caractères sur la page.")


class ParsedPDFDocument(BaseModel):
    """Structured result of parsing a full PDF document page by page."""

    document_name: str
    total_pages: int = Field(..., ge=1)
    pages: List[PDFPageContent] = Field(default_factory=list)

    def to_raw_pages(self) -> List[Dict[str, Any]]:
        """Serialize pages to lightweight dicts suitable for LangGraph state."""
        return [
            {
                "page_number": page.page_number,
                "text": page.text,
            }
            for page in self.pages
        ]

    def format_with_page_markers(self) -> str:
        """Return full text annotated with explicit [PAGE N] headers."""
        blocks = [f"--- [PAGE {p.page_number}] ---\n{p.text}" for p in self.pages]
        return "\n\n".join(blocks)


def _clean_extracted_text(raw_text: str) -> str:
    """Normalize whitespace while preserving logical line breaks and bullets."""
    text = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    # Collapse spaces/tabs within lines while keeping paragraphs intact.
    lines = [re.sub(r"[ \t]+", " ", line).strip() for line in text.split("\n")]
    cleaned = "\n".join(lines)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


def _parse_fitz_document(doc: fitz.Document, document_name: str) -> ParsedPDFDocument:
    """Extract text page by page from an open PyMuPDF document."""
    total_pages = len(doc)
    if total_pages == 0:
        raise ValueError(f"Le document PDF '{document_name}' ne contient aucune page.")

    pages: List[PDFPageContent] = []
    non_empty_pages = 0

    for page_index in range(total_pages):
        page = doc.load_page(page_index)
        raw_text = page.get_text("text")
        cleaned = _clean_extracted_text(raw_text)
        if cleaned:
            non_empty_pages += 1
        pages.append(
            PDFPageContent(
                page_number=page_index + 1,
                text=cleaned,
                char_count=len(cleaned),
            )
        )

    if non_empty_pages == 0:
        raise ValueError(
            f"Aucun texte extractible trouvé dans '{document_name}'. "
            "Le document semble être un PDF scanné (image) nécessitant un prétraitement OCR."
        )

    logger.info(
        "PDF '%s' extrait avec succès : %d pages (%d avec texte).",
        document_name,
        total_pages,
        non_empty_pages,
    )
    return ParsedPDFDocument(
        document_name=document_name,
        total_pages=total_pages,
        pages=pages,
    )


def extract_pdf_pages(pdf_path: str | Path) -> ParsedPDFDocument:
    """Extract text page by page from a PDF file on disk."""
    path = Path(pdf_path)
    if not path.exists():
        raise FileNotFoundError(f"Fichier PDF introuvable : {path}")
    if not path.is_file():
        raise ValueError(f"Le chemin spécifié n'est pas un fichier : {path}")

    with fitz.open(str(path)) as doc:
        return _parse_fitz_document(doc, document_name=path.name)


def extract_pdf_pages_from_bytes(
    pdf_bytes: bytes,
    document_name: str = "document_audit.pdf",
) -> ParsedPDFDocument:
    """Extract text page by page from an in-memory PDF payload (e.g., Streamlit upload)."""
    if not pdf_bytes:
        raise ValueError("Le fichier PDF fourni est vide.")

    with fitz.open(stream=pdf_bytes, filetype="pdf") as doc:
        return _parse_fitz_document(doc, document_name=document_name)
