# 🛡️ SecurAudit AI

**Système Multi-Agents d'Audit de Conformité Cybersécurité & Protection des Données (ISO 27001:2022, RGPD et NIST CSF 2.0 — Référentiels Internationaux).**

SecurAudit AI permet aux RSSI, DPO et auditeurs d'analyser automatiquement un document interne d'entreprise en PDF (PSSI, Politique de Confidentialité, Charte IT), de le croiser avec une base vectorielle normative locale (**RAG ChromaDB + sentence-transformers**), d'effectuer une **Gap Analysis** avec citations exactes des pages, d'intervenir via une validation **Human-in-the-Loop (LangGraph)** sur les failles critiques, puis d'exporter un rapport d'audit complet en **Excel (.xlsx)** et **PDF (.pdf)**.

---

## 🏗️ Architecture Multi-Agents

```text
PDF Upload (PyMuPDF page par page)
        │
        ▼
┌──────────────────────────────┐
│  1. Extractor Agent          │  -> Découpe sémantique par thème + numéros de page exacts
└──────────────┬───────────────┘
               ▼
┌──────────────────────────────┐     ┌────────────────────────────────────────┐
│  2. ComplianceAuditor Agent  │◄───►│  RAG ChromaDB (sentence-transformers)  │
│     (Structured Output v2)   │     │  31 contrôles ISO 27001 / RGPD / NIST  │
└──────────────┬───────────────┘     └────────────────────────────────────────┘
               ▼
   [ Faille CRITIQUE ou NON_CONFORME ? ]
       ├── OUI ──► ⏸️ PAUSE Human-in-the-Loop (interrupt_before=["remediation_node"])
       │             Validation / Ajustement RSSI & DPO dans Streamlit
       └── NON ──► Passage direct
               ▼
┌──────────────────────────────┐
│  3. Remediation Agent        │  -> Score de maturité (0-100) + Synthèse exécutive
└──────────────┬───────────────┘
               ▼
   Dashboard Streamlit + Exports Excel (.xlsx multi-onglets) & PDF (.pdf)
```

---

## ⚙️ Stack Technique

| Couche | Technologie |
| :--- | :--- |
| **Orchestration Multi-Agents** | `LangGraph` (`StateGraph`, `MemorySaver`, `interrupt_before`) & `LangChain` |
| **LLM & Fallback** | `langchain-groq` (`llama-3.3-70b-versatile`) + fallback auto `langchain-google-genai` (`gemini-2.5-flash`) |
| **RAG & Embeddings Locaux** | `ChromaDB` + `sentence-transformers` (`all-MiniLM-L6-v2` ou `BAAI/bge-m3`) |
| **Validation Structured Output** | `Pydantic v2` |
| **Extraction PDF** | `PyMuPDF` (`fitz`) avec conservation des numéros de pages exacts |
| **Interface Utilisateur** | `Streamlit` (dashboard KPIs, jauge de risque SVG, HITL interactif, filtres) |
| **Exports** | `pandas` + `openpyxl` (Excel 3 onglets) et `fpdf2` (PDF structuré) |
| **Observabilité & Déploiement** | Logs structurés, support optionnel `Langfuse`, `Dockerfile` & `docker-compose.yml` |

---

## 📂 Arborescence du Projet

```text
securaudit-ai/
├── app/
│   ├── __init__.py
│   ├── main.py                  # Interface Streamlit complète
│   ├── graph/
│   │   ├── state.py             # AuditGraphState (TypedDict)
│   │   ├── nodes.py             # Agents Extractor, ComplianceAuditor, Remediation
│   │   └── workflow.py          # StateGraph LangGraph + MemorySaver + HITL
│   ├── rag/
│   │   ├── knowledge_base.py    # ChromaDB + recherche sémantique + auto-seed
│   │   └── seed_norms.py        # Script de peuplement ChromaDB
│   ├── schemas/
│   │   └── audit_schemas.py     # Modèles Pydantic v2 & calcul du score de maturité
│   └── services/
│       ├── pdf_parser.py        # Extraction PDF page par page (PyMuPDF)
│       └── export_service.py    # Génération Excel (.xlsx) & PDF (.pdf)
├── data/
│   ├── norms/
│   │   └── norms_controls.json  # 31 contrôles internationaux ISO 27001, RGPD, NIST CSF 2.0
│   └── sample_docs/
│       ├── sample_pssi_flawed.py   # Générateur de PSSI de démonstration faillible
│       └── sample_pssi_flawed.pdf  # PDF de démonstration généré
├── tests/
│   └── test_pipeline.py         # Tests unitaires Pydantic, RAG, PDF, Exports & HITL
├── .env.example
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
└── README.md
```

---

## 🚀 Démarrage Rapide (Local)

### 1. Installer les dépendances
```bash
cd securaudit-ai
python -m venv .venv
# Windows PowerShell :
.venv\Scripts\Activate.ps1
# Linux / macOS :
# source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Configurer les variables d'environnement
```bash
cp .env.example .env
# Renseignez GROQ_API_KEY (et optionnellement GOOGLE_API_KEY pour le fallback Gemini)
```

### 3. Lancer l'application Streamlit
```bash
streamlit run app/main.py
```
> Au premier démarrage, la base vectorielle `ChromaDB` s'initialise automatiquement depuis `data/norms/norms_controls.json`. Vous pouvez également exécuter `python app/rag/seed_norms.py --reset` pour forcer une ré-indexation manuelle.

---

## 🐳 Déploiement Docker

```bash
cp .env.example .env
# Éditez .env avec vos clés API
docker compose up --build
```
Accédez ensuite à l'interface sur [http://localhost:8501](http://localhost:8501).

---

## 🧪 Tests Unitaires & PSSI de Démonstration

```bash
# Regénérer le PDF de test faillible (MD5, pas de MFA, rétention 20 ans, pas de notification 72h, sous-traitants sans DPA)
python data/sample_docs/sample_pssi_flawed.py

# Exécuter la suite de tests unitaires
python -m pytest tests/test_pipeline.py -v
```
