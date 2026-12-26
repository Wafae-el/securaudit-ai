# ==============================================================================
# SecurAudit AI — Production Dockerfile (Python 3.11-slim + Streamlit)
# ==============================================================================
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    CHROMA_PERSIST_DIR=/app/chroma_db \
    EMBEDDING_MODEL=all-MiniLM-L6-v2

WORKDIR /app

# System dependencies required for PyMuPDF / scientific wheels
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt

COPY . .

# Generate the demo flawed PSSI PDF during image build
RUN python data/sample_docs/sample_pssi_flawed.py

EXPOSE 8501

HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD curl --fail http://localhost:8501/_stcore/health || exit 1

CMD ["streamlit", "run", "app/main.py", "--server.port=8501", "--server.address=0.0.0.0", "--server.headless=true"]
