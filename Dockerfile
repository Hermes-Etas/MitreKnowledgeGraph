FROM python:3.12-slim

ARG INSTALL_EMBEDDINGS=false

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY pyproject.toml ./
RUN pip install --upgrade pip && \
    pip install "pydantic>=2.7" "pypdf>=5.0" "pyyaml>=6.0" "requests>=2.32" "psycopg[binary]>=3.2" && \
    if [ "$INSTALL_EMBEDDINGS" = "true" ]; then pip install "fastembed>=0.4"; fi

COPY adapters/ ./adapters/
COPY scripts/ ./scripts/
COPY sources/ ./sources/
COPY model/exports/postgres.sql ./model/exports/postgres.sql
COPY sql/ ./sql/

# Default entrypoint runs ETL fetch/normalize + PostgreSQL schema & bulk load
CMD ["sh", "-c", "python -m adapters.pipeline && python scripts/load_postgres.py"]
