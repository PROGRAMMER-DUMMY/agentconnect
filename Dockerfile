FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /build

RUN pip install --no-cache-dir "uv>=0.5,<1.0"

COPY pyproject.toml uv.lock README.md LICENSE SPEC.md ./
COPY src ./src

RUN uv venv /opt/venv && \
    UV_PROJECT_ENVIRONMENT=/opt/venv uv sync --frozen --no-dev --extra postgres

FROM python:3.12-slim

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AGENTCONNECT_HOST=0.0.0.0 \
    AGENTCONNECT_PORT=8765 \
    AGENTCONNECT_SQLITE_PATH=/data/agentconnect.db

RUN groupadd --gid 10001 appgroup && \
    useradd --uid 10001 --gid appgroup --create-home --shell /bin/bash appuser && \
    mkdir -p /data /app && \
    chown -R appuser:appgroup /data /app

WORKDIR /app
COPY --from=builder --chown=appuser:appgroup /opt/venv /opt/venv
COPY --chown=appuser:appgroup integrations ./integrations

USER appuser
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import os, urllib.request; p = os.environ.get('AGENTCONNECT_PORT', '8765'); urllib.request.urlopen(f'http://127.0.0.1:{p}/readyz', timeout=3)"

CMD ["agentconnect", "serve", "--transport", "http"]
