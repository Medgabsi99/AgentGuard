# Multi-stage lightweight production image for AgentGuard services
FROM ghcr.io/astral-sh/uv:0.5.9 AS uv_bin

FROM python:3.12-slim AS builder
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

COPY --from=uv_bin /uv /bin/uv
WORKDIR /app

COPY pyproject.toml uv.lock README.md LICENSE .python-version ./
ARG INSTALL_DISTRIBUTED=false
RUN if [ "$INSTALL_DISTRIBUTED" = "true" ]; then \
        uv sync --frozen --no-dev --no-install-project --extra api --extra observability --extra distributed; \
    else \
        uv sync --frozen --no-dev --no-install-project --extra api --extra observability; \
    fi

COPY agentguard ./agentguard
COPY target_agent ./target_agent
COPY benchmark ./benchmark
COPY attacks ./attacks
COPY dashboard ./dashboard
COPY .streamlit ./.streamlit
COPY reports/*.json ./reports/
COPY docs/assets/*.svg ./docs/assets/
RUN if [ "$INSTALL_DISTRIBUTED" = "true" ]; then \
        uv sync --frozen --no-dev --extra api --extra observability --extra distributed; \
    else \
        uv sync --frozen --no-dev --extra api --extra observability; \
    fi

FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH="/app" \
    PATH="/app/.venv/bin:$PATH" \
    PORT=8000 \
    APP_ENV=production \
    DEMO_MODE=true \
    AGENTGUARD_AUDIT_LOG=/data/audit.jsonl \
    AGENTGUARD_OTEL_LOG=/data/otel_traces.jsonl \
    AGENTGUARD_LOG_DB_PATH=/data/logs.sqlite3

# Create dedicated non-root user and writable data directory
RUN groupadd --gid 10001 agentguard \
    && useradd --uid 10001 --gid agentguard --create-home --shell /usr/sbin/nologin agentguard \
    && mkdir -p /data /app/reports/runs \
    && chown -R agentguard:agentguard /data /app/reports

WORKDIR /app
COPY --from=builder --chown=agentguard:agentguard /app /app

USER agentguard
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import os, urllib.request; port = os.getenv('PORT', '8000'); urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=3)" || exit 1

CMD ["sh", "-c", "uvicorn agentguard.api:get_default_app --factory --host 0.0.0.0 --port ${PORT:-8000}"]
