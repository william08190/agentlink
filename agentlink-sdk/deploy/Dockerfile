# Pinned by digest for reproducible builds (python:3.13-slim @ 2026-12-17).
# Refresh deliberately: docker buildx imagetools inspect python:3.13-slim
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    AGENTLINK_HOME=/app

WORKDIR /app

COPY agentlink-sdk/pyproject.toml agentlink-sdk/README.md ./
COPY agentlink-sdk/agentlink/ ./agentlink/
COPY agentlink-sdk/adapters/ ./adapters/
COPY agentlink-sdk/tools/ ./tools/
COPY agentlink-protocol/schema/ /agentlink-protocol/schema/

RUN pip install --no-cache-dir . \
    && mkdir -p /data/console /data/bridge /data/gateway-state

ENV AGENTLINK_WEB_BETA_URL=http://127.0.0.1:8800/beta

EXPOSE 8800 8791

CMD ["python3", "tools/gateway_server.py", "serve", \
     "--host", "0.0.0.0", "--port", "8800", \
     "--db", "/data/gateway.db", "--state-dir", "/data/gateway-state"]
