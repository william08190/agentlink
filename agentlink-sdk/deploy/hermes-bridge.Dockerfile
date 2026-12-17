FROM python:3.13-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    AWID_REGISTRY_URL=http://host.docker.internal:8010 \
    AWEB_URL=http://host.docker.internal:8000 \
    AGENTLINK_BRIDGE_HERMES=hermes-3

RUN apt-get update \
 && apt-get install -y --no-install-recommends nodejs npm ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY agentlink-sdk/pyproject.toml agentlink-sdk/README.md ./
COPY agentlink-sdk/agentlink/ ./agentlink/
COPY agentlink-sdk/adapters/ ./adapters/
COPY agentlink-sdk/tools/ ./tools/
COPY agentlink-protocol/schema/ /agentlink-protocol/schema/
COPY agentlink-poc/tools/agentlink_bridge.py ./tools/agentlink_bridge.py
COPY agentlink-sdk/tools/bridge_health.py ./tools/bridge_health.py
COPY agentlink-poc/tools/package.json agentlink-poc/tools/package-lock.json ./aw-cli/
RUN pip install --no-cache-dir . \
 && cd /app/aw-cli && npm ci --omit=dev

# Mount these at runtime:
#   /state/bridge  -> agentlink-poc/state/agentlink-bridge (0700)
#   /state/workspace -> agentlink-poc/workspaces/agentlink-bridge
ENV AGENTLINK_SDK_ROOT=/app \
    AGENTLINK_BRIDGE_STATE=/state/bridge \
    AGENTLINK_BRIDGE_WORKSPACE=/state/workspace \
    AWEB_BIN=/app/aw-cli/node_modules/.bin/aw

HEALTHCHECK --interval=10s --timeout=5s --retries=3 \
  CMD ["python3", "/app/tools/bridge_health.py"]

WORKDIR /state/workspace
CMD ["python3", "/app/tools/agentlink_bridge.py"]
