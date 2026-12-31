# The read-only dashboard: built here, served by the gateway as static files (no Node in the cluster).
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS dashboard
WORKDIR /build
ENV NEXT_TELEMETRY_DISABLED=1 npm_config_fund=false npm_config_audit=false npm_config_update_notifier=false
COPY dashboard/package.json dashboard/package-lock.json ./
# Exactly the locked versions (integrity-checked); no package may run an install script.
RUN npm ci --ignore-scripts
COPY dashboard/ ./
# The token tests and the export checks fail the build, not just a CI job.
RUN node --test "tests/*.test.ts" && npx next build && node scripts/check-build.mjs out

FROM python:3.12-slim
WORKDIR /app
# Only what the gateway imports: no LiteLLM, no MCP SDK, no Kubernetes client (about 60 MB in memory).
RUN pip install --no-cache-dir "a2a-sdk[http-server]==1.4.1" "pydantic>=2.11" "httpx>=0.28.1" "httpx2==2.18.1" \
        "uvicorn>=0.30" "pyjwt[crypto]>=2.10" "starlette>=0.46" \
        "opentelemetry-api==1.44.0" "opentelemetry-sdk==1.44.0" "opentelemetry-exporter-otlp-proto-http==1.44.0"
# The gateway shares the agents' identity list and credential format (agents/common/auth.py,
# agents/identities.py), and scripts/keys.py runs here as the docker compose key step.
COPY agents/__init__.py ./agents/__init__.py
COPY agents/identities.py ./agents/identities.py
COPY agents/common ./agents/common
COPY gateway ./gateway
COPY scripts/keys.py ./scripts/keys.py
COPY --from=dashboard /build/out ./dashboard
ENV DASHBOARD_DIR=/app/dashboard
RUN useradd -m -u 10001 gateway && chown -R gateway /app && mkdir /data && chown gateway /data   # decision log
USER gateway
ENV PYTHONUNBUFFERED=1
EXPOSE 8300
CMD ["python", "-m", "gateway"]
