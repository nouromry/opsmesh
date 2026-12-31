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
RUN useradd -m -u 10001 gateway && chown -R gateway /app && mkdir /data && chown gateway /data   # decision log
USER gateway
ENV PYTHONUNBUFFERED=1
EXPOSE 8300
CMD ["python", "-m", "gateway"]
