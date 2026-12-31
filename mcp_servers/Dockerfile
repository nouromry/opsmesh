FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml .
RUN pip install --no-cache-dir "mcp==2.4.0" "httpx>=0.28.1" "kubernetes==37.0.3" \
        "opentelemetry-api==1.44.0" "opentelemetry-sdk==1.44.0" "opentelemetry-exporter-otlp-proto-http==1.44.0"
COPY mcp_servers ./mcp_servers
# Non-root: an MCP server should never need root.
RUN useradd -m mcp && chown -R mcp /app
USER mcp
