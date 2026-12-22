FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml .
RUN pip install --no-cache-dir "mcp==2.4.0" "httpx>=0.28.1" "kubernetes==37.0.3"
COPY mcp_servers ./mcp_servers
# Non-root: an MCP server should never need root.
RUN useradd -m mcp && chown -R mcp /app
USER mcp
