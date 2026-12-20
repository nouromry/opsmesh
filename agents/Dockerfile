FROM python:3.12-slim
WORKDIR /app
# Same dependency list as pyproject.toml, installed before the code so rebuilds stay fast.
COPY pyproject.toml .
RUN python -c "import tomllib; print('\n'.join(tomllib.load(open('pyproject.toml','rb'))['project']['dependencies']))" > requirements.txt \
    && pip install --no-cache-dir -r requirements.txt
COPY agents ./agents
# Non-root, and no mcp_servers code: agents reach tools only over the network.
RUN useradd -m agent && chown -R agent /app
USER agent
ENV PYTHONUNBUFFERED=1
