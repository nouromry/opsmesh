FROM python:3.12-slim
WORKDIR /app
# Socket Mode with slack_sdk's built-in client (standard library only): no aiohttp, no websockets.
RUN pip install --no-cache-dir "slack_bolt==1.30.0" "slack_sdk==3.53.0" "httpx>=0.28.1" "pyjwt[crypto]>=2.10"
# Only the bot: no agent code, no gateway code, no keys but its own (mounted at run time).
COPY approvals_bot ./approvals_bot
RUN useradd -m -u 10001 bot && chown -R bot /app
USER bot
ENV PYTHONUNBUFFERED=1
CMD ["python", "-m", "approvals_bot"]
