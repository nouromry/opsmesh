"""approvals-bot: posts pending approvals to Slack and relays who clicked what to the gateway.

It is the identity "approval-relay": it holds its own ES256 key and the Slack tokens, and nothing
else (no human key, no agent key, no allow-list). The gateway decides. Socket Mode: no public URL.
"""
