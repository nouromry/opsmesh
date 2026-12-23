"""Agent Card checks. a2a-sdk 1.4.1 signs cards (JWS over the RFC 8785 canonical card); each agent
signs its own with its own key, and the gateway verifies before anyone is routed to it.

A card is accepted only if all of these hold:
- one of its signatures verifies with the registered public key of the agent behind that route
  (kid = agent name, ES256 only, no key URLs followed);
- its name is that agent's name;
- every interface URL is the gateway's own route for that agent;
- every skill is on the registry's allow-list for that agent.
So a rogue agent can't stand in for another (no key), and a real agent can't advertise skills it
was never given (allow-list), even with a valid signature.
"""

from __future__ import annotations

import json

import jwt
from a2a.types import AgentCard
from a2a.utils.signing import SignatureVerificationError, create_signature_verifier
from google.protobuf.json_format import ParseDict, ParseError

from agents.common.auth import ALG
from gateway.registry import SKILLS


class CardRejected(Exception):
    pass


def verify_card(agent: str, raw: bytes, agent_keys: dict[str, bytes], gateway_urls: list[str]) -> AgentCard:
    key = agent_keys.get(agent)
    if key is None:
        raise CardRejected(f"no registered key for {agent}")
    try:
        card = ParseDict(json.loads(raw), AgentCard())
    except (ValueError, ParseError) as e:
        raise CardRejected("the card is not a valid Agent Card") from e

    def key_for(kid: str | None, jku: str | None) -> bytes:
        if jku is not None or kid != agent:
            raise jwt.InvalidKeyError("signature names another key")  # the verifier tries the next signature
        return key

    try:
        create_signature_verifier(key_for, [ALG])(card)
    except SignatureVerificationError as e:
        raise CardRejected(f"the card of {agent} has no valid signature by its own key") from e
    if card.name != agent:
        raise CardRejected(f"the card behind /a2a/{agent} says it is {card.name!r}")
    allowed = {f"{u.rstrip('/')}/a2a/{agent}/" for u in gateway_urls}
    if not card.supported_interfaces or any(i.url not in allowed for i in card.supported_interfaces):
        raise CardRejected(f"the card of {agent} points somewhere other than the gateway")
    extra = {s.id for s in card.skills} - SKILLS.get(agent, frozenset())
    if extra:
        raise CardRejected(f"the card of {agent} advertises skills it is not registered for: {', '.join(sorted(extra))}")
    return card
