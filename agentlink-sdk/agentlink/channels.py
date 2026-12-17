"""Channel membership and @mention routing helpers (PRD step 5).

Pure functions only; persistence and authorization live in ``GatewayService``.
"""
from __future__ import annotations

import re
from typing import Optional

# Avoid treating e-mail-like strings (foo@bar) as mentions.
MENTION_RE = re.compile(r"(?<![\w.])@([A-Za-z0-9_.:/\-]+)")


def _short_name(agent_id: str) -> str:
    return str(agent_id).rsplit("/", 1)[-1].lower()


def parse_mentions(text: str, members: list[str], sender: str,
                   explicit: Optional[list] = None) -> tuple[list[str], list[str]]:
    """Resolve @mentions against channel members.

    Returns ``(resolved, unresolved)`` where resolved are full agent ids and
    unresolved are raw tokens that did not match a member. ``@all`` expands to
    every member except the sender. Explicit entries are validated as full ids
    or short names; text mentions accept the same plus ``@all``.
    """
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    if explicit is not None and not isinstance(explicit, list):
        raise ValueError("explicit mentions must be a list")
    member_set = set(members)
    resolved: list[str] = []
    unresolved: list[str] = []

    def add(token: str) -> None:
        token = str(token).strip()
        if not token:
            return
        if token.lower() == "all" or token == "@all":
            for member in members:
                if member != sender and member not in resolved:
                    resolved.append(member)
            return
        if token.startswith("agentlink://"):
            candidate = token
        else:
            candidate = next((m for m in members
                              if _short_name(m) == token.lstrip("@").lower()), None)
        if candidate in member_set:
            if candidate != sender and candidate not in resolved:
                resolved.append(candidate)
        else:
            if token not in unresolved:
                unresolved.append(token)

    for item in (explicit or []):
        add(item)
    for token in MENTION_RE.findall(text):
        add(token)
    return [m for m in resolved if m in member_set and m != sender], unresolved
