from __future__ import annotations

from dataclasses import dataclass
import secrets
import time


APPROVAL_TOKEN_ERROR = (
    "Approval token is missing, expired, already used, or no longer matches the reviewed action state. "
    "Refresh the preview and approve again."
)


class ApprovalTokenError(ValueError):
    pass


@dataclass
class ApprovalGrant:
    action_id: str
    observed_state_token: str
    expires_at: float


class ApprovalTokenStore:
    def __init__(self, ttl_seconds: int = 600, max_entries: int = 1024) -> None:
        self.ttl_seconds = ttl_seconds
        self.max_entries = max_entries
        self._entries: dict[str, ApprovalGrant] = {}

    def _prune(self, now: float) -> None:
        expired = [token for token, grant in self._entries.items() if grant.expires_at <= now]
        for token in expired:
            self._entries.pop(token, None)
        while len(self._entries) > self.max_entries:
            oldest = next(iter(self._entries))
            self._entries.pop(oldest, None)

    def issue(self, *, action_id: str, observed_state_token: str) -> str:
        now = time.monotonic()
        self._prune(now)
        token = secrets.token_urlsafe(32)
        self._entries[token] = ApprovalGrant(
            action_id=action_id,
            observed_state_token=observed_state_token,
            expires_at=now + self.ttl_seconds,
        )
        self._prune(now)
        return token

    def consume(self, *, token: str, action_id: str, observed_state_token: str) -> None:
        now = time.monotonic()
        self._prune(now)
        supplied = token.strip()
        if not supplied or not observed_state_token.strip():
            raise ApprovalTokenError(APPROVAL_TOKEN_ERROR)
        grant = self._entries.pop(supplied, None)
        if grant is None:
            raise ApprovalTokenError(APPROVAL_TOKEN_ERROR)
        if grant.expires_at <= now:
            raise ApprovalTokenError(APPROVAL_TOKEN_ERROR)
        if grant.action_id != action_id or grant.observed_state_token != observed_state_token:
            raise ApprovalTokenError(APPROVAL_TOKEN_ERROR)
