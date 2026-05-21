from __future__ import annotations

import json
from typing import Any, Protocol

from .actions import default_action_catalog
from .models import ActionProposal, FactSnapshot, HostMateSettings


REDACTED_HOST_PLACEHOLDER = "<redacted-host>"


def redacted_facts_payload(facts: FactSnapshot) -> dict[str, Any]:
    """Return a fact dict safe to ship to an external LLM.

    The default redaction replaces the hostname with a placeholder so a
    third-party API call cannot trivially identify the operator's host
    from the proposal request. Adjacent-service state (Docker, nginx,
    etc.) is preserved because the model needs it to produce useful
    proposals — the boundary is identity, not topology.
    """
    payload = facts.model_dump(mode="json")
    payload["host"] = REDACTED_HOST_PLACEHOLDER
    return payload


class ProposalProvider(Protocol):
    def propose(self, settings: HostMateSettings, facts: FactSnapshot) -> list[ActionProposal]:
        ...


class NullProposalProvider:
    def propose(self, settings: HostMateSettings, facts: FactSnapshot) -> list[ActionProposal]:
        return []


def openai_sdk_available() -> bool:
    try:
        import openai  # noqa: F401
    except ImportError:
        return False
    return True


class OpenAIProposalProvider:
    def __init__(self) -> None:
        self._catalog = default_action_catalog()

    @staticmethod
    def _build_client(api_key: str):
        from openai import OpenAI

        return OpenAI(api_key=api_key)

    def propose(self, settings: HostMateSettings, facts: FactSnapshot) -> list[ActionProposal]:
        if not settings.llm_enabled or not settings.openai_api_key:
            return []
        client = self._build_client(settings.openai_api_key.get_secret_value())
        tools = []
        for action in self._catalog.values():
            tools.append(
                {
                    "type": "function",
                    "name": action.action_id,
                    "description": action.description,
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "rationale": {"type": "string"},
                            "risk": {"type": "string"},
                        },
                        "required": ["rationale", "risk"],
                        "additionalProperties": False,
                    },
                    "strict": True,
                }
            )
        response = client.responses.create(
            model=settings.openai_model,
            input=[
                {
                    "role": "system",
                    "content": [
                        {
                            "type": "input_text",
                            "text": (
                                "You are HostMate, a conservative Linux ops assistant. "
                                "You may only propose actions by calling one of the provided tools. "
                                "Never invent commands. Prefer the fewest high-value proposals."
                            ),
                        }
                    ],
                },
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "input_text",
                            "text": json.dumps(
                                facts.model_dump(mode="json")
                                if settings.llm_send_full_facts
                                else redacted_facts_payload(facts),
                                ensure_ascii=False,
                            ),
                        }
                    ],
                },
            ],
            tools=tools,
        )
        proposals: list[ActionProposal] = []
        for item in getattr(response, "output", []):
            if getattr(item, "type", "") != "function_call":
                continue
            arguments = json.loads(getattr(item, "arguments", "{}"))
            action_id = getattr(item, "name", "")
            definition = self._catalog.get(action_id)
            if definition is None:
                continue
            proposals.append(
                ActionProposal(
                    action_id=action_id,
                    title=definition.title,
                    rationale=arguments.get("rationale", "Model suggested this action."),
                    risk=arguments.get("risk", "Review before execution."),
                    requires_confirmation=True,
                )
            )
        return proposals
