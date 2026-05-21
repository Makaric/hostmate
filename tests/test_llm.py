from __future__ import annotations

from hostmate.llm import REDACTED_HOST_PLACEHOLDER, redacted_facts_payload
from hostmate.models import DistroInfo, FactObservation, FactSnapshot


def _sample_facts(host: str = "production-vps-42.example.com") -> FactSnapshot:
    return FactSnapshot(
        host=host,
        distro=DistroInfo(
            id="ubuntu", version_id="24.04", pretty_name="Ubuntu", supported=True, family="debian"
        ),
        supported_for_execute=True,
        observation=FactObservation(state_token="tok-llm-1"),
    )


def test_redacted_facts_replaces_hostname() -> None:
    facts = _sample_facts()
    payload = redacted_facts_payload(facts)
    assert payload["host"] == REDACTED_HOST_PLACEHOLDER
    assert "production-vps-42.example.com" not in payload["host"]


def test_redacted_facts_preserves_topology_fields() -> None:
    facts = _sample_facts()
    payload = redacted_facts_payload(facts)
    # adjacent-stack / topology data must survive so the model can produce
    # useful proposals
    assert payload["distro"]["id"] == "ubuntu"
    assert payload["distro"]["family"] == "debian"
    assert payload["supported_for_execute"] is True


def test_redacted_facts_does_not_mutate_source_snapshot() -> None:
    facts = _sample_facts()
    redacted_facts_payload(facts)
    assert facts.host == "production-vps-42.example.com"


def test_redacted_facts_handles_unusual_hostnames() -> None:
    facts = _sample_facts(host="10.0.0.5")
    payload = redacted_facts_payload(facts)
    assert payload["host"] == REDACTED_HOST_PLACEHOLDER
