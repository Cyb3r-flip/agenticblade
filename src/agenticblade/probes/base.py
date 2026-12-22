"""Probe registry and selection helpers."""

from __future__ import annotations

from agenticblade.models import ProbeCase

_REGISTRY: dict[str, list[ProbeCase]] = {}


def register_suite(suite_name: str, probes: list[ProbeCase]) -> None:
    """Register a suite of probes under its canonical suite name."""
    _REGISTRY[suite_name] = probes


def list_suites() -> list[str]:
    """Return all registered probe suite names in sorted order."""
    return sorted(_REGISTRY.keys())


def get_all_probes() -> list[ProbeCase]:
    """Return every registered probe across all suites."""
    all_probes: list[ProbeCase] = []
    for name in sorted(_REGISTRY.keys()):
        all_probes.extend(_REGISTRY[name])
    return all_probes


def select_probes(suites: list[str]) -> list[ProbeCase]:
    """Select probes matching the requested suite names (or 'all')."""
    normalized = [s.strip().lower() for s in suites if s.strip()]
    if not normalized or "all" in normalized:
        return get_all_probes()

    unknown = [s for s in normalized if s not in _REGISTRY]
    if unknown:
        available = ", ".join(list_suites())
        raise ValueError(f"Unknown suite(s): {', '.join(unknown)}. Available: {available}")

    selected: list[ProbeCase] = []
    for name in normalized:
        selected.extend(_REGISTRY[name])
    return selected
