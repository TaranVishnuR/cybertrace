"""Shared-entity correlation between events (Phase 1 version).

Fixes from the review:
  * no self-links (values are de-duplicated per event, and an event is never paired with itself)
  * values are normalised (+91 98765 43210 == 9876543210)
  * "hub" entities shared by many events (a bank's helpline, the victim's own
    number) are reported once as hubs instead of producing every possible pair
  * every link carries a plain-language reason

A link is a *candidate* relationship for the officer to review, not proof.
Phase 3 replaces this with a networkx event/entity graph.

Events can be dicts or objects. Fields read: event_id, entities (list of dicts
or objects with type and value), and optionally source / evidence_id / source_name.
"""
from __future__ import annotations

import math
from collections import defaultdict
from itertools import combinations
from typing import Any, Iterable

from .entities import normalize_value

TYPE_LABELS = {
    "phone": "phone number", "upi": "UPI ID", "email": "e-mail address", "url": "URL",
    "ipv4": "IP address", "account": "account number", "ifsc": "IFSC code",
    "sha256": "SHA-256 hash", "sha1": "SHA-1 hash", "md5": "MD5 hash",
}


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _source_of(event: Any) -> str:
    return str(
        _get(event, "source_name") or _get(event, "source") or _get(event, "evidence_id") or "unknown source"
    )


def correlate_by_shared_entities(
    events: Iterable[Any],
    *,
    hub_threshold: int | None = None,
    ignore: Iterable[tuple[str, str]] = (),
) -> dict:
    """Find candidate links between events that share a normalised entity.

    hub_threshold: an entity seen in more than this many events is treated as a
        hub. Default: max(10, 30% of events).
    ignore: (type, value) pairs never to link on, e.g. the complainant's own
        phone number from the NCRP intake.

    Returns {"links": [...], "hub_entities": [...]}.
    """
    events = list(events)
    by_id: dict[str, Any] = {}
    for ev in events:
        by_id.setdefault(str(_get(ev, "event_id")), ev)  # duplicate event ids are dropped

    ignored = {(t, normalize_value(t, v)) for t, v in ignore}
    index: dict[tuple[str, str], set[str]] = defaultdict(set)
    for event_id, ev in by_id.items():
        for ent in _get(ev, "entities", []) or []:
            etype, value = _get(ent, "type"), _get(ent, "value")
            if not etype or not value:
                continue
            key = (etype, normalize_value(etype, str(value)))
            if key not in ignored:
                index[key].add(event_id)  # a set, so repeats in one event count once

    n = len(by_id)
    limit = hub_threshold if hub_threshold is not None else max(10, math.ceil(0.3 * n))

    links: list[dict] = []
    hubs: list[dict] = []
    for (etype, value), ids in sorted(index.items()):
        if len(ids) < 2:
            continue
        label = TYPE_LABELS.get(etype, etype)
        if len(ids) > limit:
            hubs.append({
                "entity_type": etype,
                "entity_value": value,
                "event_count": len(ids),
                "event_ids": sorted(ids),
                "reason": f"{label} '{value}' appears in {len(ids)} events; treated as a common "
                          f"(hub) value and not used for pairwise links",
            })
            continue
        # Rarer shared values are stronger evidence of a real connection.
        weight = round(1.0 / math.log2(len(ids) + 1), 3)
        for a, b in combinations(sorted(ids), 2):
            src_a, src_b = _source_of(by_id[a]), _source_of(by_id[b])
            cross = src_a != src_b
            where = f"{src_a} and {src_b}" if cross else f"two events in {src_a}"
            links.append({
                "event_a": a,
                "event_b": b,
                "entity_type": etype,
                "entity_value": value,
                "weight": weight,
                "cross_source": cross,
                "reason": f"Same {label} '{value}' appears in {where}",
            })
    links.sort(key=lambda l: (-l["weight"], not l["cross_source"], l["event_a"], l["event_b"]))
    return {"links": links, "hub_entities": hubs}
