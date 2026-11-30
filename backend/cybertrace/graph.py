"""Evidence graph: events and entities as nodes, "event mentions entity" as edges.

Why a graph instead of pairwise links:
  * one entity node replaces every event-to-event pair, so a value shared by
    many events costs N edges, not N*(N-1)/2 links;
  * connected events form CLUSTERS (connected components), which is how an
    officer reads a case: "these 21 events across 5 files belong together";
  * the same structure is what the dashboard draws (Cytoscape.js).

Hub entities (found in too many files, e.g. a bank's public helpline) stay in
the graph but are marked hub=True and are not allowed to join clusters.
Entities seen in only one event are dropped from the exported graph (they
connect nothing) but stay on the event itself.

Links and clusters are candidate leads for the officer, not proof.
"""
from __future__ import annotations

import math
from typing import Any, Iterable

import networkx as nx

from .correlation import TYPE_LABELS, _get, _source_of
from .entities import normalize_value


def entity_node_id(etype: str, value: str) -> str:
    return f"ent:{etype}:{value}"


def event_node_id(event_id: str) -> str:
    return f"ev:{event_id}"


def build_evidence_graph(
    events: Iterable[Any],
    *,
    ignore: Iterable[tuple[str, str]] = (),
    source_hub_threshold: int | None = None,
) -> nx.Graph:
    events = list(events)
    ignored = {(t, normalize_value(t, v)) for t, v in ignore}
    g = nx.Graph()
    sources: set[str] = set()

    for ev in events:
        eid = str(_get(ev, "event_id"))
        src = _source_of(ev)
        sources.add(src)
        g.add_node(event_node_id(eid), kind="event", event_id=eid, source=src,
                   evidence_id=_get(ev, "evidence_id"), action=_get(ev, "action"),
                   actor=_get(ev, "actor"), timestamp_utc=_get(ev, "timestamp_utc"))
        for ent in _get(ev, "entities", []) or []:
            etype, value = _get(ent, "type"), _get(ent, "value")
            if not etype or not value:
                continue
            value = normalize_value(etype, str(value))
            if (etype, value) in ignored:
                continue
            nid = entity_node_id(etype, value)
            if nid not in g:
                g.add_node(nid, kind="entity", entity_type=etype, value=value, raw_forms=set())
            if ent_raw := _get(ent, "raw"):
                g.nodes[nid]["raw_forms"].add(str(ent_raw))
            fields = g.edges[event_node_id(eid), nid]["fields"] if g.has_edge(event_node_id(eid), nid) else []
            g.add_edge(event_node_id(eid), nid, fields=sorted(set(fields) | {_get(ent, "field") or "text"}))

    limit = source_hub_threshold if source_hub_threshold is not None else max(5, math.ceil(len(sources) / 2))
    n_sources = max(len(sources), 1)
    for nid, data in g.nodes(data=True):
        if data["kind"] != "entity":
            continue
        ev_neighbours = list(g.neighbors(nid))
        srcs = {g.nodes[n]["source"] for n in ev_neighbours}
        data["raw_forms"] = sorted(data["raw_forms"])
        data["event_count"] = len(ev_neighbours)
        data["source_count"] = len(srcs)
        data["sources"] = sorted(srcs)
        data["hub"] = len(srcs) > limit
        # Rarer across files = stronger evidence (an IDF-style weight in 0..1).
        data["weight"] = round(math.log((n_sources + 1) / len(srcs)) / math.log(n_sources + 1), 3)
    g.graph.update(source_count=len(sources), hub_source_threshold=limit)
    return g


def find_clusters(g: nx.Graph) -> list[dict]:
    """Groups of events connected through non-hub shared entities, largest first."""
    keep = [n for n, d in g.nodes(data=True)
            if d["kind"] == "event" or (not d["hub"] and d["event_count"] >= 2)]
    sub = g.subgraph(keep)
    clusters = []
    for comp in nx.connected_components(sub):
        ev_nodes = [n for n in comp if g.nodes[n]["kind"] == "event"]
        if len(ev_nodes) < 2:
            continue
        ent_nodes = [n for n in comp if g.nodes[n]["kind"] == "entity"]
        times = sorted(t for n in ev_nodes if (t := g.nodes[n]["timestamp_utc"]))
        sources = sorted({g.nodes[n]["source"] for n in ev_nodes})
        bridging = sorted(
            (n for n in ent_nodes if g.nodes[n]["source_count"] >= 2),
            key=lambda n: (-g.nodes[n]["weight"], n))
        clusters.append({
            "event_ids": sorted(g.nodes[n]["event_id"] for n in ev_nodes),
            "event_count": len(ev_nodes),
            "sources": sources,
            "first_utc": times[0] if times else None,
            "last_utc": times[-1] if times else None,
            "bridging_entities": [
                {"entity_type": g.nodes[n]["entity_type"], "entity_value": g.nodes[n]["value"],
                 "sources": g.nodes[n]["sources"], "weight": g.nodes[n]["weight"],
                 "reason": f"{TYPE_LABELS.get(g.nodes[n]['entity_type'], g.nodes[n]['entity_type'])} "
                           f"'{g.nodes[n]['value']}' connects {', '.join(g.nodes[n]['sources'])}"}
                for n in bridging],
        })
    clusters.sort(key=lambda c: (-len(c["sources"]), -c["event_count"], c["first_utc"] or ""))
    for i, c in enumerate(clusters, start=1):
        c["cluster_id"] = f"C{i}"
    return clusters


def graph_summary(g: nx.Graph) -> dict:
    hubs = [{"entity_type": d["entity_type"], "entity_value": d["value"], "source_count": d["source_count"],
             "reason": f"{TYPE_LABELS.get(d['entity_type'], d['entity_type'])} '{d['value']}' appears in "
                       f"{d['source_count']} files; treated as a common value"}
            for _, d in g.nodes(data=True) if d["kind"] == "entity" and d["hub"]]
    return {
        "events": sum(1 for _, d in g.nodes(data=True) if d["kind"] == "event"),
        "shared_entities": sum(1 for _, d in g.nodes(data=True) if d["kind"] == "entity" and d["event_count"] >= 2),
        "cross_source_entities": sum(1 for _, d in g.nodes(data=True)
                                     if d["kind"] == "entity" and d["source_count"] >= 2 and not d["hub"]),
        "hub_entities": hubs,
        "sources": g.graph.get("source_count", 0),
    }


def to_cytoscape(g: nx.Graph, clusters: list[dict] | None = None) -> dict:
    """Export for Cytoscape.js. Entities linking fewer than 2 events are left out."""
    cluster_of = {eid: c["cluster_id"] for c in clusters or [] for eid in c["event_ids"]}
    nodes, edges = [], []
    keep = {n for n, d in g.nodes(data=True) if d["kind"] == "event"} | {
        n for n, d in g.nodes(data=True) if d["kind"] == "entity" and d["event_count"] >= 2}
    for n in keep:
        d = g.nodes[n]
        if d["kind"] == "event":
            nodes.append({"data": {"id": n, "kind": "event", "label": d["action"], "source": d["source"],
                                   "actor": d["actor"], "timestamp_utc": d["timestamp_utc"],
                                   "event_id": d["event_id"], "cluster": cluster_of.get(d["event_id"])}})
        else:
            nodes.append({"data": {"id": n, "kind": "entity", "label": (d["raw_forms"] or [d["value"]])[0],
                                   "entity_type": d["entity_type"],
                                   "hub": d["hub"], "weight": d["weight"], "source_count": d["source_count"]}})
    for a, b, d in g.edges(data=True):
        if a in keep and b in keep:
            ev, ent = (a, b) if g.nodes[a]["kind"] == "event" else (b, a)
            edges.append({"data": {"id": f"{ev}->{ent}", "source": ev, "target": ent, "fields": d["fields"]}})
    nodes.sort(key=lambda x: x["data"]["id"])
    edges.sort(key=lambda x: x["data"]["id"])
    return {"nodes": nodes, "edges": edges}
