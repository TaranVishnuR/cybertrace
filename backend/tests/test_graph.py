from cybertrace.graph import build_evidence_graph, find_clusters, graph_summary, to_cytoscape


def ev(eid, src, *ents, ts="2026-10-30T13:00:00+00:00"):
    return {"event_id": eid, "source_name": src, "timestamp_utc": ts, "action": "message",
            "entities": [{"type": t, "value": v, "raw": v} for t, v in ents]}


def test_clusters_join_across_files_and_keep_unrelated_apart():
    events = [ev("a", "chat", ("upi", "x@ybl")), ev("b", "bank", ("upi", "x@ybl")),
              ev("c", "mail", ("url", "https://e.test/k")), ev("d", "chat", ("url", "https://e.test/k")),
              ev("e", "bank", ("upi", "shop@ybl")), ev("f", "other", ("upi", "shop2@ybl"))]
    clusters = find_clusters(build_evidence_graph(events))
    assert [c["event_ids"] for c in clusters] == [["a", "b"], ["c", "d"]]
    assert clusters[0]["cluster_id"] == "C1"
    assert clusters[0]["bridging_entities"][0]["entity_value"] == "x@ybl"


def test_shared_event_merges_clusters():
    events = [ev("a", "chat", ("upi", "x@ybl"), ("phone", "+917000012345")),
              ev("b", "bank", ("upi", "x@ybl")), ev("c", "mail", ("phone", "70000 12345"))]
    (c,) = find_clusters(build_evidence_graph(events))
    assert c["event_ids"] == ["a", "b", "c"] and len(c["sources"]) == 3


def test_hub_entity_does_not_glue_clusters():
    files = [f"f{i}" for i in range(12)]
    events = [ev(f"e{i}", f, ("email", "help@bank.test")) for i, f in enumerate(files)]
    g = build_evidence_graph(events)
    assert find_clusters(g) == []
    assert graph_summary(g)["hub_entities"][0]["source_count"] == 12


def test_ignore_list():
    events = [ev("a", "chat", ("phone", "9876543210")), ev("b", "bank", ("phone", "+91 98765 43210"))]
    assert find_clusters(build_evidence_graph(events, ignore=[("phone", "+919876543210")])) == []


def test_rarer_entities_weigh_more():
    events = [ev("a", "f1", ("upi", "rare@ybl"), ("url", "https://c.test")),
              ev("b", "f2", ("upi", "rare@ybl"), ("url", "https://c.test")),
              ev("c", "f3", ("url", "https://c.test")), ev("d", "f4")]
    g = build_evidence_graph(events)
    assert g.nodes["ent:upi:rare@ybl"]["weight"] > g.nodes["ent:url:https://c.test"]["weight"]


def test_cytoscape_export_drops_unshared_entities():
    events = [ev("a", "chat", ("upi", "x@ybl"), ("ipv4", "10.0.0.1")), ev("b", "bank", ("upi", "x@ybl"))]
    g = build_evidence_graph(events)
    cy = to_cytoscape(g, find_clusters(g))
    ids = {n["data"]["id"] for n in cy["nodes"]}
    assert ids == {"ev:a", "ev:b", "ent:upi:x@ybl"}
    assert len(cy["edges"]) == 2
    assert {n["data"].get("cluster") for n in cy["nodes"] if n["data"]["kind"] == "event"} == {"C1"}
