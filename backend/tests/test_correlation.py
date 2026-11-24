from cybertrace.correlation import correlate_by_shared_entities


def ev(eid, source, *ents):
    return {"event_id": eid, "source": source,
            "entities": [{"type": t, "value": v} for t, v in ents]}


def test_no_self_links_when_value_repeats_in_one_event():
    events = [ev("e1", "chat", ("upi", "fraud@okaxis"), ("upi", "fraud@okaxis"))]
    assert correlate_by_shared_entities(events)["links"] == []


def test_duplicate_event_ids_do_not_self_link():
    events = [ev("e1", "chat", ("upi", "x@ybl")), ev("e1", "chat", ("upi", "x@ybl"))]
    assert correlate_by_shared_entities(events)["links"] == []


def test_phone_formats_link_across_sources_with_reason():
    events = [ev("e1", "whatsapp.txt", ("phone", "+91 98765 43210")),
              ev("e2", "statement.csv", ("phone", "9876543210"))]
    links = correlate_by_shared_entities(events)["links"]
    assert len(links) == 1
    link = links[0]
    assert link["cross_source"] is True
    assert "+919876543210" in link["reason"]
    assert "whatsapp.txt" in link["reason"] and "statement.csv" in link["reason"]


def test_hub_entity_does_not_explode():
    events = [ev(f"e{i}", f"src{i % 3}", ("email", "help@bank.test")) for i in range(50)]
    out = correlate_by_shared_entities(events)
    assert out["links"] == []          # previously 1,225 links
    assert len(out["hub_entities"]) == 1
    assert out["hub_entities"][0]["event_count"] == 50


def test_ignore_list_skips_victims_own_number():
    events = [ev("e1", "a", ("phone", "9876543210")), ev("e2", "b", ("phone", "+919876543210"))]
    out = correlate_by_shared_entities(events, ignore=[("phone", "98765 43210")])
    assert out["links"] == []


def test_rarer_entities_weigh_more():
    events = [ev("e1", "a", ("upi", "rare@ybl"), ("url", "https://c.test")),
              ev("e2", "b", ("upi", "rare@ybl"), ("url", "https://c.test")),
              ev("e3", "c", ("url", "https://c.test"))]
    links = correlate_by_shared_entities(events, hub_threshold=10)["links"]
    upi = next(l for l in links if l["entity_type"] == "upi")
    url = next(l for l in links if l["entity_type"] == "url")
    assert upi["weight"] > url["weight"]
