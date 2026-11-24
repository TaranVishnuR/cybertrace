def correlate_by_shared_entities(events):
    # Shared identifiers create candidate links, not causal proof.
    index={}; links=[]
    for event in events:
        for kind,values in event.get("entities",{}).items():
            for value in values:
                key=(kind,value.casefold().strip())
                for prior in index.get(key,[]):
                    links.append({"event_a":prior,"event_b":event["event_id"],"matched_entity_type":kind,"matched_value":value})
                index.setdefault(key,[]).append(event["event_id"])
    return links
