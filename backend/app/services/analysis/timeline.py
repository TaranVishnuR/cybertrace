def build_timeline(events):
    # Unknown times remain last; do not infer missing timezone values.
    return sorted(events,key=lambda e:(e.get("timestamp_utc") is None,e.get("timestamp_utc") or "",e.get("timestamp_original") or ""))
