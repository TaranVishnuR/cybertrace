from pydantic import BaseModel, Field
class EvidenceEvent(BaseModel):
    event_id: str
    timestamp_original: str | None = None
    timestamp_utc: str | None = None
    original_timezone: str | None = None
    source_file_id: str
    source_hash_sha256: str | None = None
    source_type: str
    actor_or_account: str | None = None
    entities: dict[str,list[str]] = Field(default_factory=dict)
    action_or_summary: str
    source_excerpt: str | None = None
    confidence: float | None = None
    scenario_tag: str
    provenance: dict = Field(default_factory=dict)
