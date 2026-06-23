"""Elastic Security data models."""

from typing import Any, Optional

from pydantic import BaseModel, Field

# Process fields scanned for the implant binary name, in priority order.
# process.parent.name is primary (validated against real alerts).
PROCESS_FIELDS = [
    ("process", "parent", "name"),
    ("process", "name"),
    ("process", "parent", "executable"),
    ("process", "executable"),
    ("process", "command_line"),
    ("process", "parent", "command_line"),
]


def _dig(source: dict[str, Any], path: tuple[str, ...]) -> Any:
    """Walk a dotted path through nested dicts, returning None if absent."""
    cur: Any = source
    for key in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur


class ElasticSearchCriteria(BaseModel):
    """Search criteria for Elastic alert queries."""

    parent_process_names: list[str] = Field(default_factory=list)
    start_date: Optional[str] = None
    end_date: Optional[str] = None


class ElasticAlert(BaseModel):
    """Normalized Elastic Security detection alert."""

    time: str = Field(default="", description="@timestamp of the alert")
    host_name: Optional[str] = Field(
        default=None, description="host.name (lowercased by Elastic)"
    )
    implant_process_name: Optional[str] = Field(
        default=None, description="process field value containing oaev-implant-..."
    )
    rule_name: Optional[str] = Field(default=None, description="kibana.alert.rule.name")
    event_type: list[str] = Field(default_factory=list, description="event.type values")
    workflow_status: Optional[str] = Field(default=None)
    alert_id: Optional[str] = Field(default=None)

    @property
    def is_prevented(self) -> bool:
        """True when the alert indicates a blocked/denied action."""
        return any("denied" in str(t).lower() for t in self.event_type)


class ElasticResponse(BaseModel):
    """Parsed Elasticsearch _search response."""

    results: list[ElasticAlert] = Field(default_factory=list)

    @classmethod
    def from_raw_response(cls, response_data: dict[str, Any]) -> "ElasticResponse":
        """Build from a raw _search response, normalizing ECS fields."""
        alerts: list[ElasticAlert] = []
        hits = (response_data.get("hits", {}) or {}).get("hits", []) or []
        for hit in hits:
            src = hit.get("_source", {}) or {}
            implant = None
            for path in PROCESS_FIELDS:
                val = _dig(src, path)
                if val and "oaev-implant-" in str(val):
                    implant = str(val)
                    break
            event = src.get("event", {})
            etype = event.get("type") if isinstance(event, dict) else None
            if isinstance(etype, str):
                etype = [etype]
            alerts.append(
                ElasticAlert(
                    time=src.get("@timestamp", ""),
                    host_name=(src.get("host", {}) or {}).get("name"),
                    implant_process_name=implant,
                    rule_name=src.get("kibana.alert.rule.name"),
                    event_type=etype or [],
                    workflow_status=src.get("kibana.alert.workflow_status"),
                    alert_id=hit.get("_id"),
                )
            )
        return cls(results=alerts)
