"""Tests for Elastic Security response and alert models."""

from src.services.models import ElasticAlert, ElasticResponse


def test_elastic_response_parses_hits():
    """ElasticResponse parses raw Elasticsearch hits into normalized alerts."""
    raw = {
        "hits": {
            "hits": [
                {
                    "_id": "a1",
                    "_source": {
                        "@timestamp": "2026-06-17T18:12:54.074Z",
                        "host": {"name": "dst-bumblebee", "hostname": "DST-BUMBLEBEE"},
                        "kibana.alert.rule.name": "Suspicious Windows Powershell Arguments",
                        "kibana.alert.workflow_status": "closed",
                        "event": {
                            "action": "created-process",
                            "type": ["start"],
                            "outcome": "success",
                        },
                        "process": {
                            "name": "powershell.exe",
                            "parent": {
                                "name": "oaev-implant-84895827-81b8-4427-a8f7-0ed492d26b03-agent-9ad2d6e3-e81b-4613-bd8a-727b8da57cb1.exe"
                            },
                        },
                    },
                }
            ]
        }
    }
    resp = ElasticResponse.from_raw_response(raw)
    assert len(resp.results) == 1
    a = resp.results[0]
    assert a.host_name == "dst-bumblebee"
    assert "oaev-implant-84895827" in a.implant_process_name
    assert a.rule_name == "Suspicious Windows Powershell Arguments"
    assert a.event_type == ["start"]
    assert a.is_prevented is False


def test_elastic_alert_detects_prevention():
    """ElasticAlert flags prevention when an event type indicates a denial."""
    a = ElasticAlert(
        time="t",
        host_name="h",
        implant_process_name="oaev-implant-x-agent-y.exe",
        event_type=["denied"],
    )
    assert a.is_prevented is True
