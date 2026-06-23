"""Tests for the events-index → alerts correlation join.

For cradle-style injects the implant id never reaches the .alerts-security
alert document (the alert's parent is openaev-agent.exe / cmd.exe). The implant
identity lives only in the raw endpoint events index. Correlation must therefore:
  1. find the implant process entity_id(s) in the events index,
  2. find all descendant process entity_ids (process.Ext.ancestry contains an
     implant entity_id) in the events index,
  3. return alerts whose process.entity_id is one of those descendants.
"""

from unittest.mock import MagicMock, patch

from src.services.client_api import ElasticSecurityClientAPI

IMPLANT_SIG = (
    "oaev-implant-e06d2c9e-3c78-4333-ba16-c02c6572b16a"
    "-agent-9ad2d6e3-e81b-4613-bd8a-727b8da57cb1"
)


def _config(monkeypatch):
    monkeypatch.setenv("OPENAEV_URL", "http://openaev.example.com")
    monkeypatch.setenv("OPENAEV_TOKEN", "t")
    monkeypatch.setenv("ELASTIC_URL", "http://10.0.4.98:9200")
    monkeypatch.setenv("ELASTIC_API_KEY", "k")
    from src.models.configs.config_loader import ConfigLoader

    return ConfigLoader()


def _resp(payload):
    m = MagicMock(status_code=200)
    m.json.return_value = payload
    return m


def test_events_join_finds_alert_via_descendant_entity_id(monkeypatch):
    """A detection alert is found by joining implant -> descendants -> alert.

    Mocks the three staged _search calls:
      (1) events: implant proc entity_ids,
      (2) events: descendant entity_ids,
      (3) alerts: alert whose process.entity_id is a descendant.
    """
    client = ElasticSecurityClientAPI(_config(monkeypatch))

    # (1) events search for the implant binary -> two implant entity_ids
    implant_entities = _resp(
        {
            "aggregations": {
                "entities": {
                    "buckets": [
                        {"key": "/6dxCxQE8RmRny83WY1GsQ"},
                        {"key": "17xA9PdRfn3kzVmEIZooYQ"},
                    ]
                }
            }
        }
    )
    # (2) events search for descendants -> the cmd.exe entity_id (and siblings)
    descendants = _resp(
        {
            "aggregations": {
                "entities": {
                    "buckets": [
                        {"key": "hgFet1KySKdMHhxANw2osw"},
                        {"key": "W01pe/V8qIDw0OqeDsrObQ"},
                    ]
                }
            }
        }
    )
    # (3) alerts search by descendant entity_id -> one real detection alert
    alert_hit = _resp(
        {
            "hits": {
                "hits": [
                    {
                        "_id": "alert-1",
                        "_source": {
                            "@timestamp": "2026-06-22T17:09:26.859Z",
                            "host": {"name": "dst-bumblebee"},
                            "kibana.alert.rule.name": "Process Discovery Using Built-in Tools",
                            "event": {"type": ["start"]},
                            "process": {"entity_id": "hgFet1KySKdMHhxANw2osw"},
                        },
                    }
                ]
            }
        }
    )

    with patch.object(
        client.session,
        "post",
        side_effect=[implant_entities, descendants, alert_hit],
    ) as mock_post:
        alerts = client.fetch_signatures(
            [{"type": "parent_process_name", "value": IMPLANT_SIG}],
            "detection",
        )

    # The correlation must have consulted the events index, not only alerts.
    called_urls = [c.args[0] for c in mock_post.call_args_list]
    assert any(
        client.events_index in url for url in called_urls
    ), f"expected an events-index query, got {called_urls}"

    assert len(alerts) == 1
    assert alerts[0].host_name == "dst-bumblebee"
    assert alerts[0].rule_name == "Process Discovery Using Built-in Tools"
