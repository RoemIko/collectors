"""Essential tests for the Elastic Security client API."""

from unittest.mock import MagicMock, patch

import pytest

from src.services.client_api import ElasticSecurityClientAPI
from src.services.exception import ElasticSecurityValidationError


def _config(monkeypatch):
    monkeypatch.setenv("OPENAEV_URL", "http://openaev.example.com")
    monkeypatch.setenv("OPENAEV_TOKEN", "t")
    monkeypatch.setenv("ELASTIC_URL", "http://10.0.4.98:9200")
    monkeypatch.setenv("ELASTIC_API_KEY", "k")
    from src.models.configs.config_loader import ConfigLoader

    return ConfigLoader()


def test_requires_config():
    """Client construction requires a configuration object."""
    with pytest.raises(ElasticSecurityValidationError):
        ElasticSecurityClientAPI(None)


def _agg(*keys):
    """A 200 events response whose entities aggregation has the given keys."""
    m = MagicMock(status_code=200)
    m.json.return_value = {
        "aggregations": {"entities": {"buckets": [{"key": k} for k in keys]}}
    }
    return m


def test_fetch_parses_alerts(monkeypatch):
    """fetch_signatures correlates via events -> descendants -> alerts.

    The implant id only lives in the events index, so the flow makes three
    queries: implant entity_ids, descendant entity_ids, then alerts by entity.
    """
    client = ElasticSecurityClientAPI(_config(monkeypatch))
    implant = _agg("implant-eid")
    descendants = _agg("child-eid")
    alert = MagicMock(status_code=200)
    alert.json.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "a1",
                    "_source": {
                        "@timestamp": "2026-06-17T18:12:54.074Z",
                        "host": {"name": "dst-bumblebee"},
                        "process": {"entity_id": "child-eid"},
                        "event": {"type": ["start"]},
                    },
                }
            ]
        }
    }
    with patch.object(
        client.session, "post", side_effect=[implant, descendants, alert]
    ):
        alerts = client.fetch_signatures(
            [
                {
                    "type": "parent_process_name",
                    "value": "oaev-implant-84895827-81b8-4427-a8f7-0ed492d26b03-agent-9ad2d6e3-e81b-4613-bd8a-727b8da57cb1",
                }
            ],
            "detection",
        )
    assert len(alerts) == 1
    assert alerts[0].host_name == "dst-bumblebee"


def test_fetch_raises_auth_error_on_401(monkeypatch):
    """A 401 response raises an authentication error."""
    from unittest.mock import MagicMock, patch

    from src.services.exception import ElasticSecurityAuthenticationError

    client = ElasticSecurityClientAPI(_config(monkeypatch))
    fake = MagicMock(status_code=401, text="unauthorized")
    sig = [
        {
            "type": "parent_process_name",
            "value": "oaev-implant-84895827-81b8-4427-a8f7-0ed492d26b03-agent-9ad2d6e3-e81b-4613-bd8a-727b8da57cb1",
        }
    ]
    with patch.object(client.session, "post", return_value=fake):
        with pytest.raises(ElasticSecurityAuthenticationError):
            client.fetch_signatures(sig, "detection")


def test_fetch_raises_api_error_on_500(monkeypatch):
    """A persistent 500 response exhausts retries and raises an API error."""
    from unittest.mock import MagicMock, patch

    from src.services.exception import ElasticSecurityAPIError

    client = ElasticSecurityClientAPI(_config(monkeypatch))
    # max_retry defaults to 3; a persistent 500 should exhaust retries then raise APIError.
    # Zero out the inter-attempt sleep so the test stays fast.
    client.offset = 0
    client.max_retry = 1
    fake = MagicMock(status_code=500, text="boom")
    sig = [
        {
            "type": "parent_process_name",
            "value": "oaev-implant-84895827-81b8-4427-a8f7-0ed492d26b03-agent-9ad2d6e3-e81b-4613-bd8a-727b8da57cb1",
        }
    ]
    with patch.object(client.session, "post", return_value=fake):
        with pytest.raises(ElasticSecurityAPIError):
            client.fetch_signatures(sig, "detection")


def test_session_honors_verify_tls_false(monkeypatch):
    """The HTTP session disables TLS verification when configured to."""
    monkeypatch.setenv("ELASTIC_VERIFY_TLS", "false")
    client = ElasticSecurityClientAPI(_config(monkeypatch))
    assert client.session.verify is False
