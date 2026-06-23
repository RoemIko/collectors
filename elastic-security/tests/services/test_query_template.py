"""Tests for the Elastic Security alert query template."""

import json

from src.services.client_api import DEFAULT_QUERY_TEMPLATE, ElasticSecurityClientAPI


def test_default_query_targets_implant_and_window():
    """Default query targets the implant marker and the requested time window."""
    body = ElasticSecurityClientAPI.build_query_body(
        alerts_index=".alerts-security.alerts-default",
        inject_id="84895827-81b8-4427-a8f7-0ed492d26b03",
        start_date="now-45m",
        end_date="now",
        template=DEFAULT_QUERY_TEMPLATE,
    )
    parsed = json.loads(body)
    text = json.dumps(parsed)
    assert "oaev-implant-84895827-81b8-4427-a8f7-0ed492d26b03" in text
    assert "now-45m" in text
    assert "workflow_status" not in text  # closed alerts still count


def test_query_rejects_non_uuid_inject_id():
    """Query builder rejects non-UUID inject IDs to prevent query injection."""
    import pytest

    from src.services.exception import ElasticSecurityValidationError

    with pytest.raises(ElasticSecurityValidationError):
        ElasticSecurityClientAPI.build_query_body(
            alerts_index=".alerts-security.alerts-default",
            inject_id='*" OR malicious:1 OR "',
            start_date="now-45m",
            end_date="now",
            template=DEFAULT_QUERY_TEMPLATE,
        )
