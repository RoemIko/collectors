"""Essential tests for the Elastic Security data converter."""

from src.services.converter import Converter
from src.services.models import ElasticAlert


def test_converter_emits_parent_process_signature():
    """Converter emits a parent-process signature from an implant alert."""
    converter = Converter()
    alert = ElasticAlert(
        time="2026-06-17T18:12:54.074Z",
        host_name="dst-bumblebee",
        implant_process_name="oaev-implant-84895827-81b8-4427-a8f7-0ed492d26b03-agent-9ad2d6e3-e81b-4613-bd8a-727b8da57cb1.exe",
        rule_name="Suspicious Windows Powershell Arguments",
        event_type=["start"],
    )
    result = converter.convert_data_to_oaev_data(alert)
    assert len(result) == 1
    sig = result[0]["parent_process_name"]
    assert sig["type"] == "fuzzy"
    assert sig["score"] == 95
    assert sig["data"] == [
        "oaev-implant-84895827-81b8-4427-a8f7-0ed492d26b03-agent-9ad2d6e3-e81b-4613-bd8a-727b8da57cb1"
    ]


def test_converter_skips_alert_without_implant():
    """Converter skips alerts that have no implant process name."""
    converter = Converter()
    alert = ElasticAlert(time="t", host_name="h", implant_process_name=None)
    assert converter.convert_data_to_oaev_data(alert) == []


def test_converter_empty_input():
    """Converter returns an empty list for None or empty input."""
    converter = Converter()
    assert converter.convert_data_to_oaev_data(None) == []
    assert converter.convert_data_to_oaev_data([]) == []


def test_converter_handles_list_of_mixed_alerts():
    """Converter yields signatures only for valid implant alerts in a list."""
    converter = Converter()
    good = ElasticAlert(
        time="t",
        host_name="dst-bumblebee",
        implant_process_name="oaev-implant-84895827-81b8-4427-a8f7-0ed492d26b03-agent-9ad2d6e3-e81b-4613-bd8a-727b8da57cb1.exe",
        event_type=["start"],
    )
    no_implant = ElasticAlert(time="t", host_name="h", implant_process_name=None)
    bad_uuid = ElasticAlert(
        time="t",
        host_name="h",
        implant_process_name="oaev-implant-NOTAUUID-agent-NOPE.exe",
    )
    result = converter.convert_data_to_oaev_data([good, no_implant, bad_uuid])
    # only the good alert yields a signature; the other two are skipped
    assert len(result) == 1
    assert result[0]["parent_process_name"]["data"] == [
        "oaev-implant-84895827-81b8-4427-a8f7-0ed492d26b03-agent-9ad2d6e3-e81b-4613-bd8a-727b8da57cb1"
    ]
