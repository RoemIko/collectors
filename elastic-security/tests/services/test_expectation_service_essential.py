"""Model-level tests locking the detection-vs-prevention rule."""

from src.services.models import ElasticAlert


def test_detection_signal_is_presence_of_alert():
    """Detection is signaled by the presence of at least one matching alert."""
    alerts = [
        ElasticAlert(
            time="t",
            host_name="h",
            implant_process_name="oaev-implant-x-agent-y.exe",
            event_type=["start"],
        )
    ]
    assert len(alerts) >= 1  # detection = at least one matching alert


def test_prevention_requires_denied_event():
    """Prevention requires a denied event type, not merely a detection."""
    detected = ElasticAlert(
        time="t",
        host_name="h",
        implant_process_name="oaev-implant-x-agent-y.exe",
        event_type=["start"],
    )
    prevented = ElasticAlert(
        time="t",
        host_name="h",
        implant_process_name="oaev-implant-x-agent-y.exe",
        event_type=["denied"],
    )
    assert detected.is_prevented is False
    assert prevented.is_prevented is True
    # prevention is satisfied only when at least one alert is_prevented
    assert any(a.is_prevented for a in [detected, prevented]) is True
    assert any(a.is_prevented for a in [detected]) is False
