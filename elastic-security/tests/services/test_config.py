"""Tests for Elastic Security configuration loading."""

from src.models.configs.elastic_configs import _ConfigLoaderElasticSecurity


def test_elastic_config_reads_env(monkeypatch):
    """Elastic config loader reads connection settings from the environment."""
    monkeypatch.setenv("ELASTIC_URL", "http://10.0.4.98:9200")
    monkeypatch.setenv("ELASTIC_API_KEY", "abc123")
    cfg = _ConfigLoaderElasticSecurity()
    assert str(cfg.url) == "http://10.0.4.98:9200"
    assert cfg.api_key.get_secret_value() == "abc123"
    assert cfg.alerts_index == ".alerts-security.alerts-default"
    assert cfg.verify_tls is True
