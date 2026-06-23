"""Configuration for Elastic Security integration."""

from datetime import timedelta
from typing import Optional

from pydantic import Field, SecretStr

from src.models.configs import ConfigBaseSettings


class _ConfigLoaderElasticSecurity(ConfigBaseSettings):
    """Elastic Security API configuration settings."""

    model_config = {"frozen": False}

    url: str = Field(
        alias="ELASTIC_URL",
        description="Base URL of the Elasticsearch cluster (e.g. http://10.0.4.98:9200).",
    )
    api_key: SecretStr = Field(
        alias="ELASTIC_API_KEY",
        description="Base64 'id:api_key' used in the 'Authorization: ApiKey <key>' header.",
    )
    kibana_url: Optional[str] = Field(
        alias="ELASTIC_KIBANA_URL",
        default=None,
        description="Base URL of Kibana (e.g. http://10.0.4.98:5601) used to build "
        "human-clickable trace links to the Security alerts view. If unset, it is "
        "derived from the Elasticsearch URL by mapping the :9200 API port to :5601.",
    )
    alerts_index: str = Field(
        alias="ELASTIC_ALERTS_INDEX",
        default=".alerts-security.alerts-default",
        description="Index or alias holding detection alerts.",
    )
    events_index: str = Field(
        alias="ELASTIC_EVENTS_INDEX",
        default=".ds-logs-endpoint.events.*",
        description="Raw endpoint events index/data-stream pattern. The implant "
        "process identity (oaev-implant-...) only reliably appears here, not in "
        "the detection alert documents; used to correlate alerts back to an inject "
        "via the process tree.",
    )
    time_window: timedelta = Field(
        alias="ELASTIC_TIME_WINDOW",
        default=timedelta(minutes=45),
        description="Lookback window for alert searches.",
    )
    verify_tls: bool = Field(
        alias="ELASTIC_VERIFY_TLS",
        default=True,
        description="Verify TLS certificates (set false for self-signed/HTTP).",
    )
    max_retry: int = Field(
        alias="ELASTIC_MAX_RETRY",
        default=3,
        description="Maximum retry attempts for searches.",
    )
    offset: timedelta = Field(
        alias="ELASTIC_OFFSET",
        default=timedelta(seconds=30),
        description="Delay between retries.",
    )
    query_template: Optional[str] = Field(
        alias="ELASTIC_QUERY_TEMPLATE",
        default=None,
        description="Optional JSON ES query body template with placeholders "
        "{alerts_index}, {process_query}, {start_date}, {end_date}. "
        "Leave empty to use the default query.",
    )
