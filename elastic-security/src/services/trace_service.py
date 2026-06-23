"""Elastic Security Trace Service Provider.

This module provides Elastic Security-specific logic for creating expectation
traces from processing results.
"""

import logging
from datetime import datetime
from typing import Any

from pyoaev.apis.inject_expectation.model import (  # type: ignore[import-untyped]
    DetectionExpectation,
    PreventionExpectation,
)

from ..collector.models import ExpectationResult, ExpectationTrace
from ..models.configs.config_loader import ConfigLoader
from .client_api import ElasticSecurityClientAPI
from .exception import (
    ElasticSecurityDataConversionError,
    ElasticSecurityValidationError,
)

LOG_PREFIX = "[ElasticSecurityTraceService]"


class ElasticSecurityTraceService:
    """Elastic Security-specific trace service provider.

    This service extracts trace information from expectation processing results
    and converts them into OpenAEV expectation traces using proper Pydantic models.
    """

    def __init__(self, config: ConfigLoader | None = None) -> None:
        """Initialize the Elastic Security trace service.

        Args:
            config: Configuration loader instance for trace service settings.

        Raises:
            ElasticSecurityValidationError: If config is None.

        """
        if config is None:
            raise ElasticSecurityValidationError("Config is required for trace service")

        self.logger = logging.getLogger(__name__)
        self.config = config
        self.client_api = ElasticSecurityClientAPI(config)
        self.logger.debug(f"{LOG_PREFIX} Elastic Security trace service initialized")

    def create_traces_from_results(
        self, results: list[ExpectationResult], collector_id: str
    ) -> list[ExpectationTrace]:
        """Create trace data from processing results.

        Args:
            results: List of expectation processing results.
            collector_id: ID of the collector.

        Returns:
            List of ExpectationTrace models for OpenAEV.

        Raises:
            ElasticSecurityValidationError: If inputs are invalid.
            ElasticSecurityDataConversionError: If trace creation fails.

        """
        if not collector_id:
            raise ElasticSecurityValidationError("collector_id cannot be empty")

        if not isinstance(results, list):
            raise ElasticSecurityValidationError("results must be a list")

        try:
            valid_results = [r for r in results if r.is_valid and r.matched_alerts]

            if not valid_results:
                self.logger.info(
                    f"{LOG_PREFIX} No valid results with matching data for traces out of {len(results)} results"
                )
                return []

            self.logger.info(
                f"{LOG_PREFIX} Creating traces for {len(valid_results)} valid results out of {len(results)} total"
            )

            traces = []

            for i, result in enumerate(valid_results, 1):
                expectation_id = result.expectation_id
                if not expectation_id:
                    self.logger.warning(
                        f"{LOG_PREFIX} Skipping result {i} - missing expectation_id"
                    )
                    continue

                self.logger.debug(
                    f"{LOG_PREFIX} Creating trace {i}/{len(valid_results)} for expectation {expectation_id}"
                )

                try:
                    trace = self._create_expectation_trace(
                        result, expectation_id, collector_id
                    )

                    if trace:
                        traces.append(trace)
                        self.logger.debug(
                            f"{LOG_PREFIX} Created trace for expectation {expectation_id}: {trace.inject_expectation_trace_alert_name}"
                        )
                    else:
                        self.logger.warning(
                            f"{LOG_PREFIX} Trace creation returned None for expectation {expectation_id}"
                        )
                except Exception as e:
                    raise ElasticSecurityDataConversionError(
                        f"Error creating trace for expectation {expectation_id}: {e}"
                    ) from e

            self.logger.info(
                f"{LOG_PREFIX} Successfully created {len(traces)} traces from {len(valid_results)} valid results"
            )
            return traces

        except ElasticSecurityDataConversionError:
            raise
        except Exception as e:
            raise ElasticSecurityDataConversionError(
                f"Unexpected error creating traces from results: {e}"
            ) from e

    def _create_expectation_trace(
        self, result: ExpectationResult, expectation_id: str, collector_id: str
    ) -> ExpectationTrace:
        """Create ExpectationTrace model from a single result.

        Args:
            result: Processing result dictionary.
            expectation_id: ID of the expectation.
            collector_id: ID of the collector.

        Returns:
            ExpectationTrace model for OpenAEV.

        Raises:
            ElasticSecurityValidationError: If inputs are invalid.
            ElasticSecurityDataConversionError: If trace creation fails.

        """
        if not expectation_id:
            raise ElasticSecurityValidationError("expectation_id cannot be empty")

        if not collector_id:
            raise ElasticSecurityValidationError("collector_id cannot be empty")

        if not result.matched_alerts:
            raise ElasticSecurityValidationError(
                "result must have matched_alerts for trace creation"
            )

        try:
            matching_data = result.matched_alerts[0] or {}
            self.logger.debug(
                f"{LOG_PREFIX} Processing matching data with {len(matching_data)} fields"
            )

            alert_name = self._determine_alert_name(matching_data)

            self.logger.debug(f"{LOG_PREFIX} Building trace URL from matching data...")
            trace_link = self._build_trace_url_from_expectation(result.expectation)
            self.logger.debug(f"{LOG_PREFIX} Generated trace link: {trace_link}")

            trace_date = datetime.utcnow().replace(microsecond=0)
            date_str = trace_date.isoformat() + "Z"
            self.logger.debug(f"{LOG_PREFIX} Generated trace date: {date_str}")

            trace = ExpectationTrace(
                inject_expectation_trace_expectation=str(expectation_id),
                inject_expectation_trace_source_id=str(collector_id),
                inject_expectation_trace_alert_name=alert_name,
                inject_expectation_trace_alert_link=trace_link,
                inject_expectation_trace_date=date_str,
            )

            self.logger.debug(
                f"{LOG_PREFIX} Created ExpectationTrace with alert name: {alert_name}"
            )
            return trace

        except ElasticSecurityValidationError:
            raise
        except Exception as e:
            raise ElasticSecurityDataConversionError(
                f"Error creating expectation trace: {e}"
            ) from e

    def _determine_alert_name(self, matching_data: dict[str, Any]) -> str:
        """Determine alert name based on matching data content.

        Args:
            matching_data: Dictionary containing the matched data elements.

        Returns:
            Human-readable alert name based on data content.

        """
        self.logger.debug(f"{LOG_PREFIX} Creating trace for Elastic Security alert")
        self.logger.debug(
            f"{LOG_PREFIX} Creating trace from matching data {matching_data}"
        )

        if "parent_process_name" in matching_data:
            self.logger.debug(
                f"{LOG_PREFIX} Creating trace for detection event (parent process)"
            )
            return "Elastic Security Detection Alert - Parent Process"
        else:
            self.logger.debug(
                f"{LOG_PREFIX} Using generic alert name - no specific data type identified"
            )
            return "Elastic Security Detection Alert"

    def _kibana_base_url(self) -> str:
        """Resolve the Kibana base URL for trace links.

        Prefers the explicit ``ELASTIC_KIBANA_URL`` config. If unset, derives it
        from the Elasticsearch URL by mapping the default API port 9200 to the
        default Kibana port 5601 (best effort for single-host deployments).
        """
        es = self.config.elastic_security
        kibana = getattr(es, "kibana_url", None)
        if kibana:
            return str(kibana).rstrip("/")
        es_url = str(es.url).rstrip("/")
        return es_url.replace(":9200", ":5601")

    def _build_trace_url_from_expectation(
        self, expectation: DetectionExpectation | PreventionExpectation
    ) -> str:
        """Build a Kibana alerts link for the expectation's implant signature.

        Args:
            expectation: The expectation object with signatures.

        Returns:
            URL string pointing at the Elastic Security alerts view filtered on
            the implant process query, or an empty string if no config/signature
            is available.

        Raises:
            ElasticSecurityDataConversionError: If URL building fails.

        """
        try:
            if not hasattr(self.config, "elastic_security"):
                self.logger.warning(
                    f"{LOG_PREFIX} No Elastic Security config available, returning empty URL"
                )
                return ""

            base_url = self._kibana_base_url()
            self.logger.debug(f"{LOG_PREFIX} Using Kibana base URL: {base_url}")
            if not base_url:
                return ""

            # The detection alerts do not contain the implant process name (it
            # lives in the raw events index), so a KQL filter on it would show an
            # empty page. Link to the Security alerts view scoped to a recent
            # time range instead, which surfaces the alerts the inject triggered.
            url = (
                f"{base_url}/app/security/alerts"
                "?timerange=(global:(timerange:(fromStr:now-1h,kind:relative,toStr:now)))"
            )

            self.logger.debug(f"{LOG_PREFIX} Built Kibana trace URL: {url}")
            return url

        except Exception as e:
            raise ElasticSecurityDataConversionError(
                f"Error building trace URL: {e}"
            ) from e

    def get_service_info(self) -> dict[str, Any]:
        """Get information about this trace service.

        Returns:
            Dictionary containing service metadata and capabilities.

        """
        info = {
            "service_type": "elastic_security_trace",
            "supported_result_types": ["Elastic Security processing results"],
            "creates_detection_traces": True,
            "creates_prevention_traces": True,
            "description": "Creates traces from Elastic Security expectation processing results",
        }
        self.logger.debug(f"{LOG_PREFIX} Trace service info: {info}")
        return info
