"""Convert Elastic Security alerts to OpenAEV signature data."""

import logging
from typing import Any

from .exception import ElasticSecurityDataConversionError
from .models import ElasticAlert
from .utils.parent_process_parser import ParentProcessParser

LOG_PREFIX = "[ElasticSecurityConverter]"


class Converter:
    """Convert Elastic Security alerts into OAEV signature dicts."""

    def __init__(self) -> None:
        """Initialize converter with logger.

        Sets up logging and the parent-process parser for the converter instance.
        """
        self.logger = logging.getLogger(__name__)
        self.parent_process_parser = ParentProcessParser()
        self.logger.debug(f"{LOG_PREFIX} initialized")

    def convert_data_to_oaev_data(
        self, data: ElasticAlert | list[ElasticAlert] | None
    ) -> list[dict[str, Any]]:
        """Convert one or more alerts to a list of OAEV signature dicts."""
        if not data:
            return []
        if not isinstance(data, list):
            data = [data]

        results: list[dict[str, Any]] = []
        for i, alert in enumerate(data, 1):
            try:
                oaev = self._alert_to_oaev(alert)
                if oaev:
                    results.append(oaev)
            # Per-alert conversion is isolated: any unexpected failure converting one
            # alert is wrapped (with context) rather than silently dropped, so a single
            # malformed alert surfaces as a clear error instead of corrupting the batch.
            except Exception as e:  # noqa: BLE001
                raise ElasticSecurityDataConversionError(
                    f"Failed to convert alert {i}: {e}"
                ) from e
        self.logger.info(
            f"{LOG_PREFIX} converted {len(data)} alerts -> {len(results)} signatures"
        )
        return results

    def _alert_to_oaev(self, alert: ElasticAlert) -> dict[str, Any]:
        """Build the OAEV signature dict for a single alert."""
        if not alert.implant_process_name:
            self.logger.debug(f"{LOG_PREFIX} alert has no implant process; skipping")
            return {}

        uuids = self.parent_process_parser.extract_uuids_from_parent_process_name(
            alert.implant_process_name
        )
        if not uuids:
            self.logger.debug(
                f"{LOG_PREFIX} no UUIDs in {alert.implant_process_name}; skipping"
            )
            return {}

        inject_uuid, agent_uuid = uuids
        parent_process_name = self.parent_process_parser.construct_parent_process_name(
            inject_uuid, agent_uuid
        )
        return {
            "parent_process_name": {
                "type": "fuzzy",
                "data": [parent_process_name],
                "score": 95,
            }
        }
