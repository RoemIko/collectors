"""Elasticsearch _search client for fetching Elastic Security detection alerts."""

import logging
import re as _re
import string
import time
from datetime import timedelta
from typing import Any

import requests  # type: ignore[import-untyped]
from requests.exceptions import (  # type: ignore[import-untyped]
    ConnectionError,
    RequestException,
    Timeout,
)

from ..models.configs.config_loader import ConfigLoader
from .exception import (
    ElasticSecurityAPIError,
    ElasticSecurityAuthenticationError,
    ElasticSecurityNetworkError,
    ElasticSecurityQueryError,
    ElasticSecuritySessionError,
    ElasticSecurityValidationError,
)
from .models import ElasticAlert, ElasticResponse, ElasticSearchCriteria
from .utils.parent_process_parser import ParentProcessParser

LOG_PREFIX = "[ElasticSecurityClientAPI]"
REQUEST_TIMEOUT_SECONDS = 30
DEFAULT_TIME_WINDOW_MINUTES = 45

# Canonical UUID — inject ids interpolated into the ES query_string MUST match this
# (security: prevents query_string injection via a crafted signature value).
_UUID_RE = _re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)

# Default ES query body. Placeholders: {alerts_index} (kept for parity/templating),
# {process_query}, {start_date}, {end_date}. query_string wildcard over process fields,
# bounded by @timestamp. No workflow_status filter (closed alerts still count).
# Literal JSON braces are doubled ({{ }}) so str.Formatter treats only the four
# placeholders below as fields; the result is valid JSON once rendered.
DEFAULT_QUERY_TEMPLATE = (
    '{{"size": 100, '
    '"sort": [{{"@timestamp": {{"order": "desc"}}}}], '
    '"query": {{"bool": {{"must": ['
    '{{"query_string": {{"query": "{process_query}"}}}}, '
    '{{"range": {{"@timestamp": {{"gte": "{start_date}", "lte": "{end_date}"}}}}}}'
    "]}}}}}}"
)

ALLOWED_PLACEHOLDERS = {"alerts_index", "process_query", "start_date", "end_date"}


class _SafeFormatter(string.Formatter):
    """Blocks attribute/index access in templates."""

    def get_field(self, field_name: str, args: Any, kwargs: Any) -> tuple[Any, Any]:
        """Block attribute/index access in query templates as a defensive measure."""
        if "." in field_name or "[" in field_name:
            raise ValueError(f"Disallowed field in template: '{field_name}'")
        # string.Formatter.get_field is untyped in the stdlib, so its return is Any.
        return super().get_field(field_name, args, kwargs)  # type: ignore[no-any-return]


_safe_formatter = _SafeFormatter()


class ElasticSecurityClientAPI:
    """Queries Elastic Security detection alerts via the _search API."""

    def __init__(self, config: ConfigLoader | None = None) -> None:
        """Validate config and build an ApiKey-authenticated session honoring verify_tls.

        Raise ElasticSecurityValidationError when no config is provided and
        ElasticSecuritySessionError when session creation fails.
        """
        if config is None:
            raise ElasticSecurityValidationError("Config is required for API client")
        self.logger = logging.getLogger(__name__)
        es = config.elastic_security
        self.base_url = str(es.url).rstrip("/")
        self.api_key = es.api_key.get_secret_value()
        self.alerts_index = es.alerts_index
        self.events_index = es.events_index
        self.verify_tls = es.verify_tls
        self.time_window: timedelta = es.time_window or timedelta(
            minutes=DEFAULT_TIME_WINDOW_MINUTES
        )
        self.max_retry = es.max_retry
        self.offset = es.offset.total_seconds()
        self.query_template = es.query_template or DEFAULT_QUERY_TEMPLATE
        self._validate_template(self.query_template)
        self.parent_process_parser = ParentProcessParser()
        try:
            self.session = self._create_session()
        except Exception as e:  # noqa: BLE001
            raise ElasticSecuritySessionError(f"Failed to create session: {e}") from e
        self.logger.info(f"{LOG_PREFIX} initialized for {self.base_url}")

    def _validate_template(self, template: str) -> None:
        used = {f for _, f, _, _ in string.Formatter().parse(template) if f is not None}
        unknown = used - ALLOWED_PLACEHOLDERS
        if unknown:
            raise ElasticSecurityValidationError(
                f"Unknown placeholders {unknown}; allowed: {sorted(ALLOWED_PLACEHOLDERS)}"
            )

    def _create_session(self) -> requests.Session:
        s = requests.Session()
        s.headers.update(
            {
                "Authorization": f"ApiKey {self.api_key}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            }
        )
        s.verify = self.verify_tls
        return s

    @staticmethod
    def build_query_body(
        alerts_index: str,
        inject_id: str,
        start_date: str,
        end_date: str,
        template: str,
    ) -> str:
        """Render the ES query body for one inject id over a time window."""
        # SECURITY: inject_id is interpolated into the ES query_string; require a bare
        # UUID so it cannot inject query_string operators/wildcards or break out.
        if not _UUID_RE.fullmatch(inject_id):
            raise ElasticSecurityValidationError(f"Invalid inject id: {inject_id!r}")
        process_query = f"*oaev-implant-{inject_id}*"
        return _safe_formatter.format(
            template,
            alerts_index=alerts_index,
            process_query=process_query,
            start_date=start_date,
            end_date=end_date,
        )

    def fetch_signatures(
        self, search_signatures: list[dict[str, Any]], expectation_type: str
    ) -> list[ElasticAlert]:
        """Fetch alerts matching the given signatures; returns ElasticAlert list."""
        if not search_signatures:
            raise ElasticSecurityValidationError("search_signatures cannot be empty")
        if expectation_type not in {"detection", "prevention"}:
            raise ElasticSecurityValidationError(
                f"Invalid expectation_type: {expectation_type}"
            )
        criteria = self._build_search_criteria(search_signatures)
        return self._search_with_retry(criteria)

    def _build_search_criteria(
        self, search_signatures: list[dict[str, str]]
    ) -> ElasticSearchCriteria:
        """Extract parent_process_name/start_date/end_date signatures into an ElasticSearchCriteria.

        Raise ElasticSecurityValidationError on a malformed signature.
        """
        parents, start_date, end_date = [], None, None
        for sig in search_signatures:
            if not isinstance(sig, dict) or "type" not in sig or "value" not in sig:
                raise ElasticSecurityValidationError(f"Invalid signature: {sig}")
            if sig["type"] == "parent_process_name":
                parents.append(sig["value"])
            elif sig["type"] == "start_date":
                start_date = sig["value"]
            elif sig["type"] == "end_date":
                end_date = sig["value"]
        return ElasticSearchCriteria(
            parent_process_names=parents, start_date=start_date, end_date=end_date
        )

    def _post_search(self, index: str, body: dict[str, Any]) -> dict[str, Any]:
        """POST a _search body to an index and return the parsed JSON.

        Centralizes transport/HTTP error handling for every index query.
        """
        endpoint = f"{self.base_url}/{index}/_search"
        try:
            resp = self.session.post(
                endpoint, json=body, timeout=REQUEST_TIMEOUT_SECONDS
            )
        except (ConnectionError, Timeout) as e:
            raise ElasticSecurityNetworkError(f"Network error: {e}") from e
        except RequestException as e:
            raise ElasticSecurityAPIError(f"HTTP request failed: {e}") from e
        if resp.status_code in (401, 403):
            raise ElasticSecurityAuthenticationError(
                f"Auth failed ({resp.status_code})"
            )
        if resp.status_code != 200:
            raise ElasticSecurityAPIError(
                f"ES returned {resp.status_code}: {resp.text[:300]}"
            )
        return resp.json()  # type: ignore[no-any-return]

    @staticmethod
    def _bucket_keys(payload: dict[str, Any], agg_name: str) -> list[str]:
        """Extract terms-aggregation bucket keys from a _search response."""
        buckets = ((payload.get("aggregations", {}) or {}).get(agg_name, {}) or {}).get(
            "buckets", []
        ) or []
        return [b["key"] for b in buckets if b.get("key") is not None]

    def _implant_entity_ids(
        self, inject_id: str, agent_id: str, start: str, end: str
    ) -> list[str]:
        """Find the implant process entity_id(s) in the raw events index.

        The implant runs as a process named
        ``oaev-implant-<inject>-agent-<agent>.exe``; this returns the
        ``process.entity_id`` of that process (one per execution).
        """
        implant = self.parent_process_parser.construct_parent_process_name(
            inject_id, agent_id
        )
        body = {
            "size": 0,
            "query": {
                "bool": {
                    "must": [
                        {"query_string": {"query": f"process.name:*{implant}*"}},
                        {"range": {"@timestamp": {"gte": start, "lte": end}}},
                    ]
                }
            },
            "aggs": {
                "entities": {"terms": {"field": "process.entity_id", "size": 100}}
            },
        }
        return self._bucket_keys(self._post_search(self.events_index, body), "entities")

    def _descendant_entity_ids(
        self, implant_entity_ids: list[str], start: str, end: str
    ) -> list[str]:
        """Find all process entity_ids descended from the implant process.

        A descendant is any event whose ``process.Ext.ancestry`` contains an
        implant entity_id. These are the cmd/powershell/etc. processes the
        implant spawned that detection rules actually alert on.
        """
        if not implant_entity_ids:
            return []
        body = {
            "size": 0,
            "query": {
                "bool": {
                    "must": [
                        {"terms": {"process.Ext.ancestry": implant_entity_ids}},
                        {"range": {"@timestamp": {"gte": start, "lte": end}}},
                    ]
                }
            },
            "aggs": {
                "entities": {"terms": {"field": "process.entity_id", "size": 500}}
            },
        }
        return self._bucket_keys(self._post_search(self.events_index, body), "entities")

    def _alerts_for_entities(
        self,
        entity_ids: list[str],
        start: str,
        end: str,
        implant_process_name: str | None = None,
    ) -> list[ElasticAlert]:
        """Return detection alerts whose alerting process is one of entity_ids.

        Matches on ``process.entity_id`` or ``process.parent.entity_id`` so an
        alert fired on the implant's child (or that child's child) is captured.

        The upper time bound is intentionally ``now``, NOT the inject's
        ``end`` date: Elastic stamps a detection alert at rule-execution time,
        which is minutes later than the inject's execution window. Capping the
        alerts query at the inject end excludes the very alert we are looking
        for. ``end`` still bounds the events queries (events happen during the
        inject), but alerts query forward to now.

        The alert documents don't contain the implant process name (that lives
        in the events index), but the join has already established they belong
        to this inject. Each returned alert is therefore stamped with
        ``implant_process_name`` so the converter/matcher — which key on it —
        keep the alert instead of dropping it.
        """
        if not entity_ids:
            return []
        body = {
            "size": 100,
            "sort": [{"@timestamp": {"order": "desc"}}],
            "query": {
                "bool": {
                    "must": [
                        {"range": {"@timestamp": {"gte": start, "lte": "now"}}},
                        {
                            "bool": {
                                "should": [
                                    {"terms": {"process.entity_id": entity_ids}},
                                    {"terms": {"process.parent.entity_id": entity_ids}},
                                ],
                                "minimum_should_match": 1,
                            }
                        },
                    ]
                }
            },
        }
        payload = self._post_search(self.alerts_index, body)
        results = ElasticResponse.from_raw_response(payload).results
        if implant_process_name:
            for alert in results:
                if not alert.implant_process_name:
                    alert.implant_process_name = implant_process_name
        return results

    def _execute_search(self, criteria: ElasticSearchCriteria) -> list[ElasticAlert]:
        """Correlate alerts to an inject via the implant process tree.

        For each implant parent-process signature, walk events -> descendants ->
        alerts: the implant id only appears in the raw events index, so a direct
        alerts query for the implant name misses cradle-style injects.
        """
        # OpenAEV's expectation start/end dates mark the inject's ~1s execution
        # window and are unreliable for bounding the search: end_date can even
        # precede start_date, and the implant's child processes plus the
        # detection alerts they trigger land slightly outside that window (rule
        # execution is minutes later; child spawns can be just before start).
        # Use the configured lookback window instead so the whole process tree
        # and its alerts are in range.
        start = f"now-{int(self.time_window.total_seconds())}s"
        end = "now"

        all_alerts: list[ElasticAlert] = []
        for parent in criteria.parent_process_names or []:
            uuids = self.parent_process_parser.extract_uuids_from_parent_process_name(
                parent
            )
            if not uuids:
                continue
            inject_id, agent_id = uuids
            implant_name = self.parent_process_parser.construct_parent_process_name(
                inject_id, agent_id
            )
            implant_ids = self._implant_entity_ids(inject_id, agent_id, start, end)
            descendant_ids = self._descendant_entity_ids(implant_ids, start, end)
            all_alerts.extend(
                self._alerts_for_entities(
                    descendant_ids, start, end, implant_process_name=implant_name
                )
            )
        return all_alerts

    def _search_with_retry(self, criteria: ElasticSearchCriteria) -> list[ElasticAlert]:
        """Retry the search up to max_retry times, returning [] if no alerts are found.

        Re-raise authentication and validation errors immediately rather than retrying.
        """
        last_exc = None
        for attempt in range(self.max_retry + 1):
            try:
                if attempt > 0:
                    time.sleep(int(self.offset))
                alerts = self._execute_search(criteria)
                if alerts:
                    return alerts
            except (
                ElasticSecurityAuthenticationError,
                ElasticSecurityValidationError,
            ):
                raise
            except (
                ElasticSecurityAPIError,
                ElasticSecurityNetworkError,
                ElasticSecurityQueryError,
            ) as e:
                last_exc = e
                self.logger.warning(f"{LOG_PREFIX} attempt {attempt + 1} failed: {e}")
        if last_exc:
            raise ElasticSecurityAPIError(
                f"All search attempts failed. Last: {last_exc}"
            ) from last_exc
        return []
