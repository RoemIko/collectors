"""Essential polyfactory factories for Elastic Security models and test fixtures."""

import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List
from unittest.mock import Mock

from polyfactory import Use
from polyfactory.factories.pydantic_factory import ModelFactory

from src.collector.models import ExpectationResult, ExpectationTrace
from src.models.configs.collector_configs import _ConfigLoaderOAEV
from src.models.configs.config_loader import ConfigLoader, ConfigLoaderCollector
from src.models.configs.elastic_configs import _ConfigLoaderElasticSecurity
from src.services.models import ElasticAlert, ElasticSearchCriteria


class ConfigLoaderOAEVFactory(ModelFactory[_ConfigLoaderOAEV]):
    """Factory for OpenAEV configuration.

    Creates test instances of OpenAEV configuration with required
    environment variables automatically set.
    """

    __check_model__ = False

    @classmethod
    def build(cls, **kwargs):
        """Build the model with required environment variables set.

        Args:
            **kwargs: Additional keyword arguments for model creation.

        Returns:
            _ConfigLoaderOAEV instance with test configuration.

        """
        os.environ["OPENAEV_URL"] = "https://test-openaev.example.com"
        os.environ["OPENAEV_TOKEN"] = "test-openaev-token-12345"  # noqa: S105
        return super().build(**kwargs)


class ConfigLoaderElasticSecurityFactory(ModelFactory[_ConfigLoaderElasticSecurity]):
    """Factory for Elastic Security configuration.

    Creates test instances of Elastic Security configuration with required
    environment variables automatically set.
    """

    __check_model__ = False

    @classmethod
    def build(cls, **kwargs):
        """Build the model with required environment variables set.

        Args:
            **kwargs: Additional keyword arguments for model creation.

        Returns:
            _ConfigLoaderElasticSecurity instance with test configuration.

        """
        os.environ["ELASTIC_URL"] = "http://test-elastic.example.com:9200"
        os.environ["ELASTIC_API_KEY"] = "test-api-key"  # noqa: S105
        return super().build(**kwargs)


class ConfigLoaderCollectorFactory(ModelFactory[ConfigLoaderCollector]):
    """Factory for Collector configuration.

    Creates test instances of collector configuration with auto-generated
    UUIDs and sensible defaults.
    """

    __check_model__ = False

    id = Use(lambda: f"elastic-security--{uuid.uuid4()}")
    name = "Elastic Security"


class ConfigLoaderFactory(ModelFactory[ConfigLoader]):
    """Factory for main configuration.

    Creates complete test configuration instances combining OpenAEV,
    collector, and Elastic Security settings using subfactories.
    """

    __check_model__ = False

    openaev = Use(ConfigLoaderOAEVFactory.build)
    collector = Use(ConfigLoaderCollectorFactory.build)
    elastic_security = Use(ConfigLoaderElasticSecurityFactory.build)


class ElasticSearchCriteriaFactory(ModelFactory[ElasticSearchCriteria]):
    """Factory for ElasticSearchCriteria.

    Creates test instances of Elastic search criteria with
    realistic implant process names and date ranges for queries.
    """

    __check_model__ = False

    parent_process_names = Use(
        lambda: [
            "oaev-implant-84895827-81b8-4427-a8f7-0ed492d26b03-agent-9ad2d6e3-e81b-4613-bd8a-727b8da57cb1"
        ]
    )
    start_date = Use(
        lambda: (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat() + "Z"
    )
    end_date = Use(
        lambda: (datetime.now(timezone.utc) + timedelta(microseconds=1)).isoformat()
        + "Z"
    )


class ElasticAlertFactory(ModelFactory[ElasticAlert]):
    """Factory for Elastic Security alerts.

    Creates test instances of Elastic alert objects with
    realistic process names and alert metadata.
    """

    __check_model__ = False

    time = Use(lambda: datetime.now(timezone.utc).isoformat() + "Z")
    host_name = Use(lambda: f"dst-host-{uuid.uuid4().hex[:8]}")
    rule_name = Use(lambda: f"Test Security Rule {uuid.uuid4().hex[:8]}")
    event_type = Use(lambda: ["start"])


class ExpectationResultFactory(ModelFactory[ExpectationResult]):
    """Factory for ExpectationResult.

    Creates test instances of expectation processing results with
    valid expectation IDs and configurable validation status.
    """

    __check_model__ = False

    expectation_id = Use(lambda: str(uuid.uuid4()))
    is_valid = True
    error_message = None
    matched_alerts = Use(lambda: [])


class ExpectationTraceFactory(ModelFactory[ExpectationTrace]):
    """Factory for ExpectationTrace.

    Creates test instances of expectation traces for OpenAEV
    with properly formatted trace data.
    """

    __check_model__ = False

    inject_expectation_trace_expectation = Use(lambda: str(uuid.uuid4()))
    inject_expectation_trace_source_id = Use(
        lambda: f"elastic-security--{uuid.uuid4()}"
    )
    inject_expectation_trace_alert_name = "Elastic Security Detection Alert"
    inject_expectation_trace_alert_link = Use(
        lambda: f"http://test-elastic.example.com:9200/app/security/alerts?id=test-{uuid.uuid4().hex[:8]}"
    )
    inject_expectation_trace_date = Use(
        lambda: datetime.now(timezone.utc).isoformat() + "Z"
    )


# Mock Objects Factory
class MockObjectsFactory:
    """Factory for creating mock objects.

    Provides static methods for creating various mock objects
    used throughout the test suite.
    """

    @staticmethod
    def create_mock_client_api():
        """Create mock Elastic Security client API.

        Returns:
            Mock ElasticSecurityClientAPI instance with basic attributes set.

        """
        mock_client = Mock()
        mock_client.base_url = "http://test-elastic.example.com:9200"
        mock_client.session = Mock()
        mock_client.session.headers = {}
        return mock_client

    @staticmethod
    def create_mock_detection_helper(match_result: bool = True):
        """Create mock detection helper.

        Args:
            match_result: Whether the helper should return matches (default True).

        Returns:
            Mock OpenAEVDetectionHelper instance.

        """
        mock_helper = Mock()
        mock_helper.match_alert_elements.return_value = match_result
        return mock_helper

    @staticmethod
    def create_mock_expectation(
        expectation_type: str = "detection", expectation_id: str = None
    ):
        """Create mock expectation for testing.

        Args:
            expectation_type: Type of expectation ("detection" only for Elastic).
            expectation_id: Optional custom expectation ID.

        Returns:
            Mock expectation object with required attributes.

        """
        mock_expectation = Mock()
        mock_expectation.inject_expectation_id = expectation_id or str(uuid.uuid4())
        mock_expectation.inject_expectation_signatures = []
        mock_expectation.expectation_type = expectation_type
        return mock_expectation

    @staticmethod
    def create_mock_session():
        """Create mock requests session.

        Returns:
            Mock requests.Session instance with headers attribute.

        """
        mock_session = Mock()
        mock_session.headers = {"Authorization": "ApiKey test-api-key"}
        return mock_session


# Test Data Factory
class TestDataFactory:
    """Factory for creating essential test data.

    Provides static methods for creating complex test data structures
    that simulate real-world scenarios.
    """

    @staticmethod
    def create_expectation_signatures(
        signature_type: str = "parent_process_name", signature_value: str = None
    ) -> List[Dict[str, Any]]:
        """Create expectation signatures.

        Args:
            signature_type: Type of signature to create.
            signature_value: Optional custom signature value.

        Returns:
            List of signature dictionaries for testing.

        """
        if signature_value is None:
            signature_value = f"test-{signature_type}-{uuid.uuid4().hex[:8]}"

        return [{"type": signature_type, "value": signature_value}]

    @staticmethod
    def create_oaev_detection_data() -> List[Dict[str, Any]]:
        """Create OAEV detection data for process-based matching.

        Returns:
            List of OAEV-formatted detection data dictionaries.

        """
        return [
            {
                "parent_process_name": {
                    "type": "simple",
                    "data": "oaev-implant-84895827-81b8-4427-a8f7-0ed492d26b03-agent-9ad2d6e3-e81b-4613-bd8a-727b8da57cb1.exe",
                },
            }
        ]


# Helper functions
def create_test_config(**overrides) -> ConfigLoader:
    """Create test configuration.

    Args:
        **overrides: Configuration values to override defaults.

    Returns:
        ConfigLoader instance with test configuration.

    """
    return ConfigLoaderFactory.build(**overrides)


def create_test_elastic_alerts(count: int = 1):
    """Create test Elastic Security alerts.

    Args:
        count: Number of alerts to create (default 1).

    Returns:
        List of ElasticAlert instances with test data.

    """
    return [
        ElasticAlertFactory.build(
            implant_process_name="oaev-implant-84895827-81b8-4427-a8f7-0ed492d26b03-agent-9ad2d6e3-e81b-4613-bd8a-727b8da57cb1.exe",
            host_name="dst-bumblebee",
            event_type=["start"],
        )
        for _ in range(count)
    ]


def create_test_search_criteria(**overrides) -> ElasticSearchCriteria:
    """Create test search criteria.

    Args:
        **overrides: Criteria values to override defaults.

    Returns:
        ElasticSearchCriteria instance with test configuration.

    """
    return ElasticSearchCriteriaFactory.build(**overrides)
