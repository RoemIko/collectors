"""Core collector."""

import os

from pyoaev.daemons import CollectorDaemon  # type: ignore[import-untyped]
from pyoaev.helpers import OpenAEVDetectionHelper  # type: ignore[import-untyped]

# NOTE: ElasticSecurityExpectationService / ElasticSecurityTraceService are
# imported lazily inside ``_setup`` to avoid a circular import. The service
# package (``src.services``) eagerly imports the service modules, which import
# ``src.collector.models``; that import triggers ``src.collector.__init__``
# (importing this module), so importing the services at module load time would
# deadlock the package initialization.
from src.services.utils import ElasticSecurityConfig

from .exception import (
    CollectorConfigError,
    CollectorProcessingError,
    CollectorSetupError,
)
from .expectation_handler import GenericExpectationHandler
from .expectation_manager import GenericExpectationManager

LOG_PREFIX = "[Collector]"
COLLECTOR_TYPE = "openaev_elastic_security"


class Collector(CollectorDaemon):  # type: ignore[misc]
    """Generic Collector using service provider pattern.

    This collector is use-case agnostic and works with any service provider.
    """

    def __init__(self) -> None:
        """Initialize the collector.

        Raises:
            CollectorConfigError: If collector initialization fails.

        """
        try:
            self.config = ElasticSecurityConfig()
            self.config_instance = self.config.load

            super().__init__(
                configuration=self.config_instance.to_daemon_config(),
                callback=self._process_callback,
                collector_type=COLLECTOR_TYPE,
            )

            self.logger.info(  # type: ignore[has-type]
                f"{LOG_PREFIX} Elastic Security Collector initialized successfully"
            )

        except Exception as err:
            import logging

            logging.basicConfig(level=logging.ERROR)
            self.logger = logging.getLogger(__name__)
            self.logger.error(f"{LOG_PREFIX} Failed to initialize collector: {err}")
            raise CollectorConfigError(
                f"Failed to initialize the collector: {err}"
            ) from err

    def _setup(self) -> None:
        """Set up the collector.

        Initializes Elastic Security services, expectation handler, expectation manager,
        and OpenAEV detection helper. Sets up the collector for processing expectations.

        Raises:
            CollectorSetupError: If collector setup fails.

        """
        try:
            self.logger.info(f"{LOG_PREFIX} Starting collector setup...")

            super()._setup()

            self.logger.debug(f"{LOG_PREFIX} Initializing Elastic Security services...")

            from src.services.expectation_service import (
                ElasticSecurityExpectationService,
            )
            from src.services.trace_service import ElasticSecurityTraceService

            self.elastic_service = ElasticSecurityExpectationService(
                self.config_instance
            )

            self.trace_service = ElasticSecurityTraceService(self.config_instance)

            self.expectation_handler = GenericExpectationHandler(self.elastic_service)

            self.expectation_manager = GenericExpectationManager(
                oaev_api=self.api,
                collector_id=self.get_id(),
                expectation_handler=self.expectation_handler,
                trace_service=self.trace_service,
            )

            supported_signatures = self.elastic_service.get_supported_signatures()
            self.oaev_detection_helper = OpenAEVDetectionHelper(
                logger=self.logger,
                relevant_signatures_types=supported_signatures,
            )

            self.logger.info(f"{LOG_PREFIX} Collector setup completed successfully")
            self.logger.info(
                f"{LOG_PREFIX} Supported signatures: {[sig.value for sig in supported_signatures]}"
            )

            service_info = self.elastic_service.get_service_info()
            self.logger.debug(f"{LOG_PREFIX} Service info: {service_info}")

        except Exception as err:
            self.logger.error(f"{LOG_PREFIX} Collector setup failed: {err}")
            raise CollectorSetupError(f"Failed to setup the collector: {err}") from err

    def _process_callback(self) -> None:
        """Process the callback for expectation processing.

        Executes a single processing cycle, handling expectations through the
        expectation manager and logging results. Handles keyboard interrupts
        and system exits gracefully.

        Raises:
            CollectorProcessingError: If processing cycle fails.

        """
        try:
            self.logger.info(f"{LOG_PREFIX} Starting processing cycle...")
            self.logger.debug(
                f"{LOG_PREFIX} Processing expectations using Elastic Security services"
            )

            results = self.expectation_manager.process_expectations(
                detection_helper=self.oaev_detection_helper
            )

            self.logger.info(
                f"{LOG_PREFIX} Processing cycle completed: {results.processed} total, "
                f"{results.valid} valid, {results.invalid} invalid, "
                f"{results.skipped} skipped"
            )

        except (KeyboardInterrupt, SystemExit):
            self.logger.info(f"{LOG_PREFIX} Collector stopping...")
            os._exit(0)
        except Exception as e:
            self.logger.error(f"{LOG_PREFIX} Error during processing cycle: {str(e)}")
            raise CollectorProcessingError(f"Processing error: {str(e)}") from e
