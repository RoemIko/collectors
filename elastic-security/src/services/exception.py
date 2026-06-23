"""Exceptions for the Elastic Security collector services."""


class ElasticSecurityError(Exception):
    """Base error for Elastic Security collector."""


class ElasticSecurityValidationError(ElasticSecurityError):
    """Invalid input or configuration."""


class ElasticSecurityAPIError(ElasticSecurityError):
    """Elasticsearch API returned an error."""


class ElasticSecurityAuthenticationError(ElasticSecurityError):
    """Authentication with Elasticsearch failed."""


class ElasticSecurityNetworkError(ElasticSecurityError):
    """Network error talking to Elasticsearch."""


class ElasticSecurityQueryError(ElasticSecurityError):
    """Query construction or execution failed."""


class ElasticSecuritySessionError(ElasticSecurityError):
    """HTTP session could not be created."""


class ElasticSecurityDataConversionError(ElasticSecurityError):
    """Alert -> OAEV conversion failed."""


class ElasticSecurityServiceError(ElasticSecurityError):
    """Base error for Elastic Security service-layer operations."""


class ElasticSecurityConfigurationError(ElasticSecurityServiceError):
    """Service configuration error."""


class ElasticSecurityExpectationError(ElasticSecurityServiceError):
    """Error processing an expectation."""


class ElasticSecurityMatchingError(ElasticSecurityServiceError):
    """Error matching alerts against an expectation."""


class ElasticSecurityNoAlertsFoundError(ElasticSecurityServiceError):
    """No alerts were found for the search criteria."""


class ElasticSecurityNoMatchingAlertsError(ElasticSecurityServiceError):
    """Alerts were found but none matched the expectation."""
