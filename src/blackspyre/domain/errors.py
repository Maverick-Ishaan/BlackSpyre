"""Typed error hierarchy for BlackSpyre domain and boundary failures."""


class BlackSpyreError(Exception):
    """Base error for all BlackSpyre domain and boundary exceptions."""


class ConfigurationError(BlackSpyreError):
    """Raised when configuration loading or validation fails (fail closed)."""


class SchemaValidationError(BlackSpyreError):
    """Raised when a telemetry event or contract payload violates its schema."""


class SecretStoreError(BlackSpyreError):
    """Base error for SecretStore operations."""


class SecretStoreUnavailableError(SecretStoreError):
    """Raised when a required protected secret backend is unavailable."""


class PrivilegeBoundaryError(BlackSpyreError):
    """Raised when an operation attempts to violate a privilege boundary."""
