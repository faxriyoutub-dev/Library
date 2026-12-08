class DevDoctorError(Exception):
    """An error with a safe, user-facing message."""


class ConfigurationError(DevDoctorError):
    """Configuration is invalid or cannot be safely read."""


class OperationError(DevDoctorError):
    """An operation could not be completed safely."""
