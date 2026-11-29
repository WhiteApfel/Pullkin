class PullkinError(Exception):
    """Base exception for all Pullkin errors."""

    def __init__(self, message: str):
        self.message = message
        super().__init__(message)


class PullkinResponseError(PullkinError):
    """Raised when Google/Firebase HTTP endpoints return an error or invalid payload."""

    def __init__(self, message: str):
        super().__init__(message)


class PullkinRegistrationRetriesError(PullkinError):
    """Raised when `register()` exhausts all retry attempts.

    Attributes:
        errors: List of [`PullkinResponseError`][pullkin.exceptions.PullkinResponseError]
            instances collected from each failed attempt.
    """

    def __init__(self, message: str, errors: list[PullkinResponseError]):
        super().__init__(message)
        self.errors = errors


class PullkinStreamError(PullkinError):
    """Raised on MCS stream errors such as login failure, unexpected EOF, or server close."""

    def __init__(self, message: str):
        super().__init__(message)
