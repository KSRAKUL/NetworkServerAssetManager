class AppError(Exception):
    """An expected problem with a message that is safe to show to the user."""

    def __init__(self, message, status=400, code="invalid_request", details=None):
        super().__init__(message)
        self.message, self.status, self.code, self.details = message, status, code, details


def not_found(what):
    return AppError(f"{what} was not found.", 404, "not_found")


def conflict(message):
    return AppError(message, 409, "conflict")


def forbidden(message="Your role does not allow this action."):
    return AppError(message, 403, "forbidden")
