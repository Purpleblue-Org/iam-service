from http.client import responses

from rest_framework.exceptions import APIException
from rest_framework.views import exception_handler

ERROR_CODES = {
    400: "validation_error",
    401: "authentication_required",
    403: "permission_denied",
    404: "not_found",
    405: "method_not_allowed",
    409: "conflict",
    415: "unsupported_media_type",
    429: "rate_limit_exceeded",
    503: "dependency_unavailable",
}


def api_exception_handler(exc, context):
    response = exception_handler(exc, context)
    if response is None:
        return None
    code = ERROR_CODES.get(response.status_code, "request_failed")
    request = context.get("request")
    response["X-Error-Code"] = code
    response.data = {
        "code": code,
        "message": responses.get(response.status_code, "Request failed"),
        "requestId": getattr(request, "request_id", ""),
        "request_id": getattr(request, "request_id", ""),
        "errors": response.data,
    }
    return response


class Conflict(APIException):
    status_code = 409
    default_detail = "The requested operation conflicts with the current resource state."
    default_code = "conflict"
