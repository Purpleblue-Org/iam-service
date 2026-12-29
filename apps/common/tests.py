from django.http import HttpResponse
from django.test import RequestFactory, SimpleTestCase
from rest_framework.exceptions import NotFound, ValidationError

from apps.common.exceptions import api_exception_handler
from apps.common.middleware import RequestIdMiddleware, request_id_context


class CorrelationTests(SimpleTestCase):
    def test_request_response_context_share_id_and_context_is_reset(self):
        for supplied in ("trace-from-gateway:123", "x" * 128, "invalid id", ""):
            request = RequestFactory().get("/", HTTP_X_REQUEST_ID=supplied)

            def handler(request):
                self.assertEqual(request.request_id, request.headers["X-Request-ID"])
                self.assertEqual(request.request_id, request_id_context.get())
                return HttpResponse()

            response = RequestIdMiddleware(handler)(request)
            if supplied and " " not in supplied:
                self.assertEqual(response["X-Request-ID"], supplied)
            self.assertEqual(request_id_context.get(), "-")

    def test_error_envelope_is_always_applied(self):
        request = RequestFactory().get("/")
        response = api_exception_handler(
            ValidationError({"email": "Invalid"}), {"request": request}
        )
        self.assertIn("email", response.data["errors"])
        self.assertEqual(response.data["code"], "validation_error")
        self.assertIn("message", response.data)
        self.assertEqual(response["X-Error-Code"], "validation_error")
        request = RequestFactory().get("/")
        request.request_id = "trace-123"
        response = api_exception_handler(NotFound(), {"request": request})
        self.assertEqual(response.data["code"], "not_found")
        self.assertEqual(response.data["request_id"], "trace-123")
        self.assertEqual(response.data["requestId"], "trace-123")
