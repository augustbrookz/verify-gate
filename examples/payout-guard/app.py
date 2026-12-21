"""A payout service behind the guard (reference), as WSGI middleware: it runs under any WSGI server.

Every request to the wrapped application first passes the guard; the application runs only when it says proceed, and
finds the payment and its rail idempotency key in the environ. The rail's credential belongs in that application alone.
"""
import io
import json

from xyntherium_gate_executor import guard_payout


class PayoutGuard:
    def __init__(self, app, audience, api_key, **options):
        self.app, self.audience, self.api_key, self.options = app, audience, api_key, options

    def __call__(self, environ, start_response):
        def answer(status, body):
            start_response(status, [("content-type", "application/json")])
            return [json.dumps(body).encode("utf-8")]

        try:
            raw = environ["wsgi.input"].read(int(environ.get("CONTENT_LENGTH") or 0))
            body = json.loads(raw.decode("utf-8"))
            token, payout, action = body["token"], body["payout"], body["action"]
        except (ValueError, KeyError, TypeError):
            return answer("400 Bad Request", {"error": "bad_request"})
        g = guard_payout(token, payout, action, self.audience, self.api_key, **self.options)
        if not g["proceed"]:
            return answer("503 Service Unavailable" if g["retry"] else "409 Conflict", {"sent": False, "reason": g["reason"]})
        environ["xyntherium.payment_id"] = g["payment_id"]
        environ["xyntherium.rail_idempotency_key"] = g["rail_idempotency_key"]
        environ["wsgi.input"] = io.BytesIO(raw)
        return self.app(environ, start_response)
