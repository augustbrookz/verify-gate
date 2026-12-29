"""A payout service behind the guard (reference), as WSGI middleware: it runs under any WSGI server.

Every request to the wrapped application first passes the guard; the application runs only when it says proceed, and
finds the payment and its rail idempotency key in the environ. The rail's credential belongs in that application alone.

CORRECTED December 29, 2026. The version before (public since December 21) could say "not sent" of a payment the rail had
made. If you copied it, read README.md in this folder.

"sent" is true when the rail took the payment, false when nothing was sent, and null while nobody can say. On null, look
at the rail before you ask the gate for a new decision: this example keeps no record that could tell you.

What the wrapped application must do: pass the idempotency key on; say "sent": true only on a word of your rail's that
means it took the payment, and false only on one that means it made nothing; and raise on a timeout, a server error or a
word you don't know, before it starts its response. Then this answers that nobody can say.
"""
import io
import json
import sys
import traceback

from xyntherium_gate_executor import guard_payout

# The token was used, or its time is over, or the gate's answer was lost: an earlier call with it may have paid.
MAYBE = {"already_used", "expired", "spend_unanswered", "nonce_unavailable", "no_payment_record", "answer_mismatch", "epoch_changed", "token_not_issued"}
LOOK = "The rail may have this payment. Look for it there. Ask the gate for a new decision only once you know it was not paid."


class PayoutGuard:
    def __init__(self, app, audience, api_key, **options):
        self.app, self.audience, self.api_key, self.options = app, audience, api_key, options

    def __call__(self, environ, start_response):
        def answer(status, body, failure=None):
            headers = [("content-type", "application/json")]
            if failure:
                start_response(status, headers, failure)
            else:
                start_response(status, headers)
            return [json.dumps(body).encode("utf-8")]

        try:
            raw = environ["wsgi.input"].read(int(environ.get("CONTENT_LENGTH") or 0))
            body = json.loads(raw.decode("utf-8"))
            token, payout, action = body["token"], body["payout"], body["action"]
        except (ValueError, KeyError, TypeError):
            return answer("400 Bad Request", {"error": "bad_request"})
        g = guard_payout(token, payout, action, self.audience, self.api_key, **self.options)
        if not g["proceed"]:
            maybe = not g["retry"] and g["reason"] in MAYBE
            message = "%s %s" % (g["detail"], LOOK) if maybe else g["detail"]
            return answer("503 Service Unavailable" if g["retry"] else "409 Conflict", {"sent": None if maybe else False, "reason": g["reason"], "message": message, "retry": g["retry"]})
        environ["xyntherium.payment_id"] = g["payment_id"]
        environ["xyntherium.rail_idempotency_key"] = g["rail_idempotency_key"]
        environ["wsgi.input"] = io.BytesIO(raw)
        try:
            return self.app(environ, start_response)
        except Exception:
            # The token is spent, and the rail may have been asked. The payment may have been made: this is not "not sent".
            traceback.print_exc(file=environ["wsgi.errors"])
            return answer("202 Accepted", {"sent": None, "reason": "no_answer", "message": LOOK, "payment_id": g["payment_id"], "rail_idempotency_key": g["rail_idempotency_key"]}, sys.exc_info())
