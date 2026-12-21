"""Settlement events, from your own systems to Xyntherium's gate. You run this; we never see a bank, card or wallet credential.

  from_stripe(event)            one Stripe webhook event (refunds and payouts) as a settlement event, or None to ignore it
  from_record(record, map)      one row or JSON object from your bank, by your own column names
  parse_csv(text)               a statement file as records for from_record
  send_event(event, ...)        signed with your event key and sent; retried on a network failure or a 5xx
  StripeForwarder(...)          call it with (raw_body, signature_header) from your webhook route

An event says what the rail did. It never allows a payment. Nothing here guesses: a status, currency or amount it doesn't
know is an error, so a row is never skipped in silence. Python 3.9 or later, standard library only. The JavaScript version
beside it gives the same answers and explains each step.
"""
import csv
import hashlib
import hmac
import io
import json
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

MINOR_UNITS = {
    **dict.fromkeys("USD EUR GBP CAD AUD NZD CHF SEK NOK DKK PLN CZK HUF RON SGD HKD CNY INR MXN BRL ZAR ILS AED SAR TRY PHP THB MYR IDR NGN KES EGP COP ARS PEN".split(), 2),
    **dict.fromkeys("JPY KRW VND CLP ISK UGX".split(), 0),
    **dict.fromkeys("KWD BHD OMR JOD TND".split(), 3),
    **dict.fromkeys("USDC EURC".split(), 6),
}
VERSION = {"SUBMITTED": 1, "SETTLED": 2, "FAILED": 3, "RETURNED": 4}


class MappingError(ValueError):
    pass


def to_minor(amount, currency, decimal="."):
    if currency not in MINOR_UNITS:
        raise MappingError(f"currency {currency!r} is not one the gate knows")
    group = "." if decimal == "," else ","
    s = str(amount).strip()
    m = re.fullmatch(rf"([0-9]+|[0-9]{{1,3}}(?:{re.escape(group)}[0-9]{{3}})+)(?:{re.escape(decimal)}([0-9]+))?", s, re.ASCII)
    if not m:
        raise MappingError(f"amount {s!r} is not a plain amount above zero")
    units = MINOR_UNITS[currency]
    fraction = (m.group(2) or "").rstrip("0")
    if len(fraction) > units:
        raise MappingError(f"amount {s!r} has more decimals than {currency} has")
    return (m.group(1).replace(group, "") + fraction.ljust(units, "0")).lstrip("0") or "0"


def _when(v):
    s = str(v if v is not None else "").strip()
    iso = f"{s}T00:00:00Z" if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s, re.ASCII) else s
    # The hour and the zone are checked here: whether fromisoformat takes 24:00 depends on the Python version.
    try:
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T([01]\d|2[0-3]):\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]([01]\d|2[0-3]):[0-5]\d)", iso, re.ASCII):
            raise ValueError
        datetime.fromisoformat(re.sub(r"\.\d+", "", iso).replace("Z", "+00:00"))
    except ValueError:
        raise MappingError(f"time {s!r} needs to be YYYY-MM-DD, or ISO 8601 with a zone") from None
    return iso


# --- Stripe -----------------------------------------------------------------------------------------------------------


def _whole(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def _stripe_minor(amount, currency):
    # ISK and UGX have no decimals, and Stripe still sends them times 100. Three-decimal currencies are refused, not guessed.
    if not _whole(amount):
        raise MappingError("the Stripe amount is not a whole number")
    if currency not in MINOR_UNITS:
        raise MappingError(f"currency {currency!r} is not one the gate knows")
    if MINOR_UNITS[currency] == 3:
        raise MappingError(f"{currency} has three decimals: map its amount yourself")
    if currency not in ("ISK", "UGX"):
        return str(amount)
    if amount % 100:
        raise MappingError(f"a {currency} amount from Stripe is a multiple of 100")
    return str(amount // 100)


_REFUND = {"pending": "SUBMITTED", "requires_action": "SUBMITTED", "succeeded": "SETTLED", "failed": "FAILED", "canceled": "FAILED"}
_PAYOUT = {"pending": "SUBMITTED", "in_transit": "SUBMITTED", "paid": "SETTLED", "failed": "FAILED", "canceled": "FAILED"}


def from_stripe(event):
    kind, _, what = str(event.get("type") or "").partition(".")
    states = {"refund": _REFUND, "payout": _PAYOUT}.get(kind)
    if states is None or what == "reconciliation_completed":
        return None
    data = event.get("data") or {}
    if what == "updated" and "status" not in (data.get("previous_attributes") or {}):
        return None
    o = data.get("object") or {}
    if not isinstance(o.get("id"), str) or o.get("status") not in states:
        raise MappingError(f"Stripe {kind} status {o.get('status')!r} is not one this knows")
    if not _whole(event.get("created")):
        raise MappingError("the Stripe event has no created time")
    currency = str(o.get("currency")).upper()
    amount = _stripe_minor(o.get("amount"), currency)
    md = o.get("metadata") or {}
    state = states[o["status"]]
    source = (o.get("charge") or o.get("payment_intent")) if kind == "refund" else o.get("destination")
    out = {
        "rail": "card_psp" if kind == "refund" else "bank_payout",
        "provider": "stripe",
        "provider_payment_id": o["id"],
        "version": VERSION[state],
        "state": state,
        "currency": currency,
        "amount_minor": amount,
        "occurred_at": datetime.fromtimestamp(event["created"], timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "payee": md.get("xyn_payee") or f"stripe:{source or o['id']}",
    }
    for name in ("reference", "decision_id", "payment_id"):
        if md.get(f"xyn_{name}"):
            out[name] = md[f"xyn_{name}"]
    return out


def stripe_signed(raw_body, header, secret, now=None):
    """Whether Stripe signed these exact bytes in the last five minutes. raw_body: bytes."""
    parts = [p.strip().partition("=")[::2] for p in str(header or "").split(",")]
    t = next((v for k, v in parts if k == "t"), "")
    if not secret or not re.fullmatch(r"[0-9]+", t, re.ASCII) or abs((time.time() if now is None else now) - int(t)) > 300:
        return False
    want = hmac.new(secret.encode(), t.encode() + b"." + raw_body, hashlib.sha256).hexdigest()
    return any(k == "v1" and v.isascii() and hmac.compare_digest(v, want) for k, v in parts)


class StripeForwarder:
    """Answer Stripe with result["status"], and log result["problem"] when there is one."""

    def __init__(self, webhook_secret, **send):
        self.webhook_secret, self.send = webhook_secret, send

    def __call__(self, raw_body, signature_header):
        now = self.send.get("now")
        if not stripe_signed(raw_body, signature_header, self.webhook_secret, now() if now else None):
            return {"status": 400, "problem": "not signed by Stripe"}
        try:
            event = from_stripe(json.loads(raw_body))
        except MappingError as e:
            # 500: Stripe keeps the event and shows it as failing, so a payment we couldn't read isn't lost.
            return {"status": 500, "problem": str(e)}
        except (ValueError, AttributeError):
            return {"status": 500, "problem": "the body is not JSON"}
        if event is None:
            return {"status": 200, "ignored": True}
        r = send_event(event, **self.send)
        if r["ok"]:
            return {"status": 200, "outcome": r["outcome"]}
        return {"status": 503 if r["retry"] else 200, "problem": f"{r['code']}: {r['message']}"}


# --- banks and anything else ------------------------------------------------------------------------------------------


def _at(record, path):
    if path in record:
        return record[path]
    for k in path.split("."):
        if not isinstance(record, dict) or k not in record:
            return None
        record = record[k]
    return record


def from_record(record, map):
    """map: the same shape as in settlement-events.mjs."""
    fields = map["fields"]

    def get(name):
        v = _at(record, fields[name]) if name in fields else None
        return "" if v is None else str(v).strip()

    def need(name):
        v = get(name)
        if not v:
            raise MappingError(f"{name} ({fields.get(name)!r}) is empty")
        return v

    status = need("status")
    if status not in map["states"]:
        raise MappingError(f"status {status!r} is not in your map")
    state = map["states"][status]
    if state is None:
        return None
    if state not in VERSION:
        raise MappingError(f"your map gives {status!r} the state {state!r}, which is not one of {', '.join(VERSION)}")
    currency = (map.get("currency") or need("currency")).upper()
    out = {
        "rail": map["rail"],
        "provider": map["provider"],
        "provider_payment_id": need("provider_payment_id"),
        "version": VERSION[state],
        "state": state,
        "currency": currency,
        "amount_minor": to_minor(need("amount"), currency, map.get("decimal", ".")),
        "occurred_at": _when(need("occurred_at")),
        "payee": need("payee"),
    }
    for name in ("reference", "decision_id", "payment_id"):
        if get(name):
            out[name] = get(name)
    return out


def parse_csv(text, delimiter=","):
    try:
        rows = [r for r in csv.reader(io.StringIO(text.lstrip("\ufeff"), newline=""), delimiter=delimiter, strict=True) if len(r) > 1 or (r and r[0].strip())]
    except csv.Error as e:
        raise MappingError(f"the file could not be read: {e}") from None
    if not rows:
        return []
    names = [h.strip() for h in rows[0]]
    if len(set(names)) != len(names):
        raise MappingError("two columns have the same name")
    for i, r in enumerate(rows[1:]):
        if len(r) != len(names):
            raise MappingError(f"row {i + 2} has {len(r)} fields, and the header has {len(names)}")
    return [dict(zip(names, r)) for r in rows[1:]]


# --- sending ----------------------------------------------------------------------------------------------------------


def sign_event(secret, timestamp, body):
    return "v1=" + hmac.new(secret.encode(), f"{timestamp}.{body}".encode(), hashlib.sha256).hexdigest()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _post(url, body, headers, timeout):
    """(status, text). A redirect is an answer, never followed."""
    req = urllib.request.Request(url, data=body.encode(), headers=headers, method="POST")
    try:
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def send_event(event, key_id, secret, url="https://www.xyntherium.com/v1/exposure/events", post=_post, now=time.time, attempts=3, pause=0.5, timeout=10):
    """{"ok": True, "outcome"} or {"ok": False, "retry", "code", "message"}. Sending the same event twice changes nothing."""
    body = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
    last = {"ok": False, "retry": True, "code": "network", "message": "the gate could not be reached"}
    for i in range(attempts):
        if i:
            time.sleep(pause * 2 ** (i - 1))
        timestamp = str(int(now()))
        try:
            status, text = post(url, body, {"content-type": "application/json", "xyn-event-key": key_id, "xyn-event-timestamp": timestamp, "xyn-event-signature": sign_event(secret, timestamp, body)}, timeout)
        except OSError:
            last = {"ok": False, "retry": True, "code": "network", "message": "the gate could not be reached"}
            continue
        try:
            b = json.loads(text)
        except ValueError:
            b = None
        b = b if isinstance(b, dict) else {}
        if status == 200 and isinstance(b.get("outcome"), str):
            return {"ok": True, "outcome": b["outcome"], "finding": b.get("finding"), "payment_id": b.get("payment_id")}
        e = b.get("error") if isinstance(b.get("error"), dict) else {}
        last = {"ok": False, "retry": status >= 500 or status in (200, 429), "code": e.get("code") or f"http_{status}", "message": e.get("message") or "the gate’s answer could not be read"}
        if not last["retry"]:
            return last
    return last
