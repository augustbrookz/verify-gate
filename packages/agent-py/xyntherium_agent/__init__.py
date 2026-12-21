"""
xyntherium_agent: ask the Xyntherium gate before an agent acts (gate hardening round 3, phase E).

    xnt = Xnt(api_key=os.environ["XYN_KEY"])
    r = xnt.execute({"principal": "agent:payouts", "action": "payout.send", "target": "vendor:7",
                     "parameters": {"amount": 400, "currency": "USD"}, "scope": ["payouts:vendor:7"]},
                    policy={"rules": [...]}, evidence=[{"id": "invoice_approved", "verify_action": "<receipt id>"}])
    if r["proceed"]:
        do_it(r["token"])  # the executor checks the token with xyntherium-gate-executor

    @gate(xnt, describe=lambda to, body: {...})       # any function, behind the gate
    def send_email(to, body): ...

The token is not enforcement: the component that performs the action must check it.

When the gate cannot decide (it answers UNAVAILABLE, a 503; or a network error, a timeout, any other 5xx), the same
question is asked again, with the same nonce and idempotency key, after a random wait that grows and is never shorter
than the gate's Retry-After. Asking again is safe, because asking runs nothing, and the gate gives one nonce one
decision. It stops after retry["attempts"] tries or retry["budget"] seconds of waiting, and a client-wide budget keeps
retries to about one in ten requests. If there is still no decision, NOTHING RUNS WITHOUT ONE (owner's decisions of
2026-12-08 and 2026-12-09): the answer is UNAVAILABLE, reason GATE_UNREACHABLE, and the action is held here. Then:
  - money movements and irreversible actions are held for a person and never replayed automatically
    (held_for_person() lists them; on_held_for_person tells you as they happen);
  - classes you name in `replayable` (reversible and low-risk, your call; money and irreversible-looking names
    raise) are queued in order. When the gate answers again, each gets a real decision, in order, with its original
    nonce, and runs only if that decision lets it. One that waited longer than max_hold (900 seconds by default, at
    most 3600) expires, HELD_EXPIRED, and never runs;
  - any other class is held for a person too.
The queue lives in this process: a restart drops it, and nothing it held ever runs. When the interpreter exits
normally with anything held, on_dropped is called with every held entry (or one warning is logged); a crash or a
signal that kills the process gives no notice, so keep on_held_for_person's entries in your own store if a person
must see them after a restart. There is no local fallback; an earlier fail_open option was removed, and passing it
raises.

On ESCALATE the gate asks a person. on_escalate(event) is called in this process with the full action, amounts and
payees included: the gate reads them to check rules and stores only their hashes (an allowed money movement's amount
is the one exception, kept with a hash of its counterparty for at most 30 days for its running total), so this is
where you show them to that person. event: {"decision_id", "action", "reasons", "resolve", "receipt_url", "mode", "answer_within_seconds"}.

The heartbeat: the client remembers when it last heard from the gate (any answer, or heartbeat(),
GET /v1/gate/heartbeat) and whether safe mode is on; heartbeat_state() reports it. It allows nothing.
Python 3.8+, standard library only.
"""
import atexit
import datetime
import functools
import json
import logging
import random
import re
import secrets
import time
import urllib.error
import urllib.request
import weakref

MONEY_CLASSES = ["charge", "escrow", "escrow_release", "payment", "payments", "payout", "refund", "transfer", "wire", "withdrawal"]
# Names that look irreversible: never replayable, whatever the configuration says.
IRREVERSIBLE = re.compile(r"^(delete|remove|purge|drop|destroy|erase|revoke|terminate|wire|transfer|withdraw)", re.I)
# The default and the ceiling for how long a queued action waits, in seconds (owner's decision of 2026-12-09: 15 minutes).
HOLD_LIMITS = {"default": 900.0, "max": 3600.0, "queue": 500}
# Asking again when the gate can't decide: tries in all, the most the wait before the second can be (it doubles), the most any
# wait can be unless the gate asks for longer, and all the waits together. Seconds.
RETRY = {"attempts": 4, "base": 0.25, "max": 5.0, "budget": 15.0}
# Retries a client may make beyond its requests: ten to start, and a tenth of one more for each request.
RETRY_TOKENS = {"most": 10.0, "per_request": 0.1}
# How long a person has to answer an ESCALATE before the gate no longer accepts their answer (the gate's own window).
ESCALATE_WINDOW_SECONDS = 24 * 3600
_log = logging.getLogger("xyntherium_agent")
# One exit hook for the module, over weak references: a client made per request is still freed.
_EXIT_WATCHED = weakref.WeakSet()


def _drop_all_on_exit():
    for x in list(_EXIT_WATCHED):
        x.drop_on_exit()


atexit.register(_drop_all_on_exit)


def is_replayable(action, replayable, parameters=None):
    """A named replayable class, and nothing in it looks like money or irreversible."""
    parts = re.split(r"[.:/]", action.lower())
    if parts[0] not in [c.lower() for c in replayable]:
        return False
    if any(p in MONEY_CLASSES or IRREVERSIBLE.match(p) for p in parts):
        return False
    # Parameters that carry an amount or a currency are a money movement, whatever the name says.
    if isinstance(parameters, dict) and ("amount" in parameters or "currency" in parameters):
        return False
    return True


def _class_of(action):
    return action.split(".")[0].lower()


class Xnt:
    def __init__(self, api_key, base_url="https://www.xyntherium.com", timeout=10, opener=None, heartbeat_max_age=60.0, clock=None,
                 replayable=(), max_hold=HOLD_LIMITS["default"], auto_replay=True, on_replayed=None, on_held_for_person=None,
                 on_escalate=None, on_dropped=None, retry=None, sleep=None, **removed):
        # Removed 2026-12-08 (owner's decision): no class fails open, so these are configuration errors, never ignored.
        for k in ("fail_open", "local_policy", "on_offline"):
            if removed.get(k):
                raise ValueError("%s was removed: every action class fails closed when the gate cannot be reached." % k)
        if removed.keys() - {"fail_open", "local_policy", "on_offline"}:
            raise TypeError("unexpected arguments: %s" % ", ".join(sorted(removed.keys() - {"fail_open", "local_policy", "on_offline"})))
        for c in replayable:
            if c.lower() in MONEY_CLASSES or IRREVERSIBLE.match(c):
                raise ValueError("%s cannot be replayable: money movements and irreversible actions stay held for a person." % c)
        if not (0 < float(max_hold) <= HOLD_LIMITS["max"]):
            raise ValueError("max_hold must be more than 0 and at most %d seconds (60 minutes)." % HOLD_LIMITS["max"])
        self.retry = dict(RETRY, attempts=1) if retry is False else dict(RETRY, **(retry or {}))
        r = self.retry
        if set(r) != set(RETRY) or not (isinstance(r["attempts"], int) and 1 <= r["attempts"] <= 10 and 0 < r["base"] <= r["max"] and 0 <= r["budget"] <= 120):
            raise ValueError("retry: attempts is 1 to 10, base more than 0 and at most max, and budget at most 120 seconds.")
        self._sleep, self._tokens = sleep or time.sleep, RETRY_TOKENS["most"]
        self.replayable, self.max_hold, self.auto_replay = list(replayable), float(max_hold), auto_replay
        self.on_replayed, self.on_held_for_person = on_replayed, on_held_for_person
        self.on_escalate, self.on_dropped = on_escalate, on_dropped
        self._queue, self._person, self._replaying = [], [], False
        self._exit_watched = False
        self.api_key, self.base_url, self.timeout = api_key, base_url, timeout
        self.opener = opener or urllib.request.urlopen
        self.heartbeat_max_age = float(heartbeat_max_age)
        self.clock = clock or (lambda: datetime.datetime.now(datetime.timezone.utc).timestamp())
        self.last_contact = None
        self.ttl = float("inf")
        self.safe_mode = False

    def heartbeat_state(self):
        max_age = min(self.heartbeat_max_age, self.ttl)
        fresh = self.last_contact is not None and self.clock() - self.last_contact <= max_age
        return {"fresh": fresh, "last_contact": self.last_contact, "safe_mode": self.safe_mode}

    def heartbeat(self):
        """GET /v1/gate/heartbeat once. A failure changes nothing but the age of the last contact."""
        req = urllib.request.Request(self.base_url + "/v1/gate/heartbeat", method="GET", headers={"authorization": "Bearer " + self.api_key})
        try:
            with self.opener(req, timeout=self.timeout) as res:
                status, j = res.status, json.loads(res.read().decode("utf-8") or "null")
        except (urllib.error.URLError, OSError, ValueError):
            return {"ok": False, "state": self.heartbeat_state()}
        if status >= 300 or not isinstance(j, dict) or j.get("object") != "gate.heartbeat":
            return {"ok": False, "state": self.heartbeat_state()}
        self.last_contact = self.clock()
        # Safe mode is believed off only when the answer says false in so many words.
        self.safe_mode = j.get("safe_mode") is not False
        ttl = j.get("ttl_seconds")
        if isinstance(ttl, (int, float)) and not isinstance(ttl, bool) and ttl > 0:
            self.ttl = float(ttl)
        self._recovered()
        return {"ok": True, "state": self.heartbeat_state()}

    def _post(self, path, body):
        req = urllib.request.Request(self.base_url + path, data=json.dumps(body).encode("utf-8"), method="POST", headers={"content-type": "application/json", "authorization": "Bearer " + self.api_key})
        self._after = None
        try:
            with self.opener(req, timeout=self.timeout) as res:
                self._after = self._retry_after(getattr(res, "headers", None))
                return res.status, json.loads(res.read().decode("utf-8") or "null")
        except urllib.error.HTTPError as e:
            self._after = self._retry_after(e.headers)
            try:
                return e.code, json.loads(e.read().decode("utf-8") or "null")
            except ValueError:
                return e.code, None

    @staticmethod
    def _retry_after(headers):
        try:
            v = float(headers.get("Retry-After"))
            return v if v >= 0 else None
        except (AttributeError, TypeError, ValueError):
            return None

    def _ask(self, path, body):
        """The same request until the gate decides, or the tries, the time or the client's retry budget run out."""
        self._tokens = min(RETRY_TOKENS["most"], self._tokens + RETRY_TOKENS["per_request"])
        left, n = self.retry["budget"], 1
        while True:
            self._after = None
            try:
                status, j = self._post(path, body)
            except (urllib.error.URLError, OSError, ValueError):
                status, j = None, None
            # 409 idempotency_in_progress: still deciding this very nonce, which an earlier try of ours can have started.
            err = j.get("error") if isinstance(j, dict) else None
            again = status is None or status >= 500 or (status == 409 and isinstance(err, dict) and err.get("code") == "idempotency_in_progress")
            if not again or n >= self.retry["attempts"] or self._tokens < 1:
                return status, j
            # Random all the way down, so clients that failed together don't come back together; on top of what the gate asked for.
            wait = (self._after or 0) + random.random() * min(self.retry["max"], self.retry["base"] * 2 ** (n - 1))
            if wait > left:
                return status, j
            left -= wait
            self._tokens -= 1
            n += 1
            self._sleep(wait)

    def execute(self, action, policy, evidence=None, records=None, nonce=None, run=None, **binding):
        """prepare -> ask the gate -> {"proceed", "decision", "mode", "reasons", "token", "receipt_url", "offline", "held"}.

        run(result) is what to do if a queued replay is later allowed (the decorators pass the call itself).

        idempotency_key= (keyword) is your own name for this one action, from your own record (an order id, a payment
        reference), so it survives a restart: send the same key every time you ask for the same action. Within 24 hours
        of an ALLOW the gate answers that decision again, with no new token, and "proceed" is False; "idempotency" says
        whether its token was spent. The same key with another action is refused (409 idempotency_key_conflict)."""
        n = nonce or secrets.token_hex(18)
        body = dict({"action": action, "nonce": n, "contract": policy}, **{k: v for k, v in (("evidence", evidence), ("records", records)) if v is not None})
        body.update({k: v for k, v in binding.items() if k in ("audience", "on_behalf_of", "limits", "post_conditions", "state", "idempotency_key") and v is not None})
        r = self._decide(body)
        if r is None:
            return self._hold(body, run)
        self._recovered()
        self._escalated(body["action"], r)
        return r

    def _escalated(self, action, r):
        """The gate answered ESCALATE: call on_escalate in this process with the action as sent. Never raises."""
        if r.get("decision") != "ESCALATE" or not self.on_escalate:
            return
        event = {"decision_id": r.get("decision_id"), "action": action, "reasons": r.get("reasons", []), "resolve": r.get("resolve", []),
                 "receipt_url": r.get("receipt_url"), "mode": r.get("mode"), "answer_within_seconds": ESCALATE_WINDOW_SECONDS}
        try:
            self.on_escalate(event)
        except Exception:  # noqa: BLE001 - the callback's own error is not the gate's answer
            pass

    def _watch_exit(self):
        """What is held lives in this process; a restart drops it (unchanged). Say so at exit."""
        if not self._exit_watched:
            self._exit_watched = True
            _EXIT_WATCHED.add(self)

    def drop_on_exit(self):
        """The exit hook: on_dropped(entries), or one warning, when anything is still held. Returns the entries."""
        dropped = [dict(q["entry"]) for q in self._queue] + [dict(e) for e in self._person]
        if not dropped:
            return dropped
        try:
            if self.on_dropped:
                self.on_dropped(dropped)
            else:
                _log.warning("this process is exiting with %d held action(s), dropped and never run: %s", len(dropped),
                             "; ".join("%s (%s, held for %s since %s)" % (d["id"], d["action"], "a person" if d["kind"] == "person" else "replay", d["held_at"]) for d in dropped))
        except Exception:  # noqa: BLE001 - exiting either way
            pass
        return dropped

    def _decide(self, body):
        """One gate request. None: unreachable (a network error, a timeout or a 5xx)."""
        status, j = self._ask("/v1/gate", body)
        if status is None or status >= 500:
            return None
        self.last_contact = self.clock()
        if not isinstance(j, dict) or status >= 400:
            err = (j or {}).get("error", {}) if isinstance(j, dict) else {}
            return {"proceed": False, "decision": "HOLD", "mode": "enforce", "reasons": [{"code": err.get("code", "http_%s" % status)}], "token": None, "receipt_url": None, "offline": None}
        shadow = j.get("mode") != "enforce"
        decision = j.get("decision")
        # The decision already made for this idempotency key: never proceed again, in any mode.
        again = j.get("idempotency") if j.get("replayed") is True and isinstance(j.get("idempotency"), dict) else None
        if again is not None:
            return {"proceed": False, "decision": decision, "decision_id": j.get("decision_id"), "resolve": j.get("resolve", []), "mode": "shadow" if shadow else "enforce", "reasons": [{"code": r.get("code"), "detail": r.get("detail")} for r in j.get("reasons", [])], "token": None, "receipt_url": j.get("receipt_url"), "offline": None, "idempotency": again}
        return {"proceed": True if shadow else (decision == "ALLOW" and bool(j.get("token"))), "decision": decision, "decision_id": j.get("decision_id"), "resolve": j.get("resolve", []), "mode": "shadow" if shadow else "enforce", "reasons": [{"code": r.get("code"), "detail": r.get("detail")} for r in j.get("reasons", [])], "token": j.get("token"), "receipt_url": j.get("receipt_url"), "offline": None}

    def _recovered(self):
        if self.auto_replay and self._queue and not self._replaying:
            self.replay_held()

    @staticmethod
    def _iso(t):
        return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).isoformat().replace("+00:00", "Z")

    def _held_result(self, code, held):
        return {"proceed": False, "decision": "UNAVAILABLE", "mode": "offline", "reasons": [{"code": code}], "token": None, "receipt_url": None, "offline": None, "held": held}

    def _hold(self, body, run):
        """The gate could not be reached, was slow, or failed: every class is held. Replayable ones are queued."""
        self._expire()
        self._watch_exit()
        action = body["action"]
        now = self.clock()
        name = action.get("action", "") if isinstance(action, dict) else ""
        entry_id = "held_%s" % body["nonce"]
        if is_replayable(name, self.replayable, action.get("parameters") if isinstance(action, dict) else None):
            if len(self._queue) >= HOLD_LIMITS["queue"]:
                return self._held_result("HOLD_QUEUE_FULL", None)
            entry = {"id": entry_id, "kind": "queued", "action": name, "held_at": self._iso(now), "expires_at": self._iso(now + self.max_hold)}
            self._queue.append({"entry": entry, "at": now, "body": body, "run": run})
            return self._held_result("GATE_UNREACHABLE", entry)
        entry = {"id": entry_id, "kind": "person", "action": name, "held_at": self._iso(now), "expires_at": None}
        self._person.append(entry)
        if self.on_held_for_person:
            try:
                self.on_held_for_person(entry)
            except Exception:  # noqa: BLE001 - a callback's failure must not change the hold
                pass
        return self._held_result("GATE_UNREACHABLE", entry)

    def _report(self, entry, result, outcome):
        if self.on_replayed:
            try:
                self.on_replayed(entry, result, outcome)
            except Exception:  # noqa: BLE001
                pass

    def _expire(self):
        """Queued actions that waited past the limit expire: HELD_EXPIRED, never run. Returns how many."""
        now, keep, gone = self.clock(), [], 0
        for q in self._queue:
            if now - q["at"] <= self.max_hold:
                keep.append(q)
                continue
            gone += 1
            self._report(q["entry"], self._held_result("HELD_EXPIRED", q["entry"]), {"ran": False})
        self._queue = keep
        return gone

    def replay_held(self):
        """Each queued action, oldest first, gets a real decision with its original nonce and runs only if allowed.
        Stops at the first one the gate still cannot answer, which keeps its place."""
        if self._replaying:
            return {"decided": 0, "ran": 0, "expired": 0, "remaining": len(self._queue)}
        self._replaying = True
        report = {"decided": 0, "ran": 0, "expired": 0, "remaining": 0}
        try:
            report["expired"] += self._expire()
            while self._queue:
                q = self._queue[0]
                if self.clock() - q["at"] > self.max_hold:
                    report["expired"] += self._expire()
                    continue
                r = self._decide(q["body"])
                if r is None:
                    break
                self._queue.pop(0)
                report["decided"] += 1
                r = dict(r, held=q["entry"])
                # A replayed action the gate now escalates: a person decides, as for any other.
                self._escalated(q["body"]["action"], r)
                outcome = {"ran": False}
                if r["proceed"] and q["run"] is not None:
                    try:
                        outcome = {"ran": True, "value": q["run"](r)}
                    except Exception as e:  # noqa: BLE001 - reported, not raised into an unrelated caller
                        outcome = {"ran": True, "error": e}
                    report["ran"] += 1
                self._report(q["entry"], r, outcome)
        finally:
            self._replaying = False
        report["remaining"] = len(self._queue)
        return report

    def held_queue(self):
        """The actions queued for replay, oldest first."""
        return [dict(q["entry"]) for q in self._queue]

    def held_for_person(self):
        """The actions held for a person: never replayed automatically."""
        return [dict(e) for e in self._person]

    def dismiss_held(self, entry_id):
        """Clear an action held for a person, after a person dealt with it. It does not run it."""
        n = len(self._person)
        self._person = [e for e in self._person if e["id"] != entry_id]
        return len(self._person) < n


def _refused(r):
    out = {"refused": True, "decision": r["decision"], "reasons": r["reasons"], "receipt_url": r["receipt_url"]}
    if r.get("held"):
        out["held"] = r["held"]
    return out


def gate(xnt, describe, refused=_refused):
    """Decorator: the function runs only when the gate says so. describe(*args, **kwargs) -> execute()'s arguments."""
    def wrap(fn):
        @functools.wraps(fn)
        def inner(*args, **kwargs):
            r = xnt.execute(run=lambda _d: fn(*args, **kwargs), **describe(*args, **kwargs))
            return fn(*args, **kwargs) if r["proceed"] else refused(r)
        return inner
    return wrap


def langgraph_node(xnt, node, describe, refused=_refused):
    """A LangGraph node (state, config=None) -> update, behind the gate. Refused: {"xyntherium": <decision>}."""
    def inner(state, config=None):
        # A node's update belongs to the run that called it: a refused node is not replayed into a later run.
        r = xnt.execute(**describe(state))
        return node(state, config) if r["proceed"] else {"xyntherium": refused(r)}
    return inner


def openai_agents_tool(xnt, fn, describe, refused=_refused):
    """Wrap the function you pass to the OpenAI Agents SDK's @function_tool: it runs only when the gate says so."""
    @functools.wraps(fn)
    def inner(*args, **kwargs):
        r = xnt.execute(run=lambda _d: fn(*args, **kwargs), **describe(*args, **kwargs))
        return fn(*args, **kwargs) if r["proceed"] else json.dumps(refused(r))
    return inner


def mcp_tool(xnt, handler, describe, refused=_refused):
    """MCP middleware: ask the gate before an MCP tool handler runs; when it must not, an MCP error result."""
    @functools.wraps(handler)
    def inner(args, extra=None):
        d = describe(args)
        r = xnt.execute(d["action"], d.get("policy"), run=lambda dec: handler(args, extra, dec["token"]), **{k: v for k, v in d.items() if k not in ("action", "policy")})
        if not r["proceed"]:
            codes = ", ".join(x.get("code") or "" for x in r["reasons"]) or "no reason given"
            return {"isError": True, "content": [{"type": "text", "text": "Not run: the gate answered %s (%s)." % (r["decision"], codes)}], "structuredContent": refused(r)}
        return handler(args, extra, r["token"])
    return inner
