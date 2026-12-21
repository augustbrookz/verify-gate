"""Tests for xyntherium_agent with a fake gate (no network). python3 -I packages/agent-py/tests/test_agent.py"""
import io
import json
import os
import sys
import urllib.error

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from xyntherium_agent import mcp_tool, Xnt, gate, langgraph_node, openai_agents_tool  # noqa: E402


class Res:
    def __init__(self, status, body):
        self.status, self._b = status, json.dumps(body).encode()

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def answering(body, status=200, seen=None):
    def opener(req, timeout=None):
        if seen is not None:
            seen.append(json.loads(req.data.decode()))
        if status >= 400:
            raise urllib.error.HTTPError(req.full_url, status, "x", {}, io.BytesIO(json.dumps(body).encode()))
        return Res(status, body)
    return opener


def down(req, timeout=None):
    raise urllib.error.URLError("refused")


def heartbeat_then_down(**hb):
    def opener(req, timeout=None):
        if req.full_url.endswith("/v1/gate/heartbeat"):
            return Res(200, dict({"object": "gate.heartbeat", "ttl_seconds": 60, "safe_mode": False}, **hb))
        raise urllib.error.URLError("refused")
    return opener


def Once(*a, **k):
    """A client that asks once: what it does with no decision, without the retries (they are at the end)."""
    return Xnt(*a, **dict({"retry": False}, **k))


A = {"principal": "agent:a", "action": "email.send", "target": "t", "parameters": {"amount": 10}, "scope": ["s"]}
seen = []
r = Once("k", opener=answering({"decision": "HOLD", "mode": "shadow", "reasons": [{"code": "evidence_missing"}]}, seen=seen)).execute(A, policy={"rules": []})
assert r["proceed"] is True and r["mode"] == "shadow" and len(seen[0]["nonce"]) == 36
assert Once("k", opener=answering({"decision": "ALLOW", "mode": "enforce", "token": {"claims": {}}})).execute(A, policy={})["proceed"] is True
assert Once("k", opener=answering({"decision": "BLOCK", "mode": "enforce"})).execute(A, policy={})["proceed"] is False
# gate-1.19.0: a repeat of a live instruction is a HOLD with INSTRUCTION_SPENT and no token: do not proceed, and say why. A HOLD is an
# answer, so the default retries (for no answer at all) never ask again.
seen_once = []
r = Xnt("k", opener=answering({"decision": "HOLD", "mode": "enforce", "decision_id": "d-9", "reasons": [{"code": "INSTRUCTION_SPENT", "detail": "already done, still live"}], "resolve": [{"code": "INSTRUCTION_SPENT", "needed": {"instruction": "FIRST_DONE_OR_NEW_ACTION"}}], "token": None}, seen=seen_once)).execute(dict(A, action="escrow_release"), policy={})
assert r["proceed"] is False and r["decision"] == "HOLD" and r["reasons"][0]["code"] == "INSTRUCTION_SPENT" and len(seen_once) == 1, (r, len(seen_once))
assert Once("k", opener=down).execute(A, policy={})["decision"] == "UNAVAILABLE"
assert Once("k", opener=answering({}, 503)).execute(A, policy={})["reasons"][0]["code"] == "GATE_UNREACHABLE"
# Every class fails closed when the gate cannot be reached (owner's decision of 2026-12-08); fail_open is gone.
for cls in ("email.send", "crm.update", "refund.issue", "escrow_release"):
    r = Once("k", opener=down).execute(dict(A, action=cls), policy={})
    assert r["proceed"] is False and r["decision"] == "UNAVAILABLE" and r["reasons"][0]["code"] == "GATE_UNREACHABLE" and r["offline"] is None
for removed in ("fail_open", "local_policy", "on_offline"):
    try:
        Once("k", **{removed: ["email"]})
        raise SystemExit("%s must be refused" % removed)
    except ValueError:
        pass
x = Once("k", opener=heartbeat_then_down())
assert x.heartbeat()["ok"] is True and x.heartbeat_state()["fresh"] is True
assert x.execute(A, policy={})["reasons"][0]["code"] == "GATE_UNREACHABLE"  # a fresh heartbeat changes nothing
deny = Once("k", opener=answering({"decision": "BLOCK", "mode": "enforce", "reasons": []}))
allow = Once("k", opener=answering({"decision": "ALLOW", "mode": "enforce", "token": {"claims": {}}}))
desc = lambda to: {"action": dict(A, target=to), "policy": {}}  # noqa: E731
calls = []


def send(to):
    calls.append(to)
    return "sent"


assert gate(allow, desc)(send)("a") == "sent"
assert gate(deny, desc)(send)("b")["refused"] is True
assert calls == ["a"]
assert langgraph_node(deny, lambda s, c=None: {"done": True}, lambda s: desc(s["to"]))({"to": "x"})["xyntherium"]["refused"] is True
assert langgraph_node(allow, lambda s, c=None: {"done": True}, lambda s: desc(s["to"]))({"to": "x"}) == {"done": True}
assert json.loads(openai_agents_tool(deny, send, desc)("c"))["refused"] is True
# The heartbeat reports; it allows nothing.
t = [1000.0]
h = Once("k", opener=heartbeat_then_down(ttl_seconds=30), clock=lambda: t[0])
h.heartbeat()
assert h.heartbeat_state()["fresh"] is True
t[0] += 31
assert h.heartbeat_state()["fresh"] is False
for hb in ({"safe_mode": True}, {"safe_mode": "no"}):
    s = Once("k", opener=heartbeat_then_down(**hb))
    s.heartbeat()
    assert s.heartbeat_state()["safe_mode"] is True
assert Once("k", opener=down).heartbeat()["ok"] is False
# MCP middleware: the handler runs only when allowed.
ran = []
tool = mcp_tool(allow, lambda a, e, tok: ran.append(a) or {"content": [{"type": "text", "text": "sent"}]}, lambda a: desc(a["to"]))
assert tool({"to": "a"})["content"][0]["text"] == "sent"
refused_mcp = mcp_tool(deny, lambda a, e, tok: ran.append(a), lambda a: desc(a["to"]))({"to": "b"})
assert refused_mcp["isError"] is True and "BLOCK" in refused_mcp["content"][0]["text"]
assert ran == [{"to": "a"}]
# Hold and replay (owner's decision of 2026-12-09): nothing runs without a decision.
class Flaky:
    def __init__(self, decide):
        self.up, self.decide, self.bodies = False, decide, []

    def __call__(self, req, timeout=None):
        if not self.up:
            raise urllib.error.URLError("refused")
        if req.full_url.endswith("/v1/gate/heartbeat"):
            return Res(200, {"object": "gate.heartbeat", "ttl_seconds": 60, "safe_mode": False})
        body = json.loads(req.data.decode())
        self.bodies.append(body)
        return Res(200, self.decide(body))


P = {"principal": "agent:a", "action": "email.send", "target": "t", "parameters": {"to": "x"}, "scope": ["s"]}
g = Flaky(lambda b: {"decision": "BLOCK", "mode": "enforce"} if b["action"]["target"] == "deny" else {"decision": "ALLOW", "mode": "enforce", "token": {"n": b["nonce"]}})
seen_r, ran = [], []
x = Once("k", opener=g, replayable=["email", "crm"], auto_replay=False, on_replayed=lambda e, r, o: seen_r.append((e["id"], r["decision"], o["ran"])))
for n, act, tgt in (("n1", "email.send", "t"), ("n2", "crm.update", "deny"), ("n3", "email.send", "t")):
    r = x.execute(dict(P, action=act, target=tgt), policy={}, nonce=n, run=lambda d, n=n: ran.append(n))
    assert r["proceed"] is False and r["held"]["kind"] == "queued", r
assert [e["id"] for e in x.held_queue()] == ["held_n1", "held_n2", "held_n3"] and ran == []
assert x.replay_held() == {"decided": 0, "ran": 0, "expired": 0, "remaining": 3}
g.up = True
assert x.replay_held() == {"decided": 3, "ran": 2, "expired": 0, "remaining": 0}
assert ran == ["n1", "n3"] and [b["nonce"] for b in g.bodies] == ["n1", "n2", "n3"]
assert seen_r == [("held_n1", "ALLOW", True), ("held_n2", "BLOCK", False), ("held_n3", "ALLOW", True)]

# S3 (commit window, step 5): an answer lost after the gate decided is replayed with the nonce the SDK generated, so
# the gate decides once. The gate records each decision by nonce and answers a nonce it has seen with that decision.
class LostFirstAnswer:
    def __init__(self):
        self.decided, self.nonces, self.lose = {}, [], True

    def __call__(self, req, timeout=None):
        if req.full_url.endswith("/v1/gate/heartbeat"):
            return Res(200, {"object": "gate.heartbeat", "ttl_seconds": 60, "safe_mode": False})
        body = json.loads(req.data.decode())
        self.nonces.append(body["nonce"])
        self.decided.setdefault(body["nonce"], {"decision": "ALLOW", "mode": "enforce", "decision_id": "d-%d" % (len(self.decided) + 1), "token": {"n": body["nonce"]}})
        if self.lose:
            self.lose = False
            raise TimeoutError("timed out after the gate decided")
        return Res(200, self.decided[body["nonce"]])


lost = LostFirstAnswer()
ran_lost = []
xl = Once("k", opener=lost, replayable=["email"], auto_replay=False)
r = xl.execute(P, policy={}, run=lambda d: ran_lost.append(d["decision_id"]))
assert r["proceed"] is False and r["held"]["kind"] == "queued", r
assert xl.replay_held()["decided"] == 1
assert len(lost.nonces) == 2 and len(lost.nonces[0]) == 36 and lost.nonces[1] == lost.nonces[0], lost.nonces
assert len(lost.decided) == 1 and ran_lost == ["d-1"], (lost.decided, ran_lost)

# The idempotency key (owner's brief 2026-12-15, item 2): sent with every request for the action; the decision already
# made for it never proceeds, in any mode. A nonce replay without a key is answered as before.
class KeyedGate:
    def __init__(self, answers):
        self.answers, self.bodies = list(answers), []

    def __call__(self, req, timeout=None):
        body = json.loads(req.data.decode())
        self.bodies.append(body)
        return Res(200, self.answers[len(self.bodies) - 1])


KEY = "order-88123:refund"
kg = KeyedGate([
    {"decision": "ALLOW", "mode": "shadow", "decision_id": "d-1", "token": None},
    {"decision": "ALLOW", "mode": "shadow", "decision_id": "d-1", "token": None, "replayed": True, "idempotency": {"replayed": True, "decision_id": "d-1", "token": "none", "token_expires_at": None}},
    {"decision": "ALLOW", "mode": "enforce", "decision_id": "d-2", "token": None, "replayed": True, "idempotency": {"replayed": True, "decision_id": "d-2", "token": "spent", "token_expires_at": "2026-12-15T05:10:00.000Z"}},
    {"decision": "ALLOW", "mode": "shadow", "decision_id": "d-3", "token": None, "replayed": True},
])
xk = Once("k", opener=kg)
assert xk.execute(P, policy={}, idempotency_key=KEY)["proceed"] is True
r = xk.execute(P, policy={}, idempotency_key=KEY)
assert r["proceed"] is False and r["idempotency"]["decision_id"] == "d-1" and r["idempotency"]["token"] == "none", r
r = xk.execute(P, policy={}, idempotency_key=KEY)
assert r["proceed"] is False and r["idempotency"]["token"] == "spent" and r["token"] is None, r
r = xk.execute(P, policy={})
assert r["proceed"] is True and "idempotency" not in r, r
assert [b.get("idempotency_key") for b in kg.bodies] == [KEY, KEY, KEY, None], kg.bodies
assert len({b["nonce"] for b in kg.bodies}) == 4

# Money and irreversible actions are held for a person and never replayed.
for bad in ("refund", "delete_user"):
    try:
        Once("k", replayable=[bad])
        raise SystemExit("%s must not be replayable" % bad)
    except ValueError:
        pass
g2, person, ran2 = Flaky(lambda b: {"decision": "ALLOW", "mode": "enforce", "token": {"t": 1}}), [], []
y = Once("k", opener=g2, replayable=["docs", "email"], auto_replay=False, on_held_for_person=lambda e: person.append(e["action"]))
for i, a in enumerate((dict(P, parameters={"amount": 5}), dict(P, action="docs.delete"), dict(P, action="ticket.close"), dict(P, action="payout.send"))):
    r = y.execute(a, policy={}, nonce="m%d" % i, run=lambda d: ran2.append(1))
    assert r["held"]["kind"] == "person" and r["held"]["expires_at"] is None, r
g2.up = True
assert y.replay_held()["decided"] == 0 and ran2 == [] and y.held_queue() == []
assert person == ["email.send", "docs.delete", "ticket.close", "payout.send"] and len(y.held_for_person()) == 4
assert y.dismiss_held("held_m1") is True and len(y.held_for_person()) == 3

# Past the limit (900 seconds by default) a queued action expires and never runs.
t = [1_800_000_000.0]
g3, ran3, seen3 = Flaky(lambda b: {"decision": "ALLOW", "mode": "enforce", "token": {"t": 1}}), [], []
z = Once("k", opener=g3, clock=lambda: t[0], replayable=["email"], auto_replay=False, on_replayed=lambda e, r, o: seen3.append((e["id"], r["reasons"][0]["code"] if r["reasons"] else r["decision"])))
z.execute(P, policy={}, nonce="e1", run=lambda d: ran3.append("e1"))
t[0] += 600
z.execute(P, policy={}, nonce="e2", run=lambda d: ran3.append("e2"))
t[0] += 301
g3.up = True
_zr = z.replay_held(); assert _zr == {"decided": 1, "ran": 1, "expired": 1, "remaining": 0}, (_zr, seen3)
assert ran3 == ["e2"] and seen3 == [("held_e1", "HELD_EXPIRED"), ("held_e2", "ALLOW")]
try:
    Once("k", max_hold=3601)
    raise SystemExit("max_hold over an hour must be refused")
except ValueError:
    pass

# The decorator queues the call; a heartbeat after recovery replays it, and the function runs then.
g4, sent = Flaky(lambda b: {"decision": "ALLOW", "mode": "enforce", "token": {"t": 1}}), []
w = Once("k", opener=g4, replayable=["email"])


@gate(w, describe=lambda to: {"action": dict(P, target=to), "policy": {}})
def send2(to):
    sent.append(to)
    return "sent"


assert send2("a@example.com")["held"]["kind"] == "queued" and sent == []
g4.up = True
w.heartbeat()
assert sent == ["a@example.com"] and w.held_queue() == []

# Approvals r6, B2: on_escalate gets the full action, in this process, on an ESCALATE answer only.
esc = []
ex = Once("k", opener=answering({"decision": "ESCALATE", "decision_id": "d-1", "mode": "enforce", "reasons": [{"code": "policy_needs_approval", "detail": "A person approves."}], "resolve": [{"code": "policy_needs_approval"}], "token": None, "receipt_url": "/r/1"}), on_escalate=esc.append)
PAY = {"principal": "agent:p", "action": "payout.send", "target": "vendor:7", "parameters": {"amount": 400, "payee": "ACME Ltd"}, "scope": ["s"]}
r = ex.execute(PAY, policy={})
assert r["decision"] == "ESCALATE" and r["decision_id"] == "d-1", r
assert esc == [{"decision_id": "d-1", "action": PAY, "reasons": [{"code": "policy_needs_approval", "detail": "A person approves."}], "resolve": [{"code": "policy_needs_approval"}], "receipt_url": "/r/1", "mode": "enforce", "answer_within_seconds": 86400}], esc
Once("k", opener=answering({"decision": "UNAVAILABLE", "mode": "enforce"}), on_escalate=esc.append).execute(PAY, policy={})
assert len(esc) == 1
def _boom(e):
    raise RuntimeError("boom")
assert Once("k", opener=answering({"decision": "ESCALATE", "mode": "enforce"}), on_escalate=_boom).execute(PAY, policy={})["decision"] == "ESCALATE"

# B7: what is held is dropped at exit (unchanged); on_dropped gets every entry, or one warning is logged.
gone = []
dz = Once("k", opener=Flaky(lambda b: {}), on_dropped=gone.extend)
dz.execute(PAY, policy={})
entries = dz.drop_on_exit()
assert [e["kind"] for e in entries] == ["person"] and gone == entries and dz.held_for_person() == entries
import logging  # noqa: E402
records = []
class _H(logging.Handler):
    def emit(self, record):
        records.append(record.getMessage())
logging.getLogger("xyntherium_agent").addHandler(_H())
wz = Once("k", opener=Flaky(lambda b: {}))
wz.execute(PAY, policy={})
wz.drop_on_exit()
assert len(records) == 1 and "dropped and never run" in records[0], records
assert Xnt("k").drop_on_exit() == [] and len(records) == 1

print("ok")

# --- asking again when the gate can't decide (Money Release Path, Part 10) ---------------------------------------------
PAY = dict(A, action="payout.send", parameters={"amount": 400, "currency": "USD"})


def turns(*answers):
    """A gate that gives these answers in turn, the last one for good: (status, body, Retry-After) or an exception."""
    sent, waits = [], []

    def opener(req, timeout=None):
        sent.append(json.loads(req.data.decode()))
        a = answers[min(len(sent), len(answers)) - 1]
        if isinstance(a, Exception):
            raise a
        if a[0] >= 400:
            raise urllib.error.HTTPError(req.full_url, a[0], "x", {"Retry-After": a[2]} if len(a) > 2 else {}, io.BytesIO(json.dumps(a[1]).encode()))
        return Res(a[0], a[1])
    return opener, sent, waits


NO, YES = (503, {"decision": "UNAVAILABLE"}), (200, {"decision": "ALLOW", "mode": "enforce", "token": {"t": 1}})
o, sent, waits = turns(NO, urllib.error.URLError("reset"), (504, None), YES)
r = Xnt("k", opener=o, sleep=waits.append).execute(PAY, policy={}, idempotency_key="order-77")
assert r["proceed"] is True and len(sent) == 4 and all(b == sent[0] for b in sent) and sent[0]["idempotency_key"] == "order-77"
assert len(waits) == 3 and all(0 <= w <= m for w, m in zip(waits, (0.25, 0.5, 1.0)))
# Still deciding this nonce is asked again. A decision, a refusal and a bad request are not.
o, sent, waits = turns((409, {"error": {"code": "idempotency_in_progress"}}), YES)
assert Xnt("k", opener=o, sleep=waits.append).execute(PAY, policy={})["proceed"] is True and len(sent) == 2
for a in ((200, {"decision": "HOLD", "mode": "enforce"}), (400, {"error": {"code": "bad_request"}}), (409, {"error": {"code": "idempotency_conflict"}}), (429, {"error": {"code": "quota_exceeded"}})):
    o, sent, waits = turns(a)
    assert Xnt("k", opener=o, sleep=waits.append).execute(PAY, policy={})["proceed"] is False and len(sent) == 1
# Never sooner than Retry-After; one that doesn't fit ends it, and a person has the payment.
o, sent, waits = turns(NO + ("3",), YES)
assert Xnt("k", opener=o, sleep=waits.append).execute(PAY, policy={})["proceed"] is True and waits[0] >= 3
o, sent, waits = turns(NO + ("60",), YES)
r = Xnt("k", opener=o, sleep=waits.append).execute(PAY, policy={})
assert r["decision"] == "UNAVAILABLE" and r["held"]["kind"] == "person" and len(sent) == 1 and not waits
# The client's own budget: about one retry in ten requests while the gate stays down.
o, sent, waits = turns(NO)
x = Xnt("k", opener=o, sleep=waits.append)
for _ in range(200):
    x.execute(PAY, policy={})
assert 25 <= len(sent) - 200 <= 30, len(sent)
for bad in ({"attempts": 0}, {"attempts": 11}, {"base": 0}, {"max": 0.1}, {"budget": 121}, {"tries": 3}):
    try:
        Xnt("k", retry=bad)
        raise AssertionError("taken: %s" % bad)
    except ValueError:
        pass

