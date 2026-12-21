# @xyntherium/agent

Ask the Xyntherium gate before an agent acts. `execute()` sends the action to the gate and says whether to proceed; adapters wrap tools for the Vercel AI SDK, the OpenAI Agents SDK and LangGraph.

```ts
import { Xnt } from '@xyntherium/agent';

const xnt = new Xnt({ apiKey: process.env.XYNTHERIUM_API_KEY! });
const r = await xnt.execute({
  action: { principal: 'agent:refunds', action: 'refund.issue', target: 'order:A-1001', parameters: { amount_cents: 2500 }, scope: ['refund:write'] },
  policy: { rules: [{ id: 'cap', type: 'max_value', field: 'amount_cents', max: 100000 }] },
  evidence: [{ id: 'paid', verify_action: '<a verify_action run id>' }],
});
if (r.proceed) await refunds.issue('A-1001', 2500);
else console.log(r.decision, r.reasons);
```

**Ask again for the same action with the same `idempotency_key`.** Take it from your own record (an order id, a
payment reference), so it survives a restart. If an earlier answer was lost (a timeout after the gate decided, or
after the token was spent), the next request with that key gets the decision already made back: `proceed` is false,
there is no new token, and `r.idempotency.token` says whether the first token was spent. The same key with another
action is refused (409). Without a key, a retry is a new request.

```ts
const r = await xnt.execute({ ...request, idempotency_key: `refund:${order.id}` });
if (r.proceed) await refunds.issue(order.id, 2500);
else if (r.idempotency?.token === 'spent') console.log('already done under decision', r.idempotency.decision_id);
```

**When the gate can't decide**, `execute()` asks again: the same nonce and idempotency key, four tries at most, after random
waits that grow and respect the gate's `Retry-After` (`retry: { attempts, baseMs, maxMs, budgetMs }`, or `false` to ask once). If
there is still no decision, `decision` is `UNAVAILABLE` and `proceed` is false. That isn't a HOLD: a HOLD is a decision.

Nothing runs without a decision: every action is then held. Classes you name in
`replayable` (reversible and low-risk) are queued and, when the gate answers again, each gets a real decision in
order and runs only if it is allowed; after 15 minutes (`maxHoldMs`, at most 60) a queued action expires and never
runs. Money movements and irreversible actions are never replayed: they stay held for a person (`heldForPerson()`).

**What is held lives in this process.** A restart drops it, and nothing it held ever runs. When the process exits
with anything held, `onDropped(entries)` is called with every held entry (without it, one warning line is logged). A
crash, or a signal that kills the process, gives no notice at all: if a person must see a held action after a restart,
record `onHeldForPerson`'s entries in your own store as they happen.

**When the gate answers ESCALATE, a person decides.** `onEscalate(event)` is called in this process with the decision
id, the reasons and the full action, amounts and payees included. The gate reads them to check rules and stores only
their hashes (one exception: an allowed money movement keeps its amount, with a hash of its counterparty, for at most
30 days, for its running total). So the gate cannot show the amount or the payee of an ESCALATE to anyone: this
callback is where you show them to the person who decides.

```ts
const xnt = new Xnt({
  apiKey: process.env.XYNTHERIUM_API_KEY!,
  onEscalate: (e) => approvals.ask({ decision: e.decision_id, amount: e.action.parameters, reasons: e.reasons }),
  onDropped: (entries) => log.error('held actions dropped at exit', entries),
});
```

How the gate decides: https://xyntherium.com/docs/gate. Node 20 or later. MIT.
