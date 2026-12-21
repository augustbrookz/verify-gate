# Action gate: an agent that refuses to act without ALLOW

Two small wrappers around [authorize_action](https://www.xyntherium.com/docs/action-gate), with no dependencies:

- `gate.mjs`: a plain function. `gated(opts, tool, act)` returns a function that asks the contract first and
  calls your `act(fields)` only on ALLOW, inside the window, with a frozen copy of exactly the fields that were
  authorized. DENY and NEEDS_APPROVAL throw `NotAllowed` with the decision; an HTTP error throws too, and is
  never treated as ALLOW.
- `mcp-client.mjs`: the same over MCP, for an agent's tool loop: `tools/call authorize_action`, then your tool
  only on ALLOW.

Xyntherium is advisory: it holds no credentials and blocks nothing. These wrappers are what make the decision
binding, in your code, with your credentials, which Xyntherium never sees.

After acting, send [verify_action](https://www.xyntherium.com/docs/verify-action) the returned `decision_id`,
the `manifest` and `performed_at`, with the records that show what happened. What was done is compared with what
was allowed; anything else is NOT VERIFIED.

`tests/examples/action-gate.test.ts` runs both against a stand-in server.
