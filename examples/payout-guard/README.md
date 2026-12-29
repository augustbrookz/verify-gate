# A payout service behind the guard

Two small examples of the guard in front of a rail: `server.mjs` (Node) and `app.py` (WSGI). They send a payout only when
the guard says proceed. They keep no record of their own, so they are a start, not a payout service to run as it is: see
"The outbox" in [the gate's documentation](https://www.xyntherium.com/docs/gate).

## Notice of December 29, 2026: replace the earlier version

**Who this is for.** Anyone who copied `server.mjs` or `app.py` from this repository between December 21 and
December 29, 2026.

**What was wrong.**

- Asked again with a token that had already been used, both answered `"sent": false`. The first call may have paid.
- When the rail gave no answer, `server.mjs` stopped, and whoever had asked got nothing. Asked again, it answered `"sent": false`.
- `server.mjs` answered `"sent": true` whatever the rail said, "failed" and "rejected" too.

Somebody told "not sent" may ask the gate for a new decision and pay a second time. Somebody told "sent" may believe that
a payment was made which was not.

**What to do.**

1. Replace the file.
2. Look at your rail's own records for every payment your service called not sent with the reason `already_used` or
   `expired`, and for every call that got no answer. Do it before you pay any of them again.
3. If you used `server.mjs`, compare every payment it called sent with the rail's records as well.
4. Change what reads the answer: `sent` can now be `null`.

The gate, its decisions, its tokens and its receipts weren't affected. A token could be spent once, then as now.

## What `sent` means

| `sent` | Meaning | What to do |
|---|---|---|
| `true` | The rail has the payment. `state` says what became of it | Nothing. If `state` is `failed`, ask the gate for a new decision if it is still wanted |
| `false` | Nothing was sent, or the rail refused it and made nothing | Ask the gate for a new decision if it is still wanted. With `retry: true`, ask again with the same token |
| `null` | Nobody can say | Look for the payment on the rail. Ask for a new decision only once you know it was not paid |

A word of your rail's that you don't know is not an answer. Don't take it for "failed", and don't take it for "sent".
