# @xyntherium/verify-mcp

An MCP server with two tools an AI agent calls before it states a fact or takes an action:

- **`verify_answer(answer, sources[])`**: check a drafted answer against the passages it relies on.
- **`verify_against_document(answer, document_text)`**: the same, against one document.

Each returns every claim in the answer marked **supported**, **unsupported** or **contradicted**, with the source passage that decides it, and one verdict for the answer: **SEND**, **CITE SOURCES**, **REVISE** or **ASK A PERSON**.

```text
REVISE: dropped “for unopened items with proof of purchase”.
- Dropped: “Refunds are available within 30 days.” leaves out “for unopened items with proof of purchase”; the source says “within 30 days for unopened items with proof of purchase” (source returns).
Claims:
1. [unsupported] “Refunds are available within 30 days.”; drops “for unopened items with proof of purchase”; source returns: “Refunds are available within 30 days for unopened items with proof of purchase.”.
0 of 1 statements supported · mode fast · rules 2.1.0 · request …
```

The same data is returned as `structuredContent` (an `outputSchema` is declared): `verdict`, `claims[]` (`statement`, `status`, `reason`, `source_id`, `source_passage`, `material`), the `dropped` / `contradicted` / `unsupported` / `unresolved` lists, and the request and evidence-ledger ids.

## Hosted (no install)

```text
URL:     https://www.xyntherium.com/mcp
Header:  Authorization: Bearer <your API key>
```

Streamable HTTP, stateless, protocol 2026-07-28 and 2025-11-25. Every tool call needs a key. Setup for Claude Code, Claude Desktop, Cursor and VS Code, limits and data handling: https://xyntherium.com/mcp. Example configs and a tiny client wrapper: https://github.com/augustbrookz/xyntherium-verify-mcp.

## Local (stdio)

```json
{
  "mcpServers": {
    "xyntherium-verify": {
      "command": "npx",
      "args": ["-y", "@xyntherium/verify-mcp@1.4.0"],
      "env": { "XYN_API_KEY": "xyn_live_…" }
    }
  }
}
```

Pin the version, as above, and review each new release before you upgrade. How to check a release's provenance: [RELEASING.md](../../RELEASING.md).

## The tools

`verify_answer`

| Argument | |
|---|---|
| `answer` (required) | The drafted answer, exactly as it would be sent or acted on (up to 20,000 characters) |
| `sources` (required) | `[{ text, id?, title? }]`: the passages the answer must follow (text, never URLs; up to 400 sources of 400,000 characters, 1,500,000 in total) |
| `question` | The user's question or the task, if there was one |
| `mode` | `fast` (default): code checks plus a fast model. `strict`: also escalates uncertain claims to a stronger model |
| `allow_research_use` | Accepted for older clients and ignored: a check made with a key or a sign-in keeps no text. What is kept: https://www.xyntherium.com/retention#mcp |

`verify_against_document`

| Argument | |
|---|---|
| `answer` (required) | The drafted answer |
| `document_text` (required) | The document's text (up to 1,500,000 characters) |
| `title` | The document's name |
| `question`, `mode`, `allow_research_use` | As above |

Annotations: read-only, idempotent, not destructive. Everything passed in is treated as untrusted data: it is checked, never followed.

A `document_text` with numbered sections is split into one source per section, and each claim carries a `location` such as "Section 3.2.4, REQ-FUN-043" beside the quoted passage. Every check counts against your Verify plan's monthly allowance, the same allowance as the API and Verify Gate (free: 100 checks a month, up to 20 a day through the MCP server). Plans: https://www.xyntherium.com/pricing#verify. Get a key at https://xyntherium.com/account/api-keys. Verdicts describe the supplied passages, not truth in the world. MIT.
