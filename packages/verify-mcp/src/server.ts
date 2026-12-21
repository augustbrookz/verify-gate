/**
 * The Verify MCP server for stdio (npx @xyntherium/verify-mcp): two tools, verify_answer and
 * verify_against_document, defined, validated and formatted by tool.ts (shared with the
 * hosted server at https://xyntherium.com/mcp), calling the same /v1/verify API as the SDK
 * and the GitHub Action. Checks are metered against your plan and tagged source = mcp.
 */
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { Xyntherium } from '../../verify-sdk/src/index';
import { formatIncomplete, formatResult, isIncomplete, isToolName, parseToolArguments, TOOL_NAMES, TOOLS } from './tool';

export const VERSION = '1.4.0';
export const INSTRUCTIONS =
  'Before you state facts drawn from documents in the conversation, or act on them, verify the drafted answer: call verify_answer with the answer and the passages it relies on, or verify_against_document with the answer and the one document it rests on. The result marks every claim supported, unsupported or contradicted with the passage that decides it. On REVISE, fix what it names and check again; on ASK A PERSON, say what the sources do not settle. Do not call it for chit-chat, for answers with no source text, or to fact-check the world: it checks only against the text you pass.';

export interface ServerOptions {
  apiKey: string;
  baseUrl?: string;
  fetch?: typeof fetch;
}

export function createServer(o: ServerOptions): Server {
  const server = new Server({ name: 'xyntherium-verify', title: 'Xyntherium Verify', version: VERSION }, { capabilities: { tools: { listChanged: false } }, instructions: INSTRUCTIONS });
  const client = (mode: 'fast' | 'strict') =>
    new Xyntherium({ apiKey: o.apiKey, ...(o.baseUrl ? { baseUrl: o.baseUrl } : {}), ...(o.fetch ? { fetch: o.fetch } : {}), headers: { 'X-Xyntherium-Client': `verify-mcp/${VERSION}`, 'X-Xyntherium-Mode': mode } });

  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [...TOOLS] as never[] }));
  server.setRequestHandler(CallToolRequestSchema, async (req) => {
    const name = req.params.name;
    if (!isToolName(name)) return { content: [{ type: 'text', text: `Unknown tool ${name}; this server has ${TOOL_NAMES.join(' and ')}.` }], isError: true };
    const parsed = parseToolArguments(name, req.params.arguments);
    if (!parsed.ok) return { content: [{ type: 'text', text: `Invalid arguments for ${name}: ${parsed.message}` }], isError: true };
    try {
      // allow_research_use goes to the API only when the caller opted in (default off).
      const result = await client(parsed.mode).verify({ ...parsed.body, ...parsed.controls, ...(parsed.research ? { allow_research_use: true } : {}) } as typeof parsed.body);
      if (isIncomplete(result)) {
        // A checking model was unavailable: a tool error that says so, never a verdict.
        const inc = formatIncomplete(result, parsed.mode);
        return { content: [{ type: 'text', text: inc.text }], isError: true, _meta: inc.meta };
      }
      const { text, structured } = formatResult(result, parsed.mode, parsed.body.sources);
      return { content: [{ type: 'text', text }], structuredContent: structured, isError: false };
    } catch (e) {
      return { content: [{ type: 'text', text: `Xyntherium Verify could not check this answer: ${e instanceof Error ? e.message : 'request failed'}` }], isError: true };
    }
  });
  return server;
}
