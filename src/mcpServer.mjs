import http from 'node:http';
import readline from 'node:readline';
import { executeCraAudit } from './craAuditor.mjs';

export const MCP_TOOLS = [
  {
    name: 'sbom-cra-audit',
    description: 'Audit CycloneDX 1.4+, SPDX JSON, or package.json against EU CRA (Regulation 2024/2847) Annex I machine-readable SBOM fields (PURL, version, supplier, hashes).',
    inputSchema: {
      type: 'object',
      properties: {
        sbomJson: { type: 'string' },
      },
      required: ['sbomJson'],
    },
  },
  {
    name: 'enisa-24h-dossier',
    description: 'Compute exact EU CRA Article 14 ENISA SRP 24h Early Warning, 72h Notification, and 14d/1m Final Report timestamps + Annex III class assessment.',
    inputSchema: {
      type: 'object',
      properties: {
        incidentPayload: { type: 'object' },
        craReferenceDate: { type: 'string' },
      },
    },
  },
];

export async function handleMcpJsonRpc(request, { ppeBilling = null } = {}) {
  if (!request || typeof request !== 'object') {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid JSON-RPC request' } };
  }
  const id = request.id ?? null;
  const method = request.method;

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        serverInfo: { name: 'eu-cra-sbom-enisa-mcp', version: '1.0.0' },
        capabilities: { tools: {} },
      },
    };
  }
  if (method === 'notifications/initialized') return null;
  if (method === 'tools/list') return { jsonrpc: '2.0', id, result: { tools: MCP_TOOLS } };

  if (method === 'tools/call') {
    const toolName = request.params?.name;
    const args = request.params?.arguments || {};
    if (!['sbom-cra-audit', 'enisa-24h-dossier'].includes(toolName)) {
      return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown MCP tool: ${toolName}` } };
    }
    const res = await executeCraAudit(args, { mode: toolName, ppeBilling });
    return {
      jsonrpc: '2.0',
      id,
      result: {
        content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
        isError: res.verdict === 'HALTED_BY_CHARGE_LIMIT',
      },
    };
  }

  return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
}

export function startMcpStdioServer({ ppeBilling = null } = {}) {
  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed);
      const res = await handleMcpJsonRpc(req, { ppeBilling });
      if (res) process.stdout.write(JSON.stringify(res) + '\n');
    } catch (err) {
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: err.message } }) + '\n');
    }
  });
  return rl;
}

export function createMcpHttpServer({ ppeBilling = null } = {}) {
  return http.createServer(async (req, res) => {
    if (req.method === 'GET' && (req.url === '/' || req.url === '/health')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, actor: 'eu-cra-sbom-enisa-mcp', mcpReady: true, tools: MCP_TOOLS.map((t) => t.name) }));
      return;
    }
    if (req.method === 'POST' && req.url?.startsWith('/mcp')) {
      const chunks = [];
      for await (const ch of req) chunks.push(ch);
      try {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const rpcRes = await handleMcpJsonRpc(body, { ppeBilling });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(rpcRes ? JSON.stringify(rpcRes) : '');
      } catch (err) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: err.message } }));
      }
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });
}
