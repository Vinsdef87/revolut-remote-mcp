/**
 * Revolut Business Remote MCP Server (read-only)
 *
 * Proxies Revolut Business API endpoints through the MCP protocol.
 * Handles OAuth2 JWT-client-assertion flow automatically: refreshes
 * access_token on demand using the long-lived refresh_token.
 *
 * Tools:
 *   rv_list_accounts             — all accounts with balance/currency
 *   rv_list_outgoing_transactions — transfers with amount<0 (money going out)
 *   rv_list_transactions         — raw /transactions with filters
 *   rv_get_transaction           — detail of a single transaction
 *   rv_list_counterparties       — saved counterparties (beneficiaries)
 *   rv_get_exchange_rate         — spot FX rate
 */
import express, { Request, Response } from "express";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import jwt from "jsonwebtoken";
import { randomUUID } from "crypto";

// ─── Config from environment ───────────────────────────────────────────────
const CLIENT_ID = mustEnv("REVOLUT_CLIENT_ID");
const JWT_ISS = mustEnv("REVOLUT_JWT_ISS"); // e.g. mcp-gateway-production-1c8f.up.railway.app
const PRIVATE_KEY = mustEnv("REVOLUT_PRIVATE_KEY").replace(/\\n/g, "\n");
const INITIAL_REFRESH_TOKEN = mustEnv("REVOLUT_REFRESH_TOKEN");
const API_SECRET = mustEnv("API_SECRET");
const REVOLUT_BASE = process.env.REVOLUT_BASE || "https://b2b.revolut.com/api/1.0";
const TOKEN_URL = process.env.REVOLUT_TOKEN_URL || "https://b2b.revolut.com/api/1.0/auth/token";
const PORT = parseInt(process.env.PORT || "3000", 10);

function mustEnv(name: string): string {
  const v = process.env[name];
  if (!v) {
    console.error(`Missing required env var: ${name}`);
    process.exit(1);
  }
  return v;
}

// ─── Token manager ──────────────────────────────────────────────────────────
interface TokenCache {
  accessToken: string;
  refreshToken: string;
  expiresAt: number; // epoch seconds
}

let tokenCache: TokenCache = {
  accessToken: "",
  refreshToken: INITIAL_REFRESH_TOKEN,
  expiresAt: 0,
};

function signClientAssertion(): string {
  const now = Math.floor(Date.now() / 1000);
  return jwt.sign(
    {
      iss: JWT_ISS,
      sub: CLIENT_ID,
      aud: "https://revolut.com",
      iat: now,
      exp: now + 300,
      jti: randomUUID(),
    },
    PRIVATE_KEY,
    { algorithm: "RS256" },
  );
}

async function refreshAccessToken(): Promise<void> {
  const assertion = signClientAssertion();
  const body = new URLSearchParams({
    grant_type: "refresh_token",
    refresh_token: tokenCache.refreshToken,
    client_id: CLIENT_ID,
    client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    client_assertion: assertion,
  });

  const resp = await fetch(TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString(),
  });
  const text = await resp.text();
  if (!resp.ok) {
    throw new Error(`Revolut token refresh failed (${resp.status}): ${text}`);
  }
  const data = JSON.parse(text);
  tokenCache.accessToken = data.access_token;
  // Revolut may or may not rotate the refresh_token; use the new one if returned.
  if (data.refresh_token) tokenCache.refreshToken = data.refresh_token;
  tokenCache.expiresAt = Math.floor(Date.now() / 1000) + (data.expires_in || 2400) - 60;
  console.log(
    `[revolut] access_token refreshed, valid for ${data.expires_in}s (expires ${new Date(tokenCache.expiresAt * 1000).toISOString()})`,
  );
}

async function getAccessToken(): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  if (!tokenCache.accessToken || now >= tokenCache.expiresAt) {
    await refreshAccessToken();
  }
  return tokenCache.accessToken;
}

// ─── Revolut API helper ─────────────────────────────────────────────────────
async function revolutGet(path: string, query?: Record<string, string | number | undefined>): Promise<any> {
  const token = await getAccessToken();
  const qs = query
    ? "?" +
      Object.entries(query)
        .filter(([, v]) => v !== undefined && v !== null && v !== "")
        .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`)
        .join("&")
    : "";
  const url = `${REVOLUT_BASE}${path}${qs}`;
  const resp = await fetch(url, {
    headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
  });
  const text = await resp.text();
  if (!resp.ok) {
    // If 401, try one token refresh and retry once
    if (resp.status === 401) {
      await refreshAccessToken();
      const t2 = await getAccessToken();
      const r2 = await fetch(url, {
        headers: { Authorization: `Bearer ${t2}`, Accept: "application/json" },
      });
      const t2Text = await r2.text();
      if (!r2.ok) throw new Error(`Revolut API ${path} failed (${r2.status}): ${t2Text}`);
      return JSON.parse(t2Text);
    }
    throw new Error(`Revolut API ${path} failed (${resp.status}): ${text}`);
  }
  return text ? JSON.parse(text) : null;
}

// ─── Tool definitions ──────────────────────────────────────────────────────
const TOOLS = [
  {
    name: "rv_list_accounts",
    description:
      "List all Revolut Business accounts (wallets) with balance, currency, and state. Read-only.",
    inputSchema: {
      type: "object",
      properties: {
        include_private: {
          type: "boolean",
          description: "Include non-public / hedging accounts. Defaults to false.",
          default: false,
        },
      },
    },
  },
  {
    name: "rv_list_outgoing_transactions",
    description:
      "List outgoing money movements (money leaving the Revolut business accounts). Returns transfers and card payments with amount<0, already normalized into a flat list: date, amount, currency, counterparty, reference, state. Use this for spend analysis and payouts reporting.",
    inputSchema: {
      type: "object",
      properties: {
        from_date: {
          type: "string",
          description: "ISO date YYYY-MM-DD (inclusive). Defaults to 30 days ago.",
        },
        to_date: {
          type: "string",
          description: "ISO date YYYY-MM-DD (inclusive). Defaults to today.",
        },
        account_id: {
          type: "string",
          description: "Restrict to a single Revolut account id. Optional.",
        },
        count: {
          type: "integer",
          description: "Max items (Revolut max per page is 1000). Defaults to 200.",
          default: 200,
          minimum: 1,
          maximum: 1000,
        },
        types: {
          type: "array",
          items: {
            type: "string",
            enum: ["transfer", "card_payment", "exchange", "fee", "atm", "topup"],
          },
          description:
            "Transaction types to include. Default: transfer + card_payment (the typical outgoing flows).",
        },
      },
    },
  },
  {
    name: "rv_list_transactions",
    description:
      "Raw GET /transactions endpoint with full Revolut filters. Returns the complete payload (legs, counterparty ids, etc.). Prefer rv_list_outgoing_transactions for the common 'money out' use case.",
    inputSchema: {
      type: "object",
      properties: {
        from: {
          type: "string",
          description: "ISO 8601 datetime, inclusive lower bound (e.g. 2026-01-01T00:00:00Z).",
        },
        to: {
          type: "string",
          description: "ISO 8601 datetime, inclusive upper bound.",
        },
        account: { type: "string", description: "Filter by account id." },
        counterparty: { type: "string", description: "Filter by counterparty id." },
        type: {
          type: "string",
          description:
            "One of atm, card_payment, card_refund, card_chargeback, card_credit, exchange, transfer, loan, fee, refund, topup, tax",
        },
        count: { type: "integer", default: 100, minimum: 1, maximum: 1000 },
      },
    },
  },
  {
    name: "rv_get_transaction",
    description: "GET /transactions/{id} — full detail of a single transaction by Revolut id.",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "string", description: "Revolut transaction id (UUID)." },
      },
      required: ["id"],
    },
  },
  {
    name: "rv_list_counterparties",
    description:
      "GET /counterparties — saved beneficiaries. Useful to resolve counterparty ids returned by transactions.",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string", description: "Filter by counterparty name (partial match)." },
        limit: { type: "integer", default: 100, minimum: 1, maximum: 1000 },
      },
    },
  },
  {
    name: "rv_get_exchange_rate",
    description: "GET /rate — spot FX rate between two currencies (e.g. GBP→EUR).",
    inputSchema: {
      type: "object",
      properties: {
        from: { type: "string", description: "ISO currency code (GBP, EUR, USD...)." },
        to: { type: "string", description: "ISO currency code." },
        amount: { type: "number", description: "Optional amount to convert." },
      },
      required: ["from", "to"],
    },
  },
];

// ─── Tool implementations ──────────────────────────────────────────────────
async function handleTool(name: string, args: any): Promise<any> {
  switch (name) {
    case "rv_list_accounts": {
      const list: any[] = await revolutGet("/accounts");
      const filtered = args?.include_private ? list : list.filter((a) => a.public);
      return filtered.map((a) => ({
        id: a.id,
        name: a.name,
        balance: a.balance,
        currency: a.currency,
        state: a.state,
        public: a.public,
      }));
    }

    case "rv_list_outgoing_transactions": {
      const toDate = args?.to_date || new Date().toISOString().slice(0, 10);
      const fromDate =
        args?.from_date ||
        new Date(Date.now() - 30 * 24 * 3600 * 1000).toISOString().slice(0, 10);
      const count = Math.min(args?.count ?? 200, 1000);
      const types: string[] = args?.types || ["transfer", "card_payment"];

      const results: any[] = [];
      for (const type of types) {
        const page: any[] = await revolutGet("/transactions", {
          from: `${fromDate}T00:00:00Z`,
          to: `${toDate}T23:59:59Z`,
          type,
          count,
          account: args?.account_id,
        });
        for (const tx of page) {
          for (const leg of tx.legs || []) {
            if (typeof leg.amount === "number" && leg.amount < 0) {
              results.push({
                id: tx.id,
                leg_id: leg.leg_id,
                type: tx.type,
                state: tx.state,
                created_at: tx.created_at,
                completed_at: tx.completed_at,
                account_id: leg.account_id,
                amount: leg.amount,
                currency: leg.currency,
                bill_amount: leg.bill_amount,
                bill_currency: leg.bill_currency,
                counterparty_id: leg.counterparty?.id,
                counterparty_account_type: leg.counterparty?.account_type,
                description: leg.description,
                reference: tx.reference,
                card: tx.card ? { last_four: tx.card.last_four, card_number: tx.card.card_number } : undefined,
                merchant: tx.merchant
                  ? { name: tx.merchant.name, category_code: tx.merchant.category_code, country: tx.merchant.country }
                  : undefined,
              });
            }
          }
        }
      }
      results.sort((a, b) => (b.created_at > a.created_at ? 1 : -1));
      return {
        from: fromDate,
        to: toDate,
        types_queried: types,
        account_filter: args?.account_id || null,
        count: results.length,
        transactions: results,
      };
    }

    case "rv_list_transactions": {
      return await revolutGet("/transactions", {
        from: args?.from,
        to: args?.to,
        account: args?.account,
        counterparty: args?.counterparty,
        type: args?.type,
        count: args?.count ?? 100,
      });
    }

    case "rv_get_transaction": {
      if (!args?.id) throw new Error("Missing required arg: id");
      return await revolutGet(`/transactions/${encodeURIComponent(args.id)}`);
    }

    case "rv_list_counterparties": {
      const list: any[] = await revolutGet("/counterparties", { limit: args?.limit ?? 100 });
      if (args?.name) {
        const needle = args.name.toLowerCase();
        return list.filter((cp) => (cp.name || "").toLowerCase().includes(needle));
      }
      return list;
    }

    case "rv_get_exchange_rate": {
      return await revolutGet("/rate", { from: args.from, to: args.to, amount: args.amount });
    }

    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

// ─── MCP server wiring ─────────────────────────────────────────────────────
function makeServer(): Server {
  const server = new Server(
    { name: "revolut-remote-mcp", version: "1.0.0" },
    { capabilities: { tools: {} } },
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS }));

  server.setRequestHandler(CallToolRequestSchema, async (req) => {
    const { name, arguments: args } = req.params;
    try {
      const result = await handleTool(name, args || {});
      return {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
      };
    } catch (err: any) {
      return {
        isError: true,
        content: [{ type: "text", text: `Error: ${err?.message || String(err)}` }],
      };
    }
  });

  return server;
}

// ─── HTTP transport ────────────────────────────────────────────────────────
const app = express();
app.use(express.json({ limit: "4mb" }));

// Health check
app.get("/health", (_req, res) => {
  res.json({
    status: "ok",
    service: "revolut-remote-mcp",
    token_cached: !!tokenCache.accessToken,
    token_expires_at: tokenCache.expiresAt
      ? new Date(tokenCache.expiresAt * 1000).toISOString()
      : null,
  });
});

// Auth middleware (Bearer API_SECRET)
function auth(req: Request, res: Response, next: () => void) {
  const header = req.headers.authorization || "";
  const [, token] = header.split(" ");
  if (token !== API_SECRET) {
    res.status(401).json({ error: "unauthorized" });
    return;
  }
  next();
}

// Streamable HTTP (modern, Cowork / Claude Desktop)
const sseTransports = new Map<string, SSEServerTransport>();

app.post("/mcp", auth, async (req, res) => {
  const server = makeServer();
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  res.on("close", () => {
    transport.close();
    server.close();
  });
  try {
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  } catch (err: any) {
    console.error("[mcp] error:", err);
    if (!res.headersSent) res.status(500).json({ error: err?.message || "internal" });
  }
});

// Legacy SSE transport (GET /mcp + POST /mcp/messages)
app.get("/mcp", auth, async (req, res) => {
  const transport = new SSEServerTransport("/mcp/messages", res);
  sseTransports.set(transport.sessionId, transport);
  res.on("close", () => {
    sseTransports.delete(transport.sessionId);
  });
  const server = makeServer();
  await server.connect(transport);
});

app.post("/mcp/messages", auth, async (req, res) => {
  const sessionId = String(req.query.sessionId || "");
  const transport = sseTransports.get(sessionId);
  if (!transport) {
    res.status(404).json({ error: "session not found" });
    return;
  }
  await transport.handlePostMessage(req, res, req.body);
});

app.get("/", (_req, res) => {
  res.json({ service: "revolut-remote-mcp", version: "1.0.0", mcp_endpoint: "/mcp" });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`[revolut-remote-mcp] listening on :${PORT}`);
  // Warm up token cache
  refreshAccessToken().catch((err) => {
    console.error("[startup] initial token refresh failed:", err.message);
  });
});
