# revolut-remote-mcp

Read-only MCP server for Revolut Business API. Part of the CamoChem MCP infrastructure.

## Tools

- `rv_list_accounts` — list Revolut Business accounts with balances
- `rv_list_outgoing_transactions` — flat list of outgoing money (transfers + card payments with amount < 0)
- `rv_list_transactions` — raw `/transactions` endpoint with all filters
- `rv_get_transaction` — detail by id
- `rv_list_counterparties` — saved beneficiaries
- `rv_get_exchange_rate` — spot FX rate

## Architecture

- Authenticates via OAuth2 `client_credentials`-style JWT assertion (RS256)
- `iss` in the JWT must match the `OAuth redirect URI` hostname configured on Revolut
- Caches access_token in memory, refreshes 60s before expiry using the long-lived refresh_token
- 401 responses trigger a one-shot retry with a fresh token
- All tools return normalized JSON ready for the MCP `text` content block

## Env vars

| Var | Value |
|---|---|
| `REVOLUT_CLIENT_ID` | Client ID from the Revolut API certificate page |
| `REVOLUT_JWT_ISS` | Hostname of the OAuth redirect URI (e.g. `mcp-gateway-production-1c8f.up.railway.app`) |
| `REVOLUT_PRIVATE_KEY` | Full PEM of the private key (use `\n` for newlines if single-line env var) |
| `REVOLUT_REFRESH_TOKEN` | Long-lived refresh_token obtained from the initial authorization_code grant |
| `API_SECRET` | Bearer token accepted on `/mcp` (plus `REVOLUT_BEARER_TOKEN` on the gateway) |
| `REVOLUT_BASE` | Defaults to `https://b2b.revolut.com/api/1.0` |
| `REVOLUT_TOKEN_URL` | Defaults to `https://b2b.revolut.com/api/1.0/auth/token` |
| `PORT` | Defaults to 3000 |

## Gateway wiring

Add to `mcp-gateway-index.js`:

```js
revolut: {
  host: 'revolut-remote-mcp-production.up.railway.app',
  token: process.env.REVOLUT_BEARER_TOKEN
}
```

## Refresh token lifecycle

Revolut refresh tokens are valid for **90 days**. When they expire, you must redo the consent flow (visit the `/app-confirm` URL, click Authorize, swap the new authorization code for a new token pair).

## Scopes

This server is READ-only by design. The Revolut API certificate should be registered with the `READ` scope only — no write, no payment creation, no transfer initiation.
