# chatgpt-bridge

A small, self-hosted Cloudflare Worker that lets **your own app** use **your own ChatGPT plan** through OpenAI's
[Sign in with ChatGPT](https://developers.openai.com/siwc/token-sharing-open-source) flow. One owner, one account.

- No OpenAI API key and no fallback to paid billing. When the plan limit is reached, requests stop.
- No public address. Your app reaches it through a [service binding](https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/).
- Tokens are stored AES-256-GCM encrypted in a Durable Object and are never returned or logged.
- Refreshes are serialized, because refresh tokens rotate.

> **Status: experimental.** OpenAI documents laptops and self-hosted VMs as hosts. Serverless hosts such as Cloudflare Workers
> are not mentioned. Check OpenAI's current terms before you use this. Not affiliated with OpenAI.

## Setup

1. `npm install && npm run check`
2. `npx wrangler deploy`
3. `npx wrangler secret put BRIDGE_SECRET` (at least 32 random characters)
4. Bind it to your app: `"services": [{ "binding": "CHATGPT", "service": "chatgpt-bridge" }]`

Your app must protect these calls with its own sign-in.

## Calls

| Call | Body | Result |
|---|---|---|
| `POST /start` | | `{ url }` to open in the browser |
| `POST /finish` | `{ callback }` | status |
| `GET /status` | | `{ connected, planUsage, email, model, models, problem }` |
| `POST /model` | `{ model }` | status |
| `POST /ask` | `{ instructions, input }` | NDJSON: `{"t":"…"}` lines, then `{"done":true}` or `{"error":…}` |
| `POST /sign-out` | | revokes the session |

## Signing in from a remote host

The flow returns to `http://127.0.0.1:1455/auth/callback`, which is your computer and not the Worker. The page will not load.
Copy the full address from the address bar and pass it to `/finish`. The code in it works once and only together with the PKCE
verifier that stays in the Worker. Treat the address as a secret until sign-in has finished.

## License

MIT

## Automatic model choice

Leave the model unset and send `level: "fast" | "balanced" | "strong"` with each request. The bridge picks a model that your account lists and a matching `reasoning.effort`. If OpenAI refuses the effort value, the bridge remembers that and continues without it. The first line of every answer names the model that was really used. `history` (earlier turns) and `attachments` (images, PDFs) are optional.
