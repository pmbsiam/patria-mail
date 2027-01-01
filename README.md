# Patria Mail

Dedicated repository for the Patria Mail platform.

## Cloudflare Workers Git integration

Connect this repository to Cloudflare Workers & Pages using:

- Repository: `https://github.com/pmbsiam/patria-mail`
- Production branch: `main`
- Root directory: repository root (`/`)
- Worker entry point: `src/index.ts`
- Configuration: `wrangler.toml`

Configure these Worker variables/secrets in Cloudflare:

- `BACKEND_ORIGIN`: HTTPS origin of the separately hosted Patria backend. Do not point this back to `api.patria.top` if that hostname routes to this Worker.
- `EDGE_SHARED_SECRET`: secret shared with the backend. Add as a secret, never commit it.
- `CORS_ORIGINS`: comma-separated allowed web origins; default values are in wrangler.toml.

The Worker is an API gateway only. It does not provide mailbox storage, SMTP, IMAP, inbound mail delivery, or outbound mail transport. Those require a separately deployed backend and mail-server infrastructure.

## Current state

The Worker gateway source and Cloudflare configuration are committed. The backend origin and shared secret still need configuration before requests can be proxied successfully. No live mail service is claimed as deployed or verified.
