# Patria Mail

Dedicated repository for the Patria Mail platform.

## Cloudflare Workers Git integration

Connect this repository to Cloudflare Workers & Pages using:

- Repository: `https://github.com/pmbsiam/patria-mail`
- Production branch: `main`
- Root directory: repository root (`/`)
- Worker entry point: `src/index.ts`
- Configuration: `wrangler.toml`
- Build command: none
- Deploy command: `npx wrangler deploy`

## Required Worker settings

Set these in Cloudflare Worker **Settings → Variables and Secrets**:

- `BACKEND_ORIGIN`: HTTPS origin of the separately hosted Patria backend, for example `https://backend-origin.example`. Use the real backend host, not `api.patria.top` when that hostname routes to this Worker.
- `EDGE_SHARED_SECRET`: a long random secret stored as a Worker secret and as a matching secret in the backend. Never commit it or expose it to browser code.
- `CORS_ORIGINS`: comma-separated browser origins. The repository default allows `https://account.patria.top` and `https://mail.patria.top`.

The gateway exposes `/health`, which reports whether the backend origin and shared secret are configured. It does not test mailbox delivery or claim that the backend is healthy. Requests are proxied to the configured HTTPS backend; upstream failures return a gateway error.

## Important architecture boundary

The Worker is an API gateway only. It does not provide mailbox storage, user registration, SMTP, IMAP, inbound mail delivery, outbound mail transport, or the webmail front end. Those require a separately deployed backend, database, mail transport and mailbox infrastructure.

A functioning email service also needs DNS and deliverability configuration: MX, SPF, DKIM, DMARC, reverse DNS/PTR, a stable public IP and reachable SMTP ports. Confirm outbound and inbound port 25 access before relying on a VPS for direct mail delivery.

## Deployment checklist

1. Configure `BACKEND_ORIGIN` and `EDGE_SHARED_SECRET` in Cloudflare.
2. Deploy the latest `main` branch.
3. Add the custom domain/route `api.patria.top` to this Worker.
4. Verify `https://api.patria.top/health`.
5. Deploy the backend on a different HTTPS origin and configure its matching edge secret.
6. Test signup, authentication, mailbox operations, inbound delivery, outbound delivery and IMAP/SMTP independently.

Do not treat the project as a live mail service until those end-to-end tests pass.
