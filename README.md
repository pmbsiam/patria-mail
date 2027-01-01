# Patria Mail

Cloudflare-native email application backend for `patria.top`.

## Resources
- Cloudflare Workers: HTTP API and inbound email handler
- D1 database: accounts, sessions, message metadata
- R2 bucket: raw email storage
- Workers Email Sending binding: outbound delivery
- Cloudflare Email Routing: inbound delivery to the Worker's `email()` handler

## API
- `GET /health`
- `POST /api/register` with `{ "username": "siam", "password": "minimum-10-characters" }`
- `POST /api/login` with `{ "email": "siam@patria.top", "password": "..." }`
- `POST /api/logout` (Bearer token)
- `GET /api/messages?folder=inbox` (Bearer token)
- `GET /api/messages/:id` (Bearer token; raw RFC822)
- `POST /api/send` with `{ "to": "recipient@example.com", "subject": "...", "text": "..." }` (Bearer token)

Patria-to-Patria mail is stored in D1/R2. External outbound mail uses the Email Sending binding. External inbound mail is stored only after Email Routing has been configured to deliver to this Worker. The app API is not IMAP/POP.

## Deployment configuration
The Worker is deployed with D1 database `patria-mail` and R2 bucket `patria-mail`. Set up Email Sending for the sending domain and configure Email Routing catch-all to this Worker after the domain is active in this Cloudflare account.
