# Patria Mail

Cloudflare-native email application for patria.top. No VPS or external mail server.

## Cloudflare resources
- Workers: API and inbound email handler
- D1: users, sessions and message metadata
- R2: raw email storage
- Email Sending binding: outbound email
- Email Routing: deliver incoming mail to this Worker's email() handler

## Setup
1. Create D1 database patria-mail; replace REPLACE_WITH_D1_DATABASE_ID in wrangler.toml with its ID.
2. Create R2 bucket patria-mail.
3. Run npm install and npm run db:migrate.
4. Onboard patria.top in Cloudflare Email Service > Email Sending.
5. Configure Email Routing catch-all to send to this Worker.
6. Deploy the Worker.

## API
POST /api/register { "username":"siam", "password":"minimum-10-characters" }
POST /api/login { "email":"siam@patria.top", "password":"..." }
POST /api/logout (Bearer token)
GET /api/messages (Bearer token)
GET /api/messages/:id (Bearer token; raw RFC822)
POST /api/send { "to":"recipient@example.com", "subject":"...", "text":"..." } (Bearer token)

Internal Patria messages are delivered through D1/R2. External mail uses Cloudflare Email Sending. Workers Free permits sends only to verified destination addresses in the Cloudflare account; arbitrary recipients require Workers Paid. Incoming mail is stored in the matching Patria mailbox. This does not provide IMAP/POP.
