# Security policy

## Reporting a vulnerability
Please do **not** open a public issue. Use GitHub's private vulnerability reporting
(Security tab → "Report a vulnerability") with steps to reproduce. Expect an acknowledgement within 7 days.

## Supported versions
Only the latest release receives fixes.

## Deployment guidance
- Set `FORENSIGHT_ENV=production` and a random `FORENSIGHT_SECRET_KEY` of 32+ characters.
- Keep the API bound to localhost or behind a TLS reverse proxy; the compose file binds to 127.0.0.1.
- Leave active response disabled unless you have tested it; prefer dry-run first.
- Treat uploaded captures as sensitive personal data and restrict who holds analyst/admin roles.
- Only load ML model files you built yourself (`joblib` uses pickle).

## Past incident
Version 0.x committed a `.env` containing a third-party API key. That key must be revoked by the owner; the file was
removed from the tree; see `docs/HISTORY_CLEANUP.md` for the history purge procedure.
