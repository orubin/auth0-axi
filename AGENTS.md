# auth0-axi

An [AXI](https://axi.md) CLI that reads an Auth0 tenant for agents. Read `README.md` first.

- Read-only by construction: `src/auth0.ts` sends only GET to the Management API; the one POST is the client-credentials exchange to `/oauth/token`. A test fails if any other method appears. Never add a write call.
- One request at a time, 429 waited out with Auth0's reset header: the Management API rate limit is shared by the whole tenant, production included.
- The token is cached in a 0600 file under `~/.cache/auth0-axi/` and reused until five minutes before it expires. Every new token counts against the tenant's monthly machine-to-machine quota.
- Privacy is an allowlist, not a filter: `src/events.ts` `toRecord` names every field that can reach output. User names, emails, IPs, user agents and locations are never read into output; users appear as `u-<hash>`. Free text (descriptions, error messages, Action console lines) goes through `src/redact.ts` unless `--raw`.
- Auth0's log search: page-based paging with `q` stops at 1000 results, and the response's `total` is not a count (it equals the page size whenever a page is full). Checkpoint paging (`from`/`take`) silently ignores `q`. So the tool pages until a short page and marks a window past 1000 PARTIAL.
- Tests run against `test/fake/server.mjs`, a fake tenant with synthetic data. Never commit real log events, tenant domains, client ids, organization names or hosts.
- No session-start hook: it would call the tenant at every session start and fail without credentials. The skill covers discovery.
- Generated files: `skills/auth0-axi/SKILL.md` (`npm run build:skill`) and `plugin/auth0-axi.mjs` (`npm run build:plugin`). `npm run check` fails when either is stale.

## Deliberate limits

- Secret-name and personal-data patterns in free text are a finite list (copied from cloudwatch-logs-axi). Structured fields do not rely on it: they are allowlisted.
- `origins` compares callback origins with Allowed Web Origins only for single-page and regular web apps; it does not check Allowed Origins (CORS) or logout URLs.
