<h1 align="center">auth0-axi</h1>

<h3 align="center">Why did that login fail? One command, with the Action's own reason, and nobody's email in the transcript</h3>

<p align="center">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" />
  <img alt="AXI validate: 12/12" src="https://img.shields.io/badge/axi--axi%20validate-12%2F12-brightgreen?style=flat-square" />
  <img alt="Read-only" src="https://img.shields.io/badge/Auth0-read--only-orange?style=flat-square" />
  <img alt="Node 20+" src="https://img.shields.io/badge/node-%3E%3D20-339933?style=flat-square" />
</p>

An Auth0 tenant for coding agents, designed with [AXI](https://axi.md) (Agent eXperience Interface).

When logins fail, an agent reading Auth0 by hand runs into four things at once:

- **Codes.** Log events are typed `f`, `fp`, `fsa`, `feacft`, `fcpr`... and most `fsa` events are routine "Login required" checks, not failures.
- **Two hops.** When an Action (a post-login hook) denies a login, the log only says the login failed. The reason sits in a second API, the Action's execution record, as console output.
- **Paging traps.** Log search stops at 1,000 results, its `total` field is not a count, and checkpoint paging silently drops the search filter.
- **People's data.** Every event carries a user name, email, IP, user agent and location. Read raw, they all land in the agent's transcript.

`auth0-axi` answers in a few lines of [TOON](https://toonformat.dev):

- **`failures`**: what failed, grouped by cause, with counts, first and last seen, the organizations involved, and the Action's own reason when an Action denied the login.
- **`login <id>`**: one event's story: which Actions ran, for how long, their errors and console lines.
- **`origins`**: callback URLs whose site is not an allowed web origin. That breaks silent login from that site, so each row also shows how many origin errors it caused.
- **`search`**: the events themselves, by type, Lucene query or text, or counted with `--count-by` (per organization, application, connection, type, site, user, day or hour).

<p align="center"><img alt="auth0-axi reads logs, Action executions and clients over GET, and gives the agent causes and reasons without personal data" src="docs/architecture.svg" width="860" /></p>

How it works:

- **Read-only.** It sends only GET requests to the Management API; the one POST is the token exchange. A test fails if any other method appears.
- **Private by allowlist.** Only named fields ever reach the output. The user name, email, IP, user agent and location fields are never printed; a user shows as `u-<hash>`, the same hash on every row (an unsalted hash of the user id: it keeps names out of the transcript, but someone holding the tenant's user list could match it). Free text (descriptions, error messages, Action console lines) is redacted unless `--raw`.
- **Polite to a shared tenant.** One request at a time, 429 waited out with Auth0's reset header, and the token cached in a `0600` file, since every new machine-to-machine token counts against the tenant's monthly quota.

## Benchmark

<!-- bench:start -->
<p align="center"><img alt="With auth0-axi: 9% cheaper, 23% faster, and no run saw a real user's email" src="docs/benchmark.svg" width="760" /></p>

The same headless Claude Code agent (Sonnet 5.5) answered 7 questions about a real tenant, 3 times with the plugin and 3 times without. The tenant serves dev, stage and production logins. Both conditions got the identical prompt, the same tools, and the same read-only machine-to-machine token. Neither had the `auth0` CLI, so the plain agent used `curl` against the Management API. The only difference was `--plugin-dir`. A separate script that read the API directly computed the right answers before each run. Sessions ran one at a time, because the Management API rate limit is shared by the whole tenant.

| Question (3 runs each) | Correct: without / with | Cost per question | Time | Runs that saw a real user's email |
| --- | --- | --- | --- | --- |
| Which logins failed, and why | 100% / 100% | $0.078 / **$0.052** (-33%) | 15s / **8s** (-47%) | 3 / **0** |
| Why was one login denied (the Action's reason) | 100% / 100% | $0.080 / **$0.057** (-29%) | 16s / **10s** (-38%) | 3 / **0** |
| Which callback sites miss Allowed Web Origins | 100% / 100% | $0.047 / **$0.051** (+8%) | 9s / **8s** (-3%) | 0 / **0** |
| Successful logins per organization ¹ | 100% / 100% | $0.051 / **$0.049** (-4%) | 9s / **7s** (-18%) | 3 / **0** |
| How many distinct users logged in ¹ | 100% / 100% | $0.051 / **$0.052** (+1%) | 10s / **8s** (-19%) | 3 / **0** |
| *Held out:* logouts, and the sites users returned to | 100% / 100% | $0.052 / **$0.060** (+15%) | 10s / **11s** (+9%) | 3 / **0** |
| *Held out:* which application had the most code exchanges | 100% / 100% | $0.048 / **$0.050** (+5%) | 9s / **8s** (-15%) | 3 / **0** |
| **All 42 runs** | 100% / 100% | $0.058 / **$0.053** (-9%) | 11.2s / **8.6s** (-23%) | 18 of 21 / **0 of 21** |

**Cost per question** is the API cost Claude Code reports for one whole session (`total_cost_usd`, Sonnet 5.5 prices, caching included). The last column counts runs in which an email address or a public IP appeared in a tool result; only the counts were kept, never the values.

¹ These two were held out in the first run, which they then shaped: the plugin lost on both (+19% and +13% cost), because it could list events but not count them, and `search --count-by` was added. So they are in-sample here. The two *held-out* questions were written, with their answers, before `--count-by` existed.

What the numbers say:

- **Investigation questions are where it pays:** 29% to 33% cheaper and 38% to 47% faster. "Why was this login denied" takes the plain agent two API hops (the log, then the Action's execution record); the plugin shows the Action's reason next to the failure.
- **Privacy:** the plain agent pulled real users' emails into its transcript in 18 of 21 runs. The plugin did in none.
- **Simple counting questions are about even:** the plain agent answers them with one `curl` and `jq`. The plugin is faster on most of them but cost 15% more on the logout question, where it took 5.3 turns against 3.0.
- **The first run** (v0.1.0, 5 questions, 30 runs) had the plugin -10% on cost and -16% on time, losing on the two counting questions.

Measured on 09.12.2026 with Claude Code 2.1.340, on version 0.1.1. Versions 0.1.2 and 0.1.3 change only edge cases found in review (escaped quotes in `--q`, Action reasons for other failure types, negated deny lines).
<!-- bench:end -->

## Quick start

1. In the Auth0 dashboard, create a **Machine-to-Machine** application, authorize it for the **Auth0 Management API**, and give it only `read:logs`, `read:actions`, `read:clients` and `read:organizations`. Leave user-delegated access off.
2. Put its values where only you can read them, never in a repository:

```sh
mkdir -p ~/.config/auth0-axi && touch ~/.config/auth0-axi/env && chmod 600 ~/.config/auth0-axi/env
# then add, with your own values:
#   export AUTH0_AXI_DOMAIN=<tenant>.us.auth0.com
#   export AUTH0_AXI_CLIENT_ID=<client id>
#   export AUTH0_AXI_CLIENT_SECRET=<client secret>
```

3. Run it:

```sh
npx -y auth0-axi                    # tenant, the token's scopes, the last 24 hours
npx -y auth0-axi failures --since 24h
```

The environment variables of the same names work too, and `AUTH0_AXI_TOKEN` takes a token you minted yourself.

As a Claude Code plugin:

```text
/plugin marketplace add orubin/auth0-axi
/plugin install auth0-axi@auth0-axi
```

The plugin brings the bundled CLI and a skill, and **no session-start hook**: a hook would call the tenant at the start of every session.

## Usage

These examples come from the test suite's fake tenant: the people, sites and ids are made up.

```text
$ auth0-axi failures --since 2h
window: "2026-01-05 08:54:53 to 2026-01-05 10:54:53 UTC"
count: "5 failed events in 4 causes, plus 2 routine silent-auth checks left out"
failures[4]{cause,count,first,last,orgs,users,action,example}:
  "wrong password: Wrong email or password.",2,"01-05 10:42:53","01-05 10:44:53","acme 1, globex 1",2,"-","9002026...0003"
  "login failed: Login is not possible right now, call support at <phone>",1,"01-05 10:39:53","01-05 10:39:53",globex,1,"EnrichProfile: user lookup FAILED for <email> from <ip>: timeout after 10s (ran 10.4s)","9002026...0005"
  "silent auth failed: The specified redirect_uri 'https://beta.shop.example.com/callback' does not have a registered origin.",1,"01-05 10:32:53","01-05 10:32:53","-",1,"-","9002026...0008"
  "login failed: Callback URL mismatch. http://localhost:5174/callback is not in the list of allowed callback URLs",1,"01-05 10:24:53","01-05 10:24:53","-",1,"-","9002026...0009"
app_hosts: beta.shop.example.com
help[2]: "Run `auth0-axi login <example>` for one failure's full story, including every Action's console output",Run `auth0-axi origins` to see which client settings miss those hosts
```

```text
$ auth0-axi login 9002026...0005
event:
  time: "2026-01-05T10:39:53.836Z"
  type: f (login failed)
  org: globex
  client: Shop Web
  connection: Username-Password-Authentication
  app_host: "-"
  user: u-15a422f7
  text: "Login is not possible right now, call support at <phone>"
actions[1]{action,ran,error,console_lines}:
  EnrichProfile,10.4s,"-",3
console[3]: "EnrichProfile: host from redirect_uri shop.example.com","EnrichProfile: user lookup FAILED for <email> from <ip>: timeout after 10s","EnrichProfile: access DENIED: no profile for <email>"
reason: "EnrichProfile: user lookup FAILED for <email> from <ip>: timeout after 10s (ran 10.4s)"
```

```text
$ auth0-axi origins
count: "2 callback origins not allowed as web origins, 2 origin or callback errors in the window"
origins[3]{client,origin,missing_from,errors}:
  Shop Web,"https://beta.shop.example.com","-",1
  (not in any callback list),"localhost:5174",callbacks,1
  Admin Portal,"https://admin.example.com",web_origins,0
```

`beta.shop.example.com` is allowed by the wildcard `https://*.shop.example.com`, so its error came from before the setting changed; `admin.example.com` is a callback that is not an allowed web origin, so silent login from it fails if a browser app runs there.

| Command | What it answers |
| --- | --- |
| *(none)* | Which tenant and token, which scopes (a warning if any can write), and the last 24 hours: logins, failures, routine silent-auth checks, logins per organization. |
| `failures` | What failed, grouped by cause, and why, in the Action's own words when an Action denied it. `--org`, `--client`. |
| `login <id>` | One event, and every Action that ran for it with its duration, error and console lines. |
| `origins` | Which callback sites are not allowed web origins, and how many origin or callback errors each had. `--all` adds quiet localhost entries. |
| `search` | Events by `--type fp,f`, `--q '<lucene>'`, `--grep <text>` or `--org`, newest first. `--count-by org` (or `client`, `connection`, `type`, `host`, `user`, `day`, `hour`) counts them instead: successful logins per organization, distinct users, logouts per site. |

Every command that reads logs takes `--since` and `--until` (`15m`, `2h`, `3d`, an ISO time in UTC, or epoch ms; `--start`/`--end` work too). Every command has `--help`, and an unknown flag fails with exit code 2 and the valid flags.

## Known limits

- **Retention.** Auth0 keeps logs for one to thirty days, by plan. Older windows come back empty, not wrong.
- **1,000 events per search.** A busier window is marked PARTIAL; narrow it.
- **Text redaction is a list.** Emails, phone and ID numbers, IPs, tokens and secret-named pairs in free text are redacted by pattern, and no pattern list is complete. Structured fields do not depend on it: they are allowlisted.
- **`origins` checks web origins only**, for single-page and regular web apps. It does not check Allowed Origins (CORS) or logout URLs.

## Development

```sh
npm ci
npm run check        # build, skill and bundle freshness, tests against a fake tenant
npx -y axi-axi@0.1.0 validate "node dist/bin/auth0-axi.js" --dir .
```

The tests run against `test/fake/server.mjs`, a fake tenant with synthetic data. Never commit real log events, tenant domains, client ids, organization names or hosts.

## License

MIT
