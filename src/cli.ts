import { runAxiCli } from "axi-sdk-js";
import { BIN, failures, home, login, origins, search } from "./commands.js";
import { VERSION } from "./version.js";

export const DESCRIPTION =
  "Read Auth0 for agents: failed logins grouped by cause with the Action's reason inline, one login's story, and callback vs web-origin gaps, with personal data never printed";

const TIME = `  --since <time>     15m, 2h, 3d, an ISO time (UTC when no zone is given) or epoch ms; --start works too
  --until <time>     end of the window (default: now); --end works too`;

export const TOP_LEVEL_HELP = `usage: ${BIN} [command] [args] [flags]
commands[5]{command,description}:
  (none),"home view: tenant, the token's scopes, and the last 24 hours in four numbers"
  failures,"failed logins and token exchanges grouped by cause, with the Action's own reason when an Action denied the login"
  login,"one log event: what happened, which Actions ran, how long, and their console output"
  origins,"callback URLs whose site is not an allowed web origin (breaks silent login), with the origin errors they caused"
  search,"log events by type, Lucene query or text, newest first; --count-by org|client|connection|type|host|user|day|hour counts them instead"
Read-only: it sends only GET requests to the Auth0 Management API (plus the token exchange).
Structured fields with user names, emails, IPs, user agents or locations are never printed: users appear as u-<hash>. Free text (descriptions, errors, Action console lines) is pattern-redacted unless --raw.
Configuration: AUTH0_AXI_DOMAIN, AUTH0_AXI_CLIENT_ID, AUTH0_AXI_CLIENT_SECRET (or AUTH0_AXI_TOKEN), from the environment or ~/.config/auth0-axi/env.
Auth0 keeps logs for a limited time (one to thirty days, by plan); routine silent-auth "Login required" checks are counted, not listed.
examples:
  ${BIN} failures --since 24h
  ${BIN} failures --since 2026-01-05T00:00:00Z --until 2026-01-05T08:00:00Z --org acme
  ${BIN} login 90020260105081509123000000000000000000000000000000000000
  ${BIN} origins
  ${BIN} search --since 2h --type fp,f --grep timeout
  ${BIN} search --since 24h --type s --count-by org
`;

const COMMAND_HELP: Record<string, string> = {
  failures: `usage: ${BIN} failures [flags]
Failed events (wrong password, denied by an Action, callback or origin errors, failed token exchanges...) grouped by cause.
When an Action took part in a failed login, its reason (its error, or the console line that says why) is shown inline.
flags[7]:
${TIME}
  --org <name>       only this Auth0 organization
  --client <name>    only this application
  --limit <n>        causes to show (default 15)
  --full             do not shorten causes and reasons
  --raw              do not redact free text
examples:
  ${BIN} failures --since 6h
  ${BIN} failures --since 24h --org acme
`,
  login: `usage: ${BIN} login <log-id> [flags]
One log event: type, organization, application, app host, user (as u-<hash>), text, and every Action that ran for it with its duration, error and console output.
flags[2]:
  --full             every console line, unshortened (default: the last 20)
  --raw              do not redact free text
examples:
  ${BIN} login 90020260105081509123000000000000000000000000000000000000
`,
  origins: `usage: ${BIN} origins [flags]
For each single-page and regular web application: callback URL origins that are not in Allowed Web Origins
(silent login from that site fails with "does not have a registered origin"), and how many origin or callback errors each site had.
flags[4]:
${TIME}
  --client <name>    only this application
  --all              every callback origin, localhost included
examples:
  ${BIN} origins
  ${BIN} origins --client "My App" --all
`,
  search: `usage: ${BIN} search [flags]
Log events in a window, newest first: time, type, organization, text, id.
With --count-by, the number of matching events per organization, application, connection, type, app host,
user (as u-<hash>; the row count is the number of distinct users), day or hour, instead of the events.
flags[10]:
${TIME}
  --type <codes>     event type codes, comma-separated: s (login ok), f (login failed), fp (wrong password), fsa (silent auth failed), slo (logout)...
  --q <lucene>       extra Auth0 log search, e.g. 'client_name:"My App"' or 'connection:google-oauth2'
  --grep <text>      only events whose description or error contains text (case-insensitive)
  --org <name>       only this Auth0 organization
  --count-by <key>   org, client, connection, type, host, user, day or hour: counts instead of events
  --limit <n>        events (or counted values) to show (default 50)
  --full             do not shorten text
  --raw              do not redact free text
examples:
  ${BIN} search --since 2h --type fp
  ${BIN} search --since 24h --grep "callback url mismatch"
  ${BIN} search --since 24h --type s --count-by org      (successful logins per organization)
  ${BIN} search --since 24h --type s --count-by user     (how many distinct users logged in)
  ${BIN} search --since 24h --type slo --count-by host   (logouts per site)
`,
};

export async function main(argv = process.argv.slice(2)): Promise<void> {
  await runAxiCli({
    description: DESCRIPTION,
    version: VERSION,
    argv,
    topLevelHelp: TOP_LEVEL_HELP,
    getCommandHelp: (command) => (Object.hasOwn(COMMAND_HELP, command) ? COMMAND_HELP[command] : undefined),
    home: () => home(),
    commands: Object.assign(Object.create(null) as Record<string, (args: string[]) => unknown>, {
      failures: (args: string[]) => failures(args),
      login: (args: string[]) => login(args),
      origins: (args: string[]) => origins(args),
      search: (args: string[]) => search(args),
    }) as Parameters<typeof runAxiCli>[0]["commands"],
  });
}
