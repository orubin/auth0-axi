import { DESCRIPTION, TOP_LEVEL_HELP } from "./cli.js";
import { BIN } from "./commands.js";

/** SKILL.md, generated from the CLI's own help so the two never drift. */
export function createSkillMarkdown(): string {
  const help = TOP_LEVEL_HELP.replaceAll(`  ${BIN}`, `  npx -y ${BIN}`);
  return `---
name: ${BIN}
description: Use whenever an Auth0 tenant needs reading - why logins fail, why a user was denied, what an Action (post-login, pre-registration) did or logged, which sites break silent login, or what happened in Auth0 logs in a time window. Read-only, never prints user emails or IPs. Use it instead of the auth0 CLI's \`logs list\`, raw Management API calls, or an Auth0 MCP for these questions.
---

# ${BIN}

${DESCRIPTION}.

Prefer it over \`auth0 logs list\`, \`auth0 api get logs\` and the Management API by hand: it groups failures by cause, follows each failed login to the Action run that denied it, separates routine silent-auth checks from real failures, and keeps people's emails and IPs out of the transcript.

## Start here

Use the first form that works:

1. \`node "\${CLAUDE_PLUGIN_ROOT}/plugin/${BIN}.mjs"\` inside the Claude Code plugin (bundled, no install)
2. \`${BIN}\` when installed with \`npm i -g ${BIN}\`
3. \`npx -y ${BIN}\` anywhere else

It needs a Machine-to-Machine app's credentials in AUTH0_AXI_DOMAIN, AUTH0_AXI_CLIENT_ID and AUTH0_AXI_CLIENT_SECRET (environment or ~/.config/auth0-axi/env). If it says NOT_CONFIGURED, a person has to create that app: never ask for or paste the secret into the conversation.

For a fixed window, pass both ends as ISO times in UTC:

\`\`\`
npx -y ${BIN} failures --since 2026-01-05T00:00:00Z --until 2026-01-05T09:00:00Z
\`\`\`

## Commands

\`\`\`
${help.trim()}
\`\`\`

## Typical investigation

1. \`npx -y ${BIN}\`: the tenant, the token's scopes, and how many logins failed in the last 24 hours.
2. \`npx -y ${BIN} failures --since 24h\`: what failed, grouped by cause, with the Action's own reason inline (for example a timed-out call the Action made).
3. \`npx -y ${BIN} login <example id>\`: one failure in full, with every Action's console lines.
4. \`npx -y ${BIN} origins\`: when failures mention "registered origin" or "Callback URL mismatch", which application setting misses which site.
5. \`npx -y ${BIN} search --since 24h --type s --count-by org\`: any "how many ... per ..." question (per organization, application, connection, type, site, user, day or hour) in one call, without listing events.
`;
}
