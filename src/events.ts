// Auth0 log events in agent-sized form. Only the fields named in `toRecord` ever leave this module:
// user names, emails, IPs, user agents and locations are not read at all, and free text goes
// through redactText.
import { createHash } from "node:crypto";
import { redactText } from "./redact.js";

export type Outcome = "ok" | "fail" | "info";

/** Auth0 log event type codes: https://auth0.com/docs/deploy-monitor/logs/log-event-type-codes */
export const TYPES: Record<string, [string, Outcome]> = {
  s: ["login ok", "ok"],
  ssa: ["silent auth ok", "ok"],
  seacft: ["code exchange ok", "ok"],
  seccft: ["client credentials ok", "ok"],
  sertft: ["refresh token ok", "ok"],
  slo: ["logout ok", "ok"],
  ss: ["signup ok", "ok"],
  scp: ["password change ok", "ok"],
  scpr: ["password reset request ok", "ok"],
  sv: ["email verified", "ok"],
  sapi: ["management API write ok", "info"],
  mgmt_api_read: ["management API read", "info"],
  f: ["login failed", "fail"],
  fp: ["wrong password", "fail"],
  fu: ["unknown user", "fail"],
  fsa: ["silent auth failed", "fail"],
  feacft: ["code exchange failed", "fail"],
  feccft: ["client credentials failed", "fail"],
  fertft: ["refresh token failed", "fail"],
  fcpr: ["password reset request failed", "fail"],
  fcp: ["password change failed", "fail"],
  fs: ["signup failed", "fail"],
  fco: ["blocked by CORS", "fail"],
  fcoa: ["cross-origin auth failed", "fail"],
  fd: ["verification email failed", "fail"],
  fn: ["notification failed", "fail"],
  flo: ["logout failed", "fail"],
  fapi: ["management API write failed", "fail"],
  limit_wc: ["account blocked (too many attempts)", "fail"],
  limit_mu: ["IP blocked (too many attempts)", "fail"],
  pwd_leak: ["breached password", "fail"],
  gd_auth_failed: ["MFA failed", "fail"],
  gd_otp_rate_limit_exceed: ["MFA rate limit", "fail"],
  api_limit: ["Management API rate limit hit", "fail"],
  w: ["warning", "info"],
  depnote: ["deprecation notice", "info"],
};

export const FAIL_TYPES = Object.keys(TYPES).filter((t) => TYPES[t][1] === "fail");

export function label(type: string): string {
  return TYPES[type]?.[0] ?? type;
}

/** Silent authentication that found no session: routine (the app falls back to the login page), not a failure. */
export function isRoutine(e: RawLog): boolean {
  return e.type === "fsa" && /^(login|consent) required\.?$/i.test(e.description ?? "");
}

export interface RawLog {
  log_id?: string;
  _id?: string;
  date: string;
  type: string;
  description?: string;
  client_name?: string;
  connection?: string;
  organization_name?: string;
  user_id?: string;
  details?: {
    actions?: { executions?: string[] };
    error?: { message?: string } | string;
    qs?: { redirect_uri?: string };
    return_to?: string;
    allowed_logout_url?: string;
    [k: string]: unknown;
  };
}

/** The fields the tool asks Auth0 for: nothing personal beyond user_id, which is only hashed. */
export const LOG_FIELDS = "log_id,date,type,description,client_name,connection,organization_name,user_id,details";

export interface LogRecord {
  id: string;
  time: string;
  type: string;
  what: string;
  org: string;
  client: string;
  host: string;
  user: string;
  text: string;
  executions: string[];
}

export function hostOf(url: unknown): string {
  if (typeof url !== "string" || !url) return "";
  try {
    return new URL(url).host;
  } catch {
    return "";
  }
}

/**
 * A stable stand-in for the user: the same person reads the same across rows, and the transcript holds no
 * name, email or id. It is an unsalted hash, so someone holding the tenant's user list could match it.
 */
export function pseudonym(userId: string | undefined): string {
  if (!userId) return "-";
  return `u-${createHash("sha256").update(userId).digest("hex").slice(0, 8)}`;
}

function errorText(e: RawLog): string {
  const err = e.details?.error;
  const msg = typeof err === "string" ? err : err?.message;
  return msg && msg !== e.description ? msg : "";
}

export function toRecord(e: RawLog, raw = false): LogRecord {
  const text = [e.description ?? "", errorText(e)].filter(Boolean).join(" | ");
  return {
    id: e.log_id ?? e._id ?? "",
    time: e.date,
    type: e.type,
    what: label(e.type),
    org: e.organization_name ?? "-",
    client: e.client_name ?? "-",
    host: hostOf(e.details?.qs?.redirect_uri) || hostOf(e.details?.return_to) || hostOf(e.details?.allowed_logout_url) || "-",
    user: pseudonym(e.user_id),
    text: raw ? text : redactText(text),
    executions: e.details?.actions?.executions ?? [],
  };
}

/** The cause of a failure: its type plus its text with ids, numbers and quoted values normalized. */
export function causeKey(r: LogRecord): string {
  const text = r.text
    .replace(/\b[0-9a-f]{8}-[0-9a-f-]{27}\b/gi, "<id>")
    .replace(/\b[A-Za-z0-9_-]{24,}\b/g, "<id>")
    // Long numbers vary per event; ports (after ":") say which site, so they stay.
    .replace(/(?<![:\w])\d{4,}\b/g, "N");
  return `${r.what}: ${text || "(no description)"}`;
}

// ---------------------------------------------------------------------------
// Action executions: the reason an Action denied or broke a login.

export interface Execution {
  id?: string;
  status?: string;
  results?: {
    action_name?: string;
    error?: { message?: string; id?: string } | null;
    started_at?: string;
    ended_at?: string;
    response?: { logs?: string; error?: { message?: string } | null };
  }[];
}

export interface ActionRun {
  action: string;
  ms: number;
  error: string;
  lines: string[];
}

export function actionRuns(x: Execution, raw = false): ActionRun[] {
  const red = (s: string) => (raw ? s : redactText(s));
  return (x.results ?? []).map((r) => {
    const ms = r.started_at && r.ended_at ? Date.parse(r.ended_at) - Date.parse(r.started_at) : NaN;
    const lines = (r.response?.logs ?? "").split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    return { action: r.action_name ?? "?", ms, error: red(r.error?.message ?? r.response?.error?.message ?? ""), lines: lines.map(red) };
  });
}

// Words that say why, or an HTTP error status ("returned 503", "status 401", "HTTP 500").
const TELLING = /\b(denied|deny|failed|fail|error|timeout|timed out|refused|unauthori[sz]ed|forbidden|not found|invalid|exception)\b|\b(?:status|returned|http|code)\s*:?\s*[45]\d\d\b/i;

const DECISION = /\b(denied|deny|blocked|rejected|refused|forbidden|not allowed)\b/i;
// "no deny rule matched" or "not blocked" say nothing was decided. Each decision word is judged on its
// own, so "Access denied: user not blocked by policy" still decides (on "denied").
const NEGATED = /\b(?:no|not|without|never)\s+(?:\w+\s+)?(?:denied|deny|blocked|rejected|refused|forbidden)\b/gi;
const withoutNegated = (l: string) => l.replace(NEGATED, " ");
const decides = (l: string) => DECISION.test(withoutNegated(l));
// A line that says a step will be tried again is not why the login ended.
const RETRY = /\b(retry|retrying|will retry|trying again|attempt \d+ of \d+)\b/i;

/**
 * One line on why an Action made a login fail. The Action's own error wins. Otherwise: the last console
 * line that decides (denied, blocked...), with the last failure line before it as its cause, skipping
 * lines that say they will retry; with no deciding line, the last failure line.
 */
export function actionReason(runs: ActionRun[]): string {
  for (const r of runs) {
    const ran = Number.isFinite(r.ms) && r.ms >= 1000 ? ` (ran ${(r.ms / 1000).toFixed(1)}s)` : "";
    if (r.error) return `${r.action}: ${r.error}${ran}`;
    const lines = r.lines.filter((l) => !RETRY.test(l));
    let d = -1;
    for (let i = lines.length - 1; i >= 0 && d < 0; i -= 1) if (decides(lines[i])) d = i;
    let cause = -1;
    for (let i = (d < 0 ? lines.length : d) - 1; i >= 0 && cause < 0; i -= 1) if (!decides(lines[i]) && TELLING.test(withoutNegated(lines[i]))) cause = i;
    if (d >= 0) return `${r.action}: ${cause >= 0 ? `${lines[cause]} -> ` : ""}${lines[d]}${ran}`;
    if (cause >= 0) return `${r.action}: ${lines[cause]}${ran}`;
  }
  return "";
}
