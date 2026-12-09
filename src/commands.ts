import { AxiError } from "axi-sdk-js";
import { realpathSync } from "node:fs";
import { delimiter, join } from "node:path";
import { bool, num, parseArgs, str, type CommandSpec } from "./args.js";
import { Auth0, loadConfig } from "./auth0.js";
import { actionReason, actionRuns, causeKey, FAIL_TYPES, hostOf, isRoutine, label, LOG_FIELDS, TYPES, toRecord, type Execution, type LogRecord, type RawLog } from "./events.js";
import { TIME_FLAGS, windowFrom, type Window } from "./time.js";
import { truncate } from "./util.js";

export const BIN = "auth0-axi";
type Out = Record<string, unknown>;

export const SPECS = {
  failures: {
    name: "failures",
    flags: { ...TIME_FLAGS, org: "string", client: "string", limit: "number", raw: "boolean", full: "boolean" },
    maxPositionals: 0,
    usage: `${BIN} failures [--since 24h] [--until <time>] [--org <name>] [--client <name>] [--limit <n>] [--full] [--raw]`,
  },
  login: { name: "login", flags: { raw: "boolean", full: "boolean" }, maxPositionals: 1, usage: `${BIN} login <log-id> [--full] [--raw]` },
  origins: {
    name: "origins",
    flags: { ...TIME_FLAGS, client: "string", all: "boolean" },
    maxPositionals: 0,
    usage: `${BIN} origins [--client <name>] [--since 24h] [--all]`,
  },
  search: {
    name: "search",
    flags: { ...TIME_FLAGS, type: "string", q: "string", grep: "string", org: "string", "count-by": "string", limit: "number", raw: "boolean", full: "boolean" },
    maxPositionals: 0,
    usage: `${BIN} search [--since 1h] [--until <time>] [--type fp,f] [--q '<lucene>'] [--grep <text>] [--org <name>] [--count-by org|client|connection|type|host|user|day|hour] [--limit <n>] [--full] [--raw]`,
  },
} satisfies Record<string, CommandSpec>;

let cached: string | undefined;
/** How to call this tool again: `auth0-axi` when it is on PATH, else `node '<this file>'`. */
export function cmd(): string {
  if (cached) return cached;
  const self = process.argv[1] ? safeRealpath(process.argv[1]) : undefined;
  cached = BIN;
  if (self) {
    const onPath = (process.env.PATH ?? "").split(delimiter).some((d) => d && safeRealpath(join(d, BIN)) === self);
    if (!onPath) cached = self.includes("'") ? `node "${self}"` : `node '${self}'`;
  }
  return cached;
}
function safeRealpath(p: string): string | undefined {
  try {
    return realpathSync(p);
  } catch {
    return undefined;
  }
}

let client: Auth0 | undefined;
/** The process-wide client (tests read its call log). */
export function api(): Auth0 {
  client ??= new Auth0(loadConfig());
  return client;
}

// ---------------------------------------------------------------------------
// Reading logs in a window.

const PAGE = 100;
// shortcut: Auth0's page-based log search stops at 1000 results; checkpoint paging would go further but
// ignores the q filter (checked live), so a busier window is marked PARTIAL instead. Upgrade if a tenant needs it.
const MAX_RESULTS = 1000;

const isoQ = (t: number) => new Date(t).toISOString().replace(/\.\d{3}Z$/, "Z");

export function windowQuery(w: Window, extra?: string): string {
  return [`date:[${isoQ(w.start)} TO ${isoQ(w.end)}]`, extra].filter(Boolean).join(" AND ");
}

/**
 * Every event matching `q`, newest first. Auth0's `total` is not a count (checked live: it equals the
 * page size whenever a page is full), so this pages until a short page and counts by itself.
 */
export async function fetchLogs(q: string): Promise<{ logs: RawLog[]; total: number; capped: boolean }> {
  const logs: RawLog[] = [];
  let full = false;
  for (let page = 0; page * PAGE < MAX_RESULTS; page += 1) {
    const batch = await api().get<RawLog[]>("logs", { q, page, per_page: PAGE, sort: "date:-1", fields: LOG_FIELDS, include_fields: true });
    logs.push(...batch);
    full = batch.length === PAGE;
    if (!full) break;
  }
  return { logs, total: logs.length, capped: full && logs.length >= MAX_RESULTS };
}

const typesQuery = (types: string[]) => `type:(${types.join(" OR ")})`;
const day = (iso: string) => iso.slice(5, 10);
const clock = (iso: string) => iso.slice(11, 19);
const when = (iso: string) => `${day(iso)} ${clock(iso)}`;
const matches = (value: string, wanted: string | undefined) => !wanted || value.toLowerCase() === wanted.toLowerCase();

function partialHelp(capped: boolean): string[] {
  return capped ? [`PARTIAL: Auth0 returns at most ${MAX_RESULTS} log events per search, and this window reached that limit (it may hold more). Narrow --since/--until`] : [];
}

/** The same command again with one flag changed, as a complete line to run. */
export function again(command: string, args: string[], flag: string, value: string | number): string {
  const kept: string[] = [];
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === `--${flag}`) i += 1;
    else if (!args[i].startsWith(`--${flag}=`)) kept.push(args[i]);
  }
  const q = (a: string) => (/^[\w@%+=:,./-]+$/.test(a) ? a : `'${a.replace(/'/g, "'\\''")}'`);
  return `${cmd()} ${command} ${[...kept, `--${flag}`, String(value)].map(q).join(" ")}`;
}

/** --q goes inside the window's AND: unbalanced parentheses could end that group early. */
function checkedQuery(q: string | undefined): string | undefined {
  if (q === undefined) return undefined;
  let depth = 0;
  // Escaped characters (\" or \( ) are literals in Lucene: drop them first, then quoted phrases.
  for (const ch of q.replace(/\\./g, "").replace(/"[^"]*"/g, "")) {
    if (ch === "(") depth += 1;
    if (ch === ")") depth -= 1;
    if (depth < 0) break;
  }
  if (depth !== 0) throw new AxiError("--q has unbalanced parentheses", "VALIDATION_ERROR", ["Balance them, or quote values that contain parentheses"]);
  return q;
}

// ---------------------------------------------------------------------------
// home

export async function home(): Promise<Out> {
  const a = api();
  const { scopes, grant } = await a.scopes();
  const writes = scopes.filter((s) => !s.startsWith("read:"));
  const w = windowFrom({}, "24h");
  const { logs, total, capped } = await fetchLogs(windowQuery(w));
  const tally = (pred: (e: RawLog) => boolean) => logs.filter(pred).length;
  const failed = logs.filter((e) => TYPES[e.type]?.[1] === "fail" && !isRoutine(e));
  const orgs = new Map<string, number>();
  for (const e of logs) if (e.type === "s") orgs.set(e.organization_name ?? "-", (orgs.get(e.organization_name ?? "-") ?? 0) + 1);
  const out: Out = {
    tenant: a.cfg.domain,
    token: `${grant}, scopes: ${scopes.join(" ") || "(none)"}`,
  };
  if (writes.length) out.warning = `the token can also change the tenant (${writes.join(" ")}); this tool only reads, but a read-only app is safer`;
  out.last_24h = {
    events: `${total}${capped ? "+ (PARTIAL)" : ""}`,
    logins_ok: tally((e) => e.type === "s"),
    failed: failed.length,
    routine_silent_auth: tally(isRoutine),
    logins_by_org: [...orgs].sort((x, y) => y[1] - x[1]).map(([o, n]) => `${o} ${n}`).join(", ") || "none",
  };
  out.help = [
    failed.length ? `Run \`${cmd()} failures --since 24h\` for the ${failed.length} failures grouped by cause, with the Action's reason` : `Run \`${cmd()} failures --since 7d\` to look further back`,
    `Run \`${cmd()} origins\` to check callback URLs against allowed web origins`,
  ];
  return out;
}

// ---------------------------------------------------------------------------
// failures

interface Group {
  cause: string;
  count: number;
  first: string;
  last: string;
  orgs: Map<string, number>;
  hosts: Set<string>;
  users: Set<string>;
  example: LogRecord;
  withActions: LogRecord[];
}

const ACTION_LOOKUPS = 10;
const PER_GROUP = 3;

export async function failures(args: string[]): Promise<Out> {
  const p = parseArgs(args, SPECS.failures);
  const w = windowFrom(p.flags, "24h");
  const raw = bool(p, "raw");
  const full = bool(p, "full");
  const { logs, capped } = await fetchLogs(windowQuery(w, typesQuery(FAIL_TYPES)));
  const scoped = logs.filter((e) => matches(e.organization_name ?? "-", str(p, "org")) && matches(e.client_name ?? "-", str(p, "client")));
  const routine = scoped.filter(isRoutine).length;
  const groups = new Map<string, Group>();
  for (const e of scoped) {
    if (isRoutine(e)) continue;
    const r = toRecord(e, raw);
    const key = causeKey(r);
    const g: Group = groups.get(key) ?? { cause: key, count: 0, first: r.time, last: r.time, orgs: new Map(), hosts: new Set(), users: new Set(), example: r, withActions: [] };
    g.count += 1;
    if (r.time < g.first) g.first = r.time;
    if (r.time > g.last) {
      g.last = r.time;
      g.example = r;
    }
    g.orgs.set(r.org, (g.orgs.get(r.org) ?? 0) + 1);
    if (r.host !== "-") g.hosts.add(r.host);
    if (r.user !== "-") g.users.add(r.user);
    if (r.executions.length) g.withActions.push(r);
    groups.set(key, g);
  }
  const sorted = [...groups.values()].sort((a, b) => b.count - a.count || b.last.localeCompare(a.last));
  // The Action's own words, for failures an Action took part in. One run could stand for a group whose
  // denials share a message but not a cause, so up to three runs per group are read (ten in all), and
  // every distinct reason is listed with how many runs it came from.
  const reasons = new Map<string, string>();
  let budget = ACTION_LOOKUPS;
  for (const g of sorted) {
    // Any failure an Action took part in, whatever its type.
    const runs = [...g.withActions].sort((a, b) => b.time.localeCompare(a.time));
    if (!runs.length) continue;
    if (budget <= 0) {
      // Out of lookups: say an Action ran, so "-" never reads as "no Action".
      reasons.set(g.cause, `(${runs.length} Action ${runs.length === 1 ? "run" : "runs"} not read: run \`${cmd()} login ${runs[0].id}\`)`);
      continue;
    }
    const seen = new Map<string, number>();
    let read = 0;
    for (const r of runs.slice(0, Math.min(PER_GROUP, budget))) {
      budget -= 1;
      read += 1;
      let why: string;
      try {
        why = actionReason(actionRuns(await api().get<Execution>(`actions/executions/${encodeURIComponent(r.executions[0])}`), raw)) || "(the Action logged no reason)";
      } catch (e) {
        if (!(e instanceof AxiError) || e.code !== "NOT_FOUND") throw e;
        why = "(Action run no longer kept)";
      }
      seen.set(why, (seen.get(why) ?? 0) + 1);
    }
    const parts = [...seen].map(([why, n]) => (seen.size > 1 ? `${why} [${n}]` : why));
    reasons.set(g.cause, `${parts.join(" | ")}${read < runs.length ? ` (from ${read} of ${runs.length} runs)` : ""}`);
  }
  const limit = num(p, "limit", 15);
  const failedCount = sorted.reduce((n, g) => n + g.count, 0);
  const cut = (s: string, n: number) => (full ? s : truncate(s, n).text);
  const out: Out = {
    window: w.label,
    count: `${failedCount} failed ${failedCount === 1 ? "event" : "events"} in ${sorted.length} ${sorted.length === 1 ? "cause" : "causes"}${routine ? `, plus ${routine} routine silent-auth checks left out` : ""}${capped ? " (PARTIAL)" : ""}`,
  };
  if (!sorted.length) {
    out.failures = "none";
  } else {
    out.failures = sorted.slice(0, limit).map((g) => ({
      cause: cut(g.cause, 160),
      count: g.count,
      first: when(g.first),
      last: when(g.last),
      orgs: [...g.orgs].sort((a, b) => b[1] - a[1]).map(([o, n]) => (g.orgs.size > 1 ? `${o} ${n}` : o)).join(", "),
      users: g.users.size,
      action: cut(reasons.get(g.cause) || "-", 300),
      example: g.example.id,
    }));
  }
  const hosts = sorted.flatMap((g) => [...g.hosts]);
  if (hosts.length) out.app_hosts = [...new Set(hosts)].join(", ");
  const help = partialHelp(capped);
  if (sorted.length > limit) help.push(`Showing ${limit} of ${sorted.length} causes: run \`${again("failures", args, "limit", sorted.length)}\` for all`);
  if (sorted.length) help.push(`Run \`${cmd()} login <example>\` for one failure's full story, including every Action's console output`);
  if (sorted.some((g) => /origin|callback url|redirect_uri/i.test(g.cause))) help.push(`Run \`${cmd()} origins\` to see which client settings miss those hosts`);
  if (help.length) out.help = help;
  return out;
}

// ---------------------------------------------------------------------------
// login: one log event and the Actions that ran for it

export async function login(args: string[]): Promise<Out> {
  const p = parseArgs(args, SPECS.login);
  const id = p.positionals[0];
  if (!id) throw new AxiError("a log id is required", "VALIDATION_ERROR", [`Usage: ${SPECS.login.usage}`, `Log ids are in the example column of \`${cmd()} failures\``]);
  const raw = bool(p, "raw");
  const full = bool(p, "full");
  const e = await api().get<RawLog>(`logs/${encodeURIComponent(id)}`, { fields: LOG_FIELDS, include_fields: true });
  const r = toRecord(e, raw);
  const out: Out = {
    event: {
      time: r.time,
      type: `${r.type} (${r.what})`,
      org: r.org,
      client: r.client,
      connection: e.connection ?? "-",
      app_host: r.host,
      user: r.user,
      text: full ? r.text : truncate(r.text, 400).text,
    },
  };
  const runs = [];
  for (const x of r.executions.slice(0, 5)) {
    try {
      runs.push(...actionRuns(await api().get<Execution>(`actions/executions/${encodeURIComponent(x)}`), raw));
    } catch (err) {
      if (!(err instanceof AxiError) || err.code !== "NOT_FOUND") throw err;
    }
  }
  if (r.executions.length) {
    out.actions = runs.length
      ? runs.map((a) => ({ action: a.action, ran: Number.isFinite(a.ms) ? `${(a.ms / 1000).toFixed(1)}s` : "?", error: a.error || "-", console_lines: a.lines.length }))
      : "the Action runs for this event are no longer kept";
    const lines = runs.flatMap((a) => a.lines.map((l) => `${a.action}: ${l}`));
    const shown = full ? lines : lines.slice(-20).map((l) => truncate(l, 300).text);
    if (shown.length) out.console = shown;
    const why = actionReason(runs);
    if (why) out.reason = why;
  } else {
    out.actions = "none ran for this event";
  }
  out.help = [`Run \`${cmd()} search --since 24h --type ${r.type}${r.org !== "-" ? ` --org ${r.org}` : ""}\` for similar events`];
  return out;
}

// ---------------------------------------------------------------------------
// origins: callback hosts that the browser-side settings do not allow, and the errors they caused

interface Client {
  name?: string;
  app_type?: string;
  callbacks?: string[];
  web_origins?: string[];
  allowed_origins?: string[];
  allowed_logout_urls?: string[];
}

const ORIGIN_ERROR = /registered origin|callback url mismatch|redirect_uri|origin .* is not allowed|web origin/i;

export function originOf(url: string): string {
  try {
    const u = new URL(url.replace("*.", "wildcard."));
    return `${u.protocol}//${u.host}`.replace("wildcard.", "*.");
  } catch {
    return "";
  }
}

function allows(list: string[] | undefined, origin: string): boolean {
  return (list ?? []).some((o) => {
    const want = originOf(o) || o.replace(/\/+$/, "");
    if (want === origin) return true;
    // Auth0 allows one wildcard label: https://*.example.com matches https://shop.example.com.
    if (want.includes("*.")) return new RegExp(`^${want.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&").replace("\\*\\.", "[^./]+\\.")}$`).test(origin);
    return false;
  });
}

export async function origins(args: string[]): Promise<Out> {
  const p = parseArgs(args, SPECS.origins);
  const w = windowFrom(p.flags, "24h");
  const clients: Client[] = [];
  let clientsCapped = false;
  for (let page = 0; ; page += 1) {
    const batch = await api().get<Client[]>("clients", {
      fields: "name,app_type,callbacks,web_origins,allowed_origins,allowed_logout_urls",
      include_fields: true,
      per_page: 100,
      page,
      is_global: false,
    });
    clients.push(...batch);
    if (batch.length < 100) break;
    if (page === 9) {
      clientsCapped = true;
      break;
    }
  }
  const { logs, capped } = await fetchLogs(windowQuery(w, typesQuery(FAIL_TYPES)));
  // Origin and callback errors per application and host, so --client sees only its own.
  const errorsBy = new Map<string, number>();
  for (const e of logs) {
    if (!ORIGIN_ERROR.test(e.description ?? "") || !matches(e.client_name ?? "", str(p, "client"))) continue;
    const host = hostOf(/(https?:\/\/[^\s'"]+)/.exec(e.description ?? "")?.[1]) || hostOf(e.details?.qs?.redirect_uri);
    if (host) errorsBy.set(`${e.client_name ?? "?"}\t${host}`, (errorsBy.get(`${e.client_name ?? "?"}\t${host}`) ?? 0) + 1);
  }
  const rows: Out[] = [];
  for (const c of clients) {
    if (!matches(c.name ?? "", str(p, "client"))) continue;
    // Web origins matter where the browser talks to Auth0 itself: single-page and regular web apps.
    if (!["spa", "regular_web"].includes(c.app_type ?? "")) continue;
    const seen = new Set<string>();
    for (const cb of c.callbacks ?? []) {
      const origin = originOf(cb);
      if (!origin || seen.has(origin)) continue;
      seen.add(origin);
      const host = origin.replace(/^https?:\/\//, "");
      const local = /^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/.test(host) || /\.localhost(:\d+)?$/.test(host);
      const missing = allows(c.web_origins, origin) ? "" : "web_origins";
      const errs = errorsBy.get(`${c.name ?? "?"}\t${host}`) ?? 0;
      if (!missing && !errs && !bool(p, "all")) continue;
      if (local && !errs && !bool(p, "all")) continue;
      rows.push({ client: c.name ?? "?", origin, missing_from: missing || "-", errors: errs });
    }
  }
  for (const [key, n] of errorsBy) {
    const [name, host] = key.split("\t");
    if (!rows.some((r) => r.client === name && String(r.origin).endsWith(`//${host}`))) rows.push({ client: name, origin: host, missing_from: "callbacks", errors: n });
  }
  rows.sort((a, b) => Number(b.errors) - Number(a.errors) || String(a.origin).localeCompare(String(b.origin)));
  const webMissing = rows.filter((r) => r.missing_from === "web_origins").length;
  const cbMissing = rows.filter((r) => r.missing_from === "callbacks").length;
  const errTotal = rows.reduce((n, r) => n + Number(r.errors), 0);
  const out: Out = {
    window: w.label,
    count: `${webMissing} callback ${webMissing === 1 ? "origin" : "origins"} not in Allowed Web Origins, ${cbMissing} ${cbMissing === 1 ? "site" : "sites"} sent to Auth0 but not in Allowed Callback URLs, ${errTotal} origin or callback ${errTotal === 1 ? "error" : "errors"} in the window${capped ? " (PARTIAL)" : ""}`,
    origins: rows.length ? rows : "none: every callback origin is also an allowed web origin, and no origin errors",
  };
  const help = [];
  if (webMissing) help.push("Silent login (getTokenSilently / web_message) from a site whose origin is not in Allowed Web Origins fails; rows with errors show it happening, rows with 0 errors may be callbacks no browser app uses. Fix in the dashboard: Applications > <app> > Settings > Allowed Web Origins");
  if (clientsCapped) help.push("PARTIAL: only the first 1000 applications were read");
  if (!bool(p, "all")) help.push("localhost origins without errors are left out: --all shows every callback origin");
  out.help = help;
  return out;
}

// ---------------------------------------------------------------------------
// search

/** What --count-by groups on. Users count by their u-<hash>, so no identity leaves the tool. */
const COUNT_KEYS: Record<string, (e: RawLog) => string> = {
  org: (e) => e.organization_name ?? "-",
  client: (e) => e.client_name ?? "-",
  connection: (e) => e.connection ?? "-",
  type: (e) => `${e.type} (${label(e.type)})`,
  host: (e) => toRecord(e).host,
  user: (e) => toRecord(e).user,
  day: (e) => e.date.slice(0, 10),
  hour: (e) => `${e.date.slice(0, 13).replace("T", " ")}:00`,
};

function countBy(by: string, hits: RawLog[], capped: boolean, w: Window, args: string[], limit: number): Out {
  const key = COUNT_KEYS[by];
  if (!key) throw new AxiError(`--count-by "${by}" is not one of: ${Object.keys(COUNT_KEYS).join(", ")}`, "VALIDATION_ERROR", [`Example: ${cmd()} search --since 24h --type s --count-by org`]);
  const counts = new Map<string, number>();
  for (const e of hits) counts.set(key(e), (counts.get(key(e)) ?? 0) + 1);
  const sorted = [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const out: Out = {
    window: w.label,
    count: `${hits.length}${capped ? "+" : ""} matching events, ${counts.size} distinct ${by} ${counts.size === 1 ? "value" : "values"}${capped ? " (PARTIAL)" : ""}`,
    counts: sorted.length ? sorted.slice(0, limit).map(([value, n]) => ({ [by]: value, events: n })) : "none",
  };
  const help = partialHelp(capped);
  if (sorted.length > limit) help.push(`Showing ${limit} of ${sorted.length} values: run \`${again("search", args, "limit", sorted.length)}\` for all`);
  if (help.length) out.help = help;
  return out;
}

export async function search(args: string[]): Promise<Out> {
  const p = parseArgs(args, SPECS.search);
  const w = windowFrom(p.flags, "1h");
  const types = str(p, "type")?.split(",").map((t) => t.trim()).filter(Boolean);
  const bad = types?.find((t) => !/^[a-z_]+$/.test(t));
  if (bad) throw new AxiError(`--type "${bad}" is not an event type code`, "VALIDATION_ERROR", [`Codes look like fp, f, fsa, s, slo: run \`${cmd()} search --help\``]);
  const extra = checkedQuery(str(p, "q"));
  const by = str(p, "count-by");
  if (by !== undefined && !COUNT_KEYS[by]) throw new AxiError(`--count-by "${by}" is not one of: ${Object.keys(COUNT_KEYS).join(", ")}`, "VALIDATION_ERROR", [`Example: ${cmd()} search --since 24h --type s --count-by org`]);
  const q = windowQuery(w, [types?.length ? typesQuery(types) : "", extra ? `(${extra})` : ""].filter(Boolean).join(" AND "));
  const { logs, capped } = await fetchLogs(q);
  const grep = str(p, "grep")?.toLowerCase();
  const raw = bool(p, "raw");
  const full = bool(p, "full");
  const hits = logs.filter((e) => matches(e.organization_name ?? "-", str(p, "org"))).filter((e) => !grep || `${e.description ?? ""} ${JSON.stringify(e.details?.error ?? "")}`.toLowerCase().includes(grep));
  const limit = num(p, "limit", 50);
  if (by !== undefined) return countBy(by, hits, capped, w, args, limit);
  const rows = hits.slice(0, limit).map((e) => {
    const r = toRecord(e, raw);
    return { time: when(r.time), type: r.type, org: r.org, text: full ? r.text : truncate(r.text || r.what, 200).text, id: r.id };
  });
  const out: Out = {
    window: w.label,
    count: `${rows.length} of ${hits.length}${capped ? "+" : ""} matching events${capped ? " (PARTIAL)" : ""}, newest first`,
    events: rows.length ? rows : "none",
  };
  const help = partialHelp(capped);
  if (hits.length > limit) help.push(`Showing ${limit} of ${hits.length}: run \`${again("search", args, "limit", Math.min(hits.length, 1000))}\` for all`);
  if (rows.length) help.push(`Run \`${cmd()} login <id>\` for one event and its Actions`);
  if (!types?.length) help.push(`Types: ${Object.keys(TYPES).slice(0, 12).map((t) => `${t} (${label(t)})`).join(", ")}...`);
  out.help = help;
  return out;
}
