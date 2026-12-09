// The Auth0 Management API client. It only ever sends GET (the one POST is the token exchange to
// /oauth/token), one request at a time, and keeps the 24-hour token in a private file: every new
// client-credentials token counts against the tenant's monthly machine-to-machine quota.
import { AxiError } from "axi-sdk-js";
import { createHash } from "node:crypto";
import { chmodSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { redactText } from "./redact.js";

export interface Config {
  domain: string;
  base: string;
  clientId?: string;
  clientSecret?: string;
  token?: string;
}

const ENV_KEYS = ["AUTH0_AXI_DOMAIN", "AUTH0_AXI_CLIENT_ID", "AUTH0_AXI_CLIENT_SECRET", "AUTH0_AXI_TOKEN"] as const;

/** Values from `export KEY=value` lines, for the AUTH0_AXI_* keys only. */
export function parseEnvFile(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*(?:export\s+)?(AUTH0_AXI_[A-Z_]+)\s*=\s*(.*?)\s*$/.exec(line);
    if (m) out[m[1]] = m[2].replace(/^(["'])(.*)\1$/, "$2");
  }
  return out;
}

export function envFilePath(): string {
  return process.env.AUTH0_AXI_ENV_FILE ?? join(homedir(), ".config", "auth0-axi", "env");
}

export function loadConfig(): Config {
  let file: Record<string, string> = {};
  if (ENV_KEYS.some((k) => !process.env[k])) {
    try {
      file = parseEnvFile(readFileSync(envFilePath(), "utf8"));
    } catch {
      // no file: environment variables only
    }
  }
  const get = (k: (typeof ENV_KEYS)[number]) => process.env[k] || file[k] || undefined;
  const domain = get("AUTH0_AXI_DOMAIN")?.replace(/^https?:\/\//, "").replace(/\/+$/, "");
  const token = get("AUTH0_AXI_TOKEN");
  const clientId = get("AUTH0_AXI_CLIENT_ID");
  const clientSecret = get("AUTH0_AXI_CLIENT_SECRET");
  if (!domain || (!token && !(clientId && clientSecret))) {
    throw new AxiError("Auth0 is not configured", "NOT_CONFIGURED", [
      `Set AUTH0_AXI_DOMAIN, AUTH0_AXI_CLIENT_ID and AUTH0_AXI_CLIENT_SECRET (or AUTH0_AXI_TOKEN), or put them as \`export KEY=value\` lines in ${envFilePath()} (chmod 600)`,
      "Use a Machine-to-Machine app with read:logs, read:actions, read:clients and read:organizations on the Auth0 Management API, and nothing else",
    ]);
  }
  return { domain, base: testBase() ?? `https://${domain}`, clientId, clientSecret, token };
}

/** AUTH0_AXI_BASE_URL points the tool at a local fake tenant for tests; any other host is refused, so it can never send the secret elsewhere. */
function testBase(): string | undefined {
  const base = process.env.AUTH0_AXI_BASE_URL?.replace(/\/+$/, "");
  if (!base) return undefined;
  if (!/^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/.test(base)) {
    throw new AxiError("AUTH0_AXI_BASE_URL is only for a local test tenant (http://127.0.0.1:<port>)", "VALIDATION_ERROR", ["Unset AUTH0_AXI_BASE_URL and set AUTH0_AXI_DOMAIN"]);
  }
  return base;
}

// ---------------------------------------------------------------------------
// Token, cached in a 0600 file until five minutes before it expires.

interface Cached {
  access_token: string;
  expires_at: number;
}

function cacheFile(cfg: Config): string {
  const dir = process.env.AUTH0_AXI_CACHE_DIR ?? join(homedir(), ".cache", "auth0-axi");
  const key = createHash("sha256").update(`${cfg.domain}\n${cfg.clientId}`).digest("hex").slice(0, 16);
  return join(dir, `token-${key}.json`);
}

function readCached(cfg: Config): string | undefined {
  try {
    const file = cacheFile(cfg);
    // A cache file others can read (copied or restored with loose permissions) is locked down first.
    if ((statSync(file).mode & 0o077) !== 0) chmodSync(file, 0o600);
    const c = JSON.parse(readFileSync(file, "utf8")) as Cached;
    return c.expires_at - Date.now() > 5 * 60_000 ? c.access_token : undefined;
  } catch {
    return undefined;
  }
}

function writeCached(cfg: Config, c: Cached): void {
  const file = cacheFile(cfg);
  try {
    mkdirSync(join(file, ".."), { recursive: true, mode: 0o700 });
    writeFileSync(file, JSON.stringify(c), { mode: 0o600 });
    chmodSync(file, 0o600);
  } catch {
    // a read-only home only costs a new token next time
  }
}

async function mintToken(cfg: Config): Promise<string> {
  let res: Response;
  try {
    res = await fetch(`${cfg.base}/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ client_id: cfg.clientId, client_secret: cfg.clientSecret, audience: `https://${cfg.domain}/api/v2/`, grant_type: "client_credentials" }),
      signal: AbortSignal.timeout(20_000),
    });
  } catch {
    throw new AxiError(`cannot reach ${cfg.domain}`, "NETWORK_ERROR", ["Check AUTH0_AXI_DOMAIN and the network"]);
  }
  const body = (await res.json().catch(() => ({}))) as { access_token?: string; expires_in?: number; error?: string };
  if (!res.ok || !body.access_token) {
    throw new AxiError(`Auth0 refused the client credentials (${body.error ?? res.status})`, "AUTH_FAILED", [
      "Check AUTH0_AXI_CLIENT_ID and AUTH0_AXI_CLIENT_SECRET, and that the app is authorized for the Auth0 Management API",
    ]);
  }
  writeCached(cfg, { access_token: body.access_token, expires_at: Date.now() + (body.expires_in ?? 86_400) * 1000 });
  return body.access_token;
}

// ---------------------------------------------------------------------------
// GET requests, one at a time.

export type Query = Record<string, string | number | boolean | undefined>;

export class Auth0 {
  private token?: string;
  private queue: Promise<unknown> = Promise.resolve();
  /** Every request this process made, as "METHOD path": tests check it is GET only. */
  readonly calls: string[] = [];

  constructor(readonly cfg: Config) {
    this.token = cfg.token;
  }

  async accessToken(): Promise<string> {
    this.token ??= readCached(this.cfg) ?? (await mintToken(this.cfg));
    return this.token;
  }

  /** Scopes and grant type of the token in use, read from its payload (no API call). */
  async scopes(): Promise<{ scopes: string[]; grant: string }> {
    const payload = (await this.accessToken()).split(".")[1] ?? "";
    try {
      const claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as { scope?: string; gty?: string };
      return { scopes: (claims.scope ?? "").split(" ").filter(Boolean).sort(), grant: claims.gty ?? "?" };
    } catch {
      return { scopes: [], grant: "?" };
    }
  }

  get<T>(path: string, query: Query = {}): Promise<T> {
    const run = this.queue.then(() => this.send<T>(path, query));
    this.queue = run.catch(() => undefined);
    return run;
  }

  private async send<T>(path: string, query: Query, attempt = 0, refreshed = false): Promise<T> {
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(query)) if (v !== undefined) params.set(k, String(v));
    const url = `${this.cfg.base}/api/v2/${path}${params.size ? `?${params}` : ""}`;
    this.calls.push(`GET ${path}`);
    let res: Response;
    try {
      res = await fetch(url, { method: "GET", headers: { authorization: `Bearer ${await this.accessToken()}` }, signal: AbortSignal.timeout(20_000) });
    } catch (e) {
      if (e instanceof AxiError) throw e;
      throw new AxiError(`cannot reach ${this.cfg.domain}`, "NETWORK_ERROR", ["Check AUTH0_AXI_DOMAIN and the network"]);
    }
    if (res.ok) return (await res.json()) as T;
    const body = (await res.json().catch(() => ({}))) as { message?: string; errorCode?: string };
    if (res.status === 429 && attempt < 3) {
      // The Management API rate limit is shared by the whole tenant, production included: wait it out.
      const reset = Number(res.headers.get("x-ratelimit-reset")) * 1000 - Date.now();
      const wait = Math.min(Math.max(Number.isFinite(reset) ? reset : 1000, 500), 15_000) * (attempt + 1);
      await new Promise((r) => setTimeout(r, Number(process.env.AUTH0_AXI_RETRY_MS) || wait));
      return this.send<T>(path, query, attempt + 1, refreshed);
    }
    if (res.status === 429) throw new AxiError("Auth0 is rate limiting requests", "RATE_LIMITED", ["Wait a minute, or narrow the window"]);
    if (res.status === 401 && !refreshed && !this.cfg.token) {
      this.token = await mintToken(this.cfg);
      return this.send<T>(path, query, attempt, true);
    }
    if (res.status === 401) throw new AxiError("the Auth0 token was rejected", "AUTH_FAILED", ["If AUTH0_AXI_TOKEN is set, it may have expired: unset it or mint a new one"]);
    if (res.status === 403) {
      const scope = /expected[^:]*:\s*([\w:, ]+)/i.exec(body.message ?? "")?.[1]?.trim();
      throw new AxiError(`the token lacks the permission for ${path.split("/")[0]}${scope ? ` (needs ${scope})` : ""}`, "MISSING_SCOPE", [
        `Grant ${scope ?? "the read: scope"} to the Machine-to-Machine app on the Auth0 Management API (Applications > APIs)`,
      ]);
    }
    if (res.status === 404) throw new AxiError(`not found: ${path}`, "NOT_FOUND", ["Check the id: log ids come from `failures` or `search`"]);
    if (res.status === 400) throw new AxiError(`Auth0 rejected the request: ${redactText((body.message ?? "").slice(0, 200))}`, "AUTH0_INVALID", ["Check the --q search syntax (Lucene, e.g. type:fp AND client_name:\"My App\")"]);
    throw new AxiError(`Auth0 request failed (${res.status})`, "AUTH0_ERROR", ["Try again in a minute"]);
  }
}
