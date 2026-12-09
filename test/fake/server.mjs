// A fake Auth0 tenant for the tests: the token endpoint and the Management API routes the tool reads,
// with synthetic data in the real response shapes. The data is full of emails, IPs and user agents on
// purpose, so the tests can prove none of it is printed.
import { createServer } from "node:http";

const NOW = Date.now();
const ago = (min) => new Date(NOW - min * 60_000).toISOString();
let seq = 0;
const id = () => `9002026${String(++seq).padStart(49, "0")}`;

const person = (n) => ({
  user_id: `auth0|user${n}`,
  user_name: `person${n}@example.com`,
  ip: `203.0.113.${n}`,
  user_agent: "Chrome 140.0.0 / Mac OS X 10.15.7",
  location_info: { country_code: "IL", city_name: "Haifa" },
});

function event(type, min, extra = {}) {
  return {
    log_id: id(),
    date: ago(min),
    type,
    description: "",
    client_name: "Shop Web",
    client_id: "client-shop",
    connection: "Username-Password-Authentication",
    organization_name: "acme",
    hostname: "tenant.example.auth0.com",
    ...person(1),
    ...extra,
  };
}

export function buildLogs() {
  seq = 0;
  const logs = [
    event("s", 5, { details: { actions: { executions: ["exec-ok"] } } }),
    event("s", 6, { organization_name: "globex", ...person(2) }),
    event("fp", 10, { description: "Wrong email or password.", ...person(3), details: { error: { message: "Wrong email or password." } } }),
    event("fp", 12, { description: "Wrong email or password.", organization_name: "globex", ...person(4) }),
    event("f", 15, {
      description: "Login is not possible right now, call support at 054-123-4567",
      organization_name: "globex",
      ...person(5),
      details: { actions: { executions: ["exec-denied"] }, error: { message: "Login is not possible right now, call support at 054-123-4567" } },
    }),
    // Same message, different reasons underneath: one more timeout, and one upstream 503.
    event("f", 16, {
      description: "Login is not possible right now, call support at 054-123-4567",
      organization_name: "globex",
      ...person(6),
      details: { actions: { executions: ["exec-denied-503"] } },
    }),
    event("f", 17, {
      description: "Login is not possible right now, call support at 054-123-4567",
      organization_name: "globex",
      ...person(7),
      details: { actions: { executions: ["exec-denied"] } },
    }),
    event("fsa", 20, { description: "Login required", details: { qs: { redirect_uri: "https://shop.example.com/callback" } } }),
    event("fsa", 21, { description: "Login required" }),
    event("fsa", 22, {
      description: "The specified redirect_uri 'https://beta.shop.example.com/callback' does not have a registered origin.",
      organization_name: undefined,
      details: { qs: { redirect_uri: "https://beta.shop.example.com/callback" } },
    }),
    event("f", 30, { description: "Callback URL mismatch. http://localhost:5174/callback is not in the list of allowed callback URLs", organization_name: undefined }),
    event("slo", 40, { details: { return_to: "https://shop.example.com/" } }),
    event("seacft", 41, {}),
  ];
  return logs.map((e) => Object.fromEntries(Object.entries(e).filter(([, v]) => v !== undefined)));
}

const EXECUTIONS = {
  "exec-denied": {
    id: "exec-denied",
    status: "final",
    results: [
      {
        action_name: "EnrichProfile",
        error: null,
        started_at: ago(15.2),
        ended_at: new Date(Date.parse(ago(15.2)) + 10_400).toISOString(),
        response: {
          logs: "host from redirect_uri shop.example.com\nuser lookup FAILED for person5@example.com from 203.0.113.5: timeout after 10s\naccess DENIED: no profile for person5@example.com\n",
        },
      },
    ],
  },
  "exec-denied-503": {
    id: "exec-denied-503",
    status: "final",
    results: [{ action_name: "EnrichProfile", error: null, started_at: ago(16.1), ended_at: ago(16.09), response: { logs: "profile service returned 503 for person6@example.com\n" } }],
  },
  "exec-ok": { id: "exec-ok", status: "final", results: [{ action_name: "EnrichProfile", error: null, started_at: ago(5.1), ended_at: ago(5.09), response: { logs: "token enriched\n" } }] },
};

const CLIENTS = [
  {
    name: "Shop Web",
    app_type: "spa",
    callbacks: ["https://shop.example.com/callback", "https://beta.shop.example.com/callback", "https://eu.shop.example.com/callback", "http://localhost:3000/callback"],
    web_origins: ["https://shop.example.com", "https://*.shop.example.com"],
  },
  { name: "Admin Portal", app_type: "regular_web", callbacks: ["https://admin.example.com/cb"], web_origins: [] },
  { name: "Backend Job", app_type: "non_interactive", callbacks: [] },
];

function fakeJwt(scope) {
  const b = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${b({ alg: "RS256" })}.${b({ scope, gty: "client-credentials", exp: Math.floor(NOW / 1000) + 86400 })}.sig`;
}

/** Applies the parts of Auth0's Lucene log search the tool sends: date:[A TO B] and type:(a OR b). */
function search(logs, q) {
  let out = logs;
  const d = /date:\[(\S+) TO (\S+)\]/.exec(q ?? "");
  if (d) out = out.filter((e) => e.date >= d[1].replace(/Z$/, "") && e.date <= d[2].replace(/Z$/, ".999Z"));
  const t = /type:\(([^)]+)\)/.exec(q ?? "") ?? /type:(\w+)/.exec(q ?? "");
  if (t) {
    const types = t[1].split(/\s+OR\s+/);
    out = out.filter((e) => types.includes(e.type));
  }
  return out;
}

/**
 * Starts the fake. mode: "" | "429once" | "expired" | "forbidden" | "many" | "write-scopes".
 * Returns { url, requests, mints, close }.
 */
export async function startFake(mode = "") {
  let logs = buildLogs();
  if (mode === "many") logs = Array.from({ length: 1200 }, (_, i) => event("fp", 1 + i * 0.01, { description: "Wrong email or password." }));
  // Five causes, three Action denials each: more than the ten Action lookups one command makes.
  if (mode === "denials") logs = Array.from({ length: 15 }, (_, i) => event("f", 1 + i, { description: `Denied by policy ${"ABCDE"[i % 5]}`, details: { actions: { executions: ["exec-denied"] } } }));
  const state = { requests: [], mints: 0, limited: false, expired: false };
  const server = createServer((req, res) => {
    const url = new URL(req.url, "http://x");
    state.requests.push(`${req.method} ${url.pathname}`);
    const send = (status, body, headers = {}) => {
      res.writeHead(status, { "content-type": "application/json", ...headers });
      res.end(JSON.stringify(body));
    };
    if (url.pathname === "/oauth/token") {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const b = JSON.parse(body || "{}");
        if (req.method !== "POST" || b.client_id !== "test-client" || b.client_secret !== "test-secret") return send(401, { error: "access_denied", error_description: "Unauthorized" });
        state.mints += 1;
        const scope = mode === "write-scopes" ? "read:logs read:clients create:clients update:actions" : "read:logs read:clients read:actions read:organizations";
        send(200, { access_token: fakeJwt(scope), expires_in: 86400, token_type: "Bearer" });
      });
      return;
    }
    if (req.method !== "GET") return send(405, { message: "method not allowed" });
    if (!/^Bearer \S+\.\S+\.\S+$/.test(req.headers.authorization ?? "")) return send(401, { statusCode: 401, message: "Missing authentication" });
    if (mode === "expired" && !state.expired) {
      state.expired = true;
      return send(401, { statusCode: 401, error: "Unauthorized", message: "Expired token received for JSON Web Token validation" });
    }
    if (mode === "429once" && !state.limited) {
      state.limited = true;
      return send(429, { statusCode: 429, message: "Too Many Requests" }, { "x-ratelimit-reset": String(Math.floor(Date.now() / 1000)) });
    }
    if (url.pathname === "/api/v2/logs") {
      if (mode === "forbidden") return send(403, { statusCode: 403, error: "Forbidden", message: "Insufficient scope, expected any of: read:logs", errorCode: "insufficient_scope" });
      const page = Number(url.searchParams.get("page") ?? 0);
      const per = Number(url.searchParams.get("per_page") ?? 50);
      const hits = search(logs, url.searchParams.get("q")).sort((a, b) => b.date.localeCompare(a.date));
      if ((page + 1) * per > 1000) return send(400, { statusCode: 400, message: "You can only page through the first 1000 records" });
      return send(200, hits.slice(page * per, page * per + per));
    }
    const one = /^\/api\/v2\/logs\/(.+)$/.exec(url.pathname);
    if (one) {
      const e = logs.find((x) => x.log_id === decodeURIComponent(one[1]));
      return e ? send(200, e) : send(404, { statusCode: 404, message: "log not found" });
    }
    const ex = /^\/api\/v2\/actions\/executions\/(.+)$/.exec(url.pathname);
    if (ex) {
      const x = EXECUTIONS[decodeURIComponent(ex[1])];
      return x ? send(200, x) : send(404, { statusCode: 404, message: "execution not found" });
    }
    if (url.pathname === "/api/v2/clients") return send(200, CLIENTS);
    send(404, { statusCode: 404, message: "Not Found" });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}`,
    get requests() {
      return state.requests;
    },
    get mints() {
      return state.mints;
    },
    close: () => new Promise((r) => server.close(r)),
  };
}
