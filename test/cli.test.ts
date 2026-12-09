import { execFile } from "node:child_process";
import { chmodSync, mkdtempSync, readdirSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { afterEach, describe, expect, it } from "vitest";
// @ts-expect-error plain .mjs test helper
import { startFake } from "./fake/server.mjs";

const BIN = fileURLToPath(new URL("../dist/bin/auth0-axi.js", import.meta.url));
const exec = promisify(execFile);
const SECRET = "test-secret";
const PERSONAL = /person\d@example\.com|203\.0\.113\.\d|Chrome 140|Haifa|auth0\|user\d|054-123-4567/;

type Fake = { url: string; requests: string[]; mints: number; close: () => Promise<void> };
let fake: Fake | undefined;
afterEach(async () => {
  await fake?.close();
  fake = undefined;
});

async function run(args: string[], opts: { mode?: string; env?: Record<string, string>; cache?: string } = {}) {
  fake ??= (await startFake(opts.mode ?? "")) as Fake;
  const env = {
    PATH: process.env.PATH ?? "",
    HOME: mkdtempSync(join(tmpdir(), "auth0-axi-home-")),
    AUTH0_AXI_DOMAIN: "tenant.example.auth0.com",
    AUTH0_AXI_CLIENT_ID: "test-client",
    AUTH0_AXI_CLIENT_SECRET: SECRET,
    AUTH0_AXI_BASE_URL: fake.url,
    AUTH0_AXI_CACHE_DIR: opts.cache ?? mkdtempSync(join(tmpdir(), "auth0-axi-cache-")),
    AUTH0_AXI_RETRY_MS: "10",
    ...opts.env,
  };
  try {
    const r = await exec(process.execPath, [BIN, ...args], { env, timeout: 20_000 });
    return { code: 0, out: r.stdout, err: r.stderr };
  } catch (e) {
    const x = e as { code: number; stdout: string; stderr: string };
    return { code: x.code, out: x.stdout, err: x.stderr };
  }
}

describe("read-only and private by construction", () => {
  it("sends only GET to the Management API (the token exchange is the one POST)", async () => {
    for (const args of [[], ["failures"], ["origins"], ["search", "--since", "2h"]]) await run(args);
    const methods = new Set(fake!.requests.map((r) => r.split(" ")[0] + (r.includes("/oauth/token") ? " token" : "")));
    expect([...methods].sort()).toEqual(["GET", "POST token"]);
  });

  it("never prints emails, IPs, user agents, locations, user ids or the client secret", async () => {
    const outs = [];
    for (const args of [[], ["failures", "--since", "2h"], ["origins"], ["search", "--since", "2h", "--limit", "100"]]) outs.push((await run(args)).out);
    const ids = /9002026\d+/.exec(outs[2] + outs[3]);
    const all = outs.join("\n");
    expect(all).not.toMatch(PERSONAL);
    expect(all).not.toContain(SECRET);
    expect(ids).toBeTruthy();
  });

  it("caches the token in a 0600 file, so a second run mints no new one", async () => {
    const cache = mkdtempSync(join(tmpdir(), "auth0-axi-cache-"));
    await run(["search", "--since", "1h"], { cache });
    await run(["search", "--since", "1h"], { cache });
    expect(fake!.mints).toBe(1);
    const file = join(cache, readdirSync(cache)[0]);
    if (process.platform !== "win32") expect(statSync(file).mode & 0o777).toBe(0o600);
  });
});

describe("failures", () => {
  it("groups by cause, leaves routine silent auth out, and shows the Action's reason inline", async () => {
    const r = await run(["failures", "--since", "2h"]);
    expect(r.code).toBe(0);
    expect(r.out).toContain("7 failed events in 4 causes, plus 2 routine silent-auth checks left out");
    expect(r.out).toMatch(/wrong password: Wrong email or password\.",2,/);
    expect(r.out).toContain("EnrichProfile: user lookup FAILED for <email> from <ip>: timeout after 10s -> access DENIED: no profile for <email> (ran 10.4s) [2] | EnrichProfile: profile service returned 503 for <email> [1]");
    expect(r.out).toContain("app_hosts: beta.shop.example.com");
    expect(r.out).toContain("origins` to see which client settings miss those hosts");
  });

  it("filters by organization", async () => {
    const r = await run(["failures", "--since", "2h", "--org", "globex"]);
    expect(r.out).toContain("4 failed events in 2 causes");
  });

  it("asks Auth0 only for failure types in the window", async () => {
    await run(["failures", "--since", "2h"]);
    expect(fake!.requests.filter((x) => x === "GET /api/v2/actions/executions/exec-denied")).toHaveLength(2);
    expect(fake!.requests).toContain("GET /api/v2/actions/executions/exec-denied-503");
    expect(fake!.requests).not.toContain("GET /api/v2/actions/executions/exec-ok");
  });
});

describe("Action lookups", () => {
  it("reads at most ten Action runs, and says so where it stopped instead of showing '-'", async () => {
    const r = await run(["failures", "--since", "2h"], { mode: "denials" });
    expect(fake!.requests.filter((x) => x.startsWith("GET /api/v2/actions/executions/"))).toHaveLength(10);
    expect(r.out).toContain("(from 1 of 3 runs)");
    expect(r.out).toMatch(/\(3 Action runs not read: run `[^`]+ login 9002026\d+`\)/);
    expect(r.out).not.toMatch(/,"-","9002026/);
  });
});

describe("login", () => {
  it("tells one event's story with the Action's console lines redacted", async () => {
    const list = await run(["search", "--since", "2h", "--type", "f", "--grep", "not possible"]);
    const id = /"(9002026\d+)"/.exec(list.out)![1];
    const r = await run(["login", id]);
    expect(r.code).toBe(0);
    expect(r.out).toContain("type: f (login failed)");
    expect(r.out).toMatch(/EnrichProfile,10\.4s,"-",3/);
    expect(r.out).toContain("access DENIED: no profile for <email>");
    expect(r.out).toContain("Login is not possible right now, call support at <phone>");
    expect(r.out).not.toMatch(PERSONAL);
  });

  it("needs an id, and says so with exit 2", async () => {
    const r = await run(["login"]);
    expect(r.code).toBe(2);
    expect(r.out).toContain("a log id is required");
  });

  it("reports an unknown id as not found", async () => {
    const r = await run(["login", "900nope"]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("code: NOT_FOUND");
  });
});

describe("origins", () => {
  it("lists callback origins missing from web origins, honours wildcards, hides quiet localhost", async () => {
    const r = await run(["origins"]);
    expect(r.out).toMatch(/Shop Web,"https:\/\/beta\.shop\.example\.com","-",1/);
    expect(r.out).toMatch(/Admin Portal,"https:\/\/admin\.example\.com",web_origins,0/);
    expect(r.out).not.toContain("eu.shop.example.com");
    expect(r.out).not.toContain("localhost:3000");
    expect(r.out).not.toContain("Backend Job");
    const all = await run(["origins", "--all"]);
    expect(all.out).toContain("localhost:3000");
  });
});

describe("origins per application", () => {
  it("--client shows only that application's rows and errors", async () => {
    const r = await run(["origins", "--client", "Admin Portal"]);
    expect(r.out).toMatch(/Admin Portal,"https:\/\/admin\.example\.com",web_origins,0/);
    expect(r.out).not.toContain("beta.shop");
    expect(r.out).not.toContain("localhost:5174");
    expect(r.out).toContain("1 callback origin not in Allowed Web Origins, 0 sites sent to Auth0 but not in Allowed Callback URLs, 0 origin or callback errors");
  });

  it("attributes an error host outside every callback list to the application that sent it", async () => {
    const r = await run(["origins"]);
    expect(r.out).toMatch(/Shop Web,"localhost:5174",callbacks,1/);
  });
});

describe("search", () => {
  it("filters by type on the server and by text locally", async () => {
    const r = await run(["search", "--since", "2h", "--type", "fp"]);
    expect(r.out).toContain("2 of 2 matching events, newest first");
    const g = await run(["search", "--since", "2h", "--grep", "CALLBACK url"]);
    expect(g.out).toContain("1 of 1 matching events");
  });

  it("marks a window past Auth0's 1000-result limit PARTIAL and stops paging there", async () => {
    const r = await run(["search", "--since", "1h", "--limit", "5"], { mode: "many" });
    expect(r.code).toBe(0);
    expect(r.out).toContain("5 of 1000+ matching events (PARTIAL)");
    expect(r.out).toContain("Narrow --since/--until");
    expect(fake!.requests.filter((x) => x === "GET /api/v2/logs")).toHaveLength(10);
  });
});

describe("count-by", () => {
  it("counts matching events per organization, and distinct users by pseudonym", async () => {
    const r = await run(["search", "--since", "2h", "--type", "s", "--count-by", "org"]);
    expect(r.out).toContain("2 matching events, 2 distinct org values");
    expect(r.out).toMatch(/counts\[2\]\{org,events\}:\s+acme,1\s+globex,1/);
    const u = await run(["search", "--since", "2h", "--type", "fp,f", "--count-by", "user"]);
    expect(u.out).toContain("6 matching events, 6 distinct user values");
    expect(u.out).toMatch(/u-[0-9a-f]{8},1/);
    expect(u.out).not.toMatch(PERSONAL);
  });

  it("counts logouts per site from return_to", async () => {
    const r = await run(["search", "--since", "2h", "--type", "slo", "--count-by", "host"]);
    expect(r.out).toMatch(/shop\.example\.com,1/);
  });

  it("refuses an unknown key with exit 2, before any request", async () => {
    const r = await run(["search", "--count-by", "email"]);
    expect(r.code).toBe(2);
    expect(fake!.requests.filter((x) => x.startsWith("GET"))).toHaveLength(0);
    expect(r.out).toContain("is not one of: org, client, connection, type, host, user, day, hour");
  });
});

describe("input checks", () => {
  it("refuses --q with unbalanced parentheses and --type values that are not codes, before any request", async () => {
    const q = await run(["search", "--q", "type:s) OR (type:f"]);
    expect(q.code).toBe(2);
    expect(q.out).toContain("--q has unbalanced parentheses");
    const t = await run(["search", "--type", "fp,f OR x"]);
    expect(t.code).toBe(2);
    expect(fake!.requests).toHaveLength(0);
  });

  it("treats a backslash-escaped quote as a literal when checking --q", async () => {
    const r = await run(["search", "--q", '\\"x) OR (y OR \\"z" OR "w']);
    expect(r.code).toBe(2);
    expect(r.out).toContain("--q has unbalanced parentheses");
  });

  it("accepts parentheses inside quoted values", async () => {
    const r = await run(["search", "--since", "2h", "--q", 'client_name:"Shop (web)"']);
    expect(r.code).toBe(0);
  });

  it("refuses a non-local AUTH0_AXI_BASE_URL, so the secret cannot be sent elsewhere", async () => {
    const r = await run(["failures"], { env: { AUTH0_AXI_BASE_URL: "https://evil.example.net" } });
    expect(r.code).toBe(2);
    expect(r.out).toContain("only for a local test tenant");
    expect(r.out).not.toContain(SECRET);
  });

  it("gives the next step as a complete command", async () => {
    const r = await run(["search", "--since", "2h", "--limit", "1"]);
    expect(r.out).toMatch(/run `[^`]+ search --since 2h --limit \d+` for all/);
  });
});

describe("token cache permissions", () => {
  it("locks a cache file that others can read back to 0600", async () => {
    if (process.platform === "win32") return;
    const cache = mkdtempSync(join(tmpdir(), "auth0-axi-cache-"));
    await run(["search", "--since", "1h"], { cache });
    const file = join(cache, readdirSync(cache)[0]);
    chmodSync(file, 0o644);
    await run(["search", "--since", "1h"], { cache });
    expect(statSync(file).mode & 0o777).toBe(0o600);
  });
});

describe("errors", () => {
  it("waits out a 429 and carries on", async () => {
    const r = await run(["search", "--since", "2h"], { mode: "429once" });
    expect(r.code).toBe(0);
    expect(fake!.requests.filter((x) => x === "GET /api/v2/logs").length).toBeGreaterThanOrEqual(2);
  });

  it("mints a new token once when Auth0 rejects the cached one", async () => {
    const r = await run(["search", "--since", "2h"], { mode: "expired" });
    expect(r.code).toBe(0);
    expect(fake!.mints).toBe(2);
  });

  it("names the missing scope on 403", async () => {
    const r = await run(["failures"], { mode: "forbidden" });
    expect(r.code).toBe(1);
    expect(r.out).toContain("code: MISSING_SCOPE");
    expect(r.out).toContain("read:logs");
  });

  it("says what to set when it is not configured, without echoing anything secret", async () => {
    const r = await run(["failures"], { env: { AUTH0_AXI_DOMAIN: "", AUTH0_AXI_CLIENT_ID: "", AUTH0_AXI_CLIENT_SECRET: "" } });
    expect(r.code).toBe(1);
    expect(r.out).toContain("code: NOT_CONFIGURED");
    expect(r.out).toContain("read:logs, read:actions, read:clients and read:organizations");
  });

  it("reports wrong client credentials without printing them", async () => {
    const r = await run(["failures"], { env: { AUTH0_AXI_CLIENT_SECRET: "wrong-secret-value" } });
    expect(r.code).toBe(1);
    expect(r.out).toContain("code: AUTH_FAILED");
    expect(r.out).not.toContain("wrong-secret-value");
  });

  it("warns on the home view when the token can write", async () => {
    const r = await run([], { mode: "write-scopes" });
    expect(r.out).toContain("the token can also change the tenant (create:clients update:actions)");
  });
});

describe("AXI contract", () => {
  it("rejects unknown flags and impossible dates with exit 2 before any request", async () => {
    const r = await run(["failures", "--bogus"]);
    expect(r.code).toBe(2);
    expect(r.out).toContain("Valid flags for `failures`");
    const d = await run(["failures", "--since", "2026-02-30"]);
    expect(d.code).toBe(2);
    expect(fake!.requests).toHaveLength(0);
  });

  it("answers --version without a network call", async () => {
    const r = await run(["--version"]);
    expect(r.out.trim()).toBe("0.1.2");
    expect(fake!.requests).toHaveLength(0);
  });

  it("answers --version about as fast as node starts", async () => {
    const time = async (argv: string[]) => {
      const t = process.hrtime.bigint();
      await exec(process.execPath, argv);
      return Number(process.hrtime.bigint() - t) / 1e6;
    };
    const floor = Math.min(await time(["-e", "1"]), await time(["-e", "1"]), await time(["-e", "1"]));
    const ours = Math.min(await time([BIN, "--version"]), await time([BIN, "--version"]), await time([BIN, "--version"]));
    expect(ours).toBeLessThan(floor * 3 + 150);
  });

  it("has help for every command", async () => {
    for (const c of ["failures", "login", "origins", "search"]) {
      const r = await run([c, "--help"]);
      expect(r.code, c).toBe(0);
      expect(r.out, c).toContain(`usage: auth0-axi ${c}`);
    }
  });
});
