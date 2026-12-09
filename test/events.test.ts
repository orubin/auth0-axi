import { describe, expect, it } from "vitest";
import { parseEnvFile } from "../src/auth0.js";
import { originOf } from "../src/commands.js";
import { windowFrom } from "../src/time.js";
import { actionReason, actionRuns, causeKey, hostOf, isRoutine, pseudonym, toRecord, type RawLog } from "../src/events.js";
import { parseTime } from "../src/time.js";

const base: RawLog = { date: "2026-01-05T08:21:09.077Z", type: "f", log_id: "900abc" };

describe("records", () => {
  it("keeps only allowlisted fields: never the user name, IP, user agent or location", () => {
    const e = {
      ...base,
      description: "Login failed for dana@example.com",
      user_id: "auth0|123",
      user_name: "dana@example.com",
      ip: "203.0.113.9",
      user_agent: "Chrome 140",
      location_info: { city_name: "Haifa" },
      organization_name: "acme",
      details: { qs: { redirect_uri: "https://shop.example.com/callback?code=secret" } },
    } as RawLog;
    const r = toRecord(e);
    const all = JSON.stringify(r);
    expect(all).not.toMatch(/dana@example\.com|203\.0\.113\.9|Chrome|Haifa|auth0\|123|code=secret/);
    expect(r).toMatchObject({ org: "acme", host: "shop.example.com", text: "Login failed for <email>", what: "login failed" });
    expect(r.user).toMatch(/^u-[0-9a-f]{8}$/);
  });

  it("gives one user the same pseudonym everywhere, and different users different ones", () => {
    expect(pseudonym("auth0|1")).toBe(pseudonym("auth0|1"));
    expect(pseudonym("auth0|1")).not.toBe(pseudonym("auth0|2"));
    expect(pseudonym(undefined)).toBe("-");
  });

  it("adds an error message only when it says more than the description", () => {
    expect(toRecord({ ...base, description: "Wrong email or password.", details: { error: { message: "Wrong email or password." } } }).text).toBe("Wrong email or password.");
    expect(toRecord({ ...base, description: "Denied", details: { error: { message: "rule threw" } } }).text).toBe("Denied | rule threw");
  });

  it("shows --raw text unredacted", () => {
    expect(toRecord({ ...base, description: "for dana@example.com" }, true).text).toBe("for dana@example.com");
  });

  it("groups causes across ids and numbers", () => {
    const a = causeKey(toRecord({ ...base, description: "Grant 7f3c2a90-1b2c-4d5e-8f90-123456789abc expired after 3600 seconds" }));
    const b = causeKey(toRecord({ ...base, description: "Grant 0d5e9c1a-6b7f-4e21-9c3d-aa01b2c3d4e5 expired after 7200 seconds" }));
    expect(causeKey(toRecord({ ...base, description: "http://localhost:5174/cb is not allowed" }))).toBe("login failed: http://localhost:5174/cb is not allowed");
    expect(a).toBe(b);
    expect(a).toBe("login failed: Grant <id> expired after N seconds");
  });

  it("treats silent-auth 'Login required' as routine, other silent-auth failures as real", () => {
    expect(isRoutine({ ...base, type: "fsa", description: "Login required" })).toBe(true);
    expect(isRoutine({ ...base, type: "fsa", description: "Consent required" })).toBe(true);
    expect(isRoutine({ ...base, type: "fsa", description: "The specified redirect_uri 'x' does not have a registered origin." })).toBe(false);
    expect(isRoutine({ ...base, type: "fp", description: "Login required" })).toBe(false);
  });
});

describe("Action runs", () => {
  const x = {
    results: [
      {
        action_name: "EnrichProfile",
        started_at: "2026-01-05T08:20:58.545Z",
        ended_at: "2026-01-05T08:21:09.046Z",
        response: { logs: "host from redirect_uri shop.example.com\nlookup FAILED for dana@example.com: timeout after 10s\naccess DENIED: no profile\n" },
      },
    ],
  };

  it("reads duration, console lines (redacted) and the first line that says why", () => {
    const runs = actionRuns(x);
    expect(runs[0].ms).toBe(10501);
    expect(runs[0].lines[1]).toBe("lookup FAILED for <email>: timeout after 10s");
    expect(actionReason(runs)).toBe("EnrichProfile: lookup FAILED for <email>: timeout after 10s -> access DENIED: no profile (ran 10.5s)");
  });

  it("prefers the Action's own error over its console", () => {
    const runs = actionRuns({ results: [{ action_name: "Gate", error: { message: "TypeError: cannot read 'tenant'" }, response: { logs: "starting\n" } }] });
    expect(actionReason(runs)).toBe("Gate: TypeError: cannot read 'tenant'");
  });

  it("does not take a retried step for the reason, and reports the final decision", () => {
    const runs = actionRuns({ results: [{ action_name: "Gate", response: { logs: "lookup failed once, retrying\nlookup ok\naccess DENIED: account suspended\n" } }] });
    expect(actionReason(runs)).toBe("Gate: access DENIED: account suspended");
  });

  it("does not read 'no deny rule matched' as the decision", () => {
    const runs = actionRuns({ results: [{ action_name: "Gate", response: { logs: "profile fetch failed: timeout\nno deny rule matched\n" } }] });
    expect(actionReason(runs)).toBe("Gate: profile fetch failed: timeout");
  });

  it("still sees a denial when the same line also negates another decision word", () => {
    const runs = actionRuns({ results: [{ action_name: "Gate", response: { logs: "Access denied: user not blocked by policy, MFA missing\n" } }] });
    expect(actionReason(runs)).toBe("Gate: Access denied: user not blocked by policy, MFA missing");
  });

  it("with no deciding line, reports the last failure", () => {
    const runs = actionRuns({ results: [{ action_name: "Gate", response: { logs: "cache miss error\nprofile fetch failed: status 502\n" } }] });
    expect(actionReason(runs)).toBe("Gate: profile fetch failed: status 502");
  });

  it("counts an HTTP error status as a reason", () => {
    expect(actionReason(actionRuns({ results: [{ action_name: "Gate", response: { logs: "calling profile service\nprofile service returned 503\n" } }] }))).toBe("Gate: profile service returned 503");
    expect(actionReason(actionRuns({ results: [{ action_name: "Gate", response: { logs: "fetched 200 rows\n" } }] }))).toBe("");
  });

  it("says nothing when no Action explains the failure", () => {
    expect(actionReason(actionRuns({ results: [{ action_name: "Gate", response: { logs: "all good\n" } }] }))).toBe("");
  });
});

describe("small parts", () => {
  it("reads export lines from the env file, only AUTH0_AXI_ keys, quotes stripped", () => {
    expect(parseEnvFile('export AUTH0_AXI_DOMAIN="t.example.com"\nAUTH0_AXI_CLIENT_ID=abc\n# comment\nexport OTHER=1\n')).toEqual({
      AUTH0_AXI_DOMAIN: "t.example.com",
      AUTH0_AXI_CLIENT_ID: "abc",
    });
  });

  it("takes host and origin from URLs, and nothing from junk", () => {
    expect(hostOf("https://a.example.com:8443/cb?x=1")).toBe("a.example.com:8443");
    expect(hostOf("not a url")).toBe("");
    expect(originOf("https://a.example.com/cb")).toBe("https://a.example.com");
    expect(originOf("https://*.example.com/cb")).toBe("https://*.example.com");
  });

  it("with --until alone, reaches back the default length from --until, not from now", () => {
    const w = windowFrom({ until: "2026-01-05T10:00:00Z" }, "24h", Date.parse("2026-01-09T00:00:00Z"));
    expect(new Date(w.start).toISOString()).toBe("2026-01-04T10:00:00.000Z");
  });

  it("reads windows in UTC and rejects impossible dates", () => {
    expect(parseTime("2026-01-05T10:00:00", 0)).toBe(Date.parse("2026-01-05T10:00:00Z"));
    expect(parseTime("2026-02-30", 0)).toBeUndefined();
    expect(parseTime("2h", 7_200_000)).toBe(0);
  });
});
