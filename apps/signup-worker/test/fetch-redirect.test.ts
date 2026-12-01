import { afterEach, describe, expect, it, vi } from "vitest";
import type { D1Like, D1PreparedLike, Env } from "../src/config";
import { sendEmail } from "../src/email";
import worker, { handleSignup } from "../src/index";
import { makeTestEnv } from "./env";

/**
 * workerd's message for `redirect: "error"` (src/workerd/api/http.c++).
 * Kept as a literal so a drift in the matcher fails this file.
 */
const REDIRECT_TYPE_ERROR = new TypeError(
  'Received a redirect response with redirect mode set to "error".',
);

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function message(): {
  from: string;
  to: string[];
  subject: string;
  html: string;
} {
  return {
    from: "GolfRaven <hello@golfraven.example>",
    to: ["player@example.com"],
    subject: "hi",
    html: "<p>hi</p>",
  };
}

function throwingDb(err: unknown): D1Like {
  const self: D1PreparedLike = {
    bind() {
      return self;
    },
    async run() {
      throw err;
    },
    async first() {
      throw err;
    },
    async all() {
      throw err;
    },
  };
  return {
    prepare() {
      return self;
    },
  };
}

function envWithDb(err: unknown): Env {
  return { ...makeTestEnv(), DB: throwingDb(err) };
}

function waitUntilCtx() {
  const waited: Promise<unknown>[] = [];
  return {
    ctx: {
      waitUntil: (p: Promise<unknown>) => {
        waited.push(p);
      },
    },
    flush: () => Promise.all(waited),
  };
}

describe("Resend fetch refuses redirects", () => {
  it("sends redirect: error on the Authorization-bearing request", async () => {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) =>
        new Response(JSON.stringify({ id: "re_123" }), { status: 200 }),
    );
    vi.stubGlobal("fetch", fetchMock);
    const env = makeTestEnv();
    await sendEmail(env, message());
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const call = fetchMock.mock.calls[0];
    expect(call?.[0]).toBe("https://api.resend.com/emails");
    expect(call?.[1]?.redirect).toBe("error");
    expect(new Headers(call?.[1]?.headers).get("Authorization")).toBe(
      `Bearer ${env.RESEND_API_KEY}`,
    );
  });

  it("rethrows the redirect TypeError instead of a network-error result", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw REDIRECT_TYPE_ERROR;
      }),
    );
    await expect(sendEmail(makeTestEnv(), message())).rejects.toBe(REDIRECT_TYPE_ERROR);
  });

  it("still maps a non-redirect TypeError to the network-error result", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new TypeError("Network connection failed: dns");
      }),
    );
    const result = await sendEmail(makeTestEnv(), message());
    expect(result).toEqual({
      ok: false,
      error: "network-error-calling-resend",
      status: "network-error",
    });
  });
});

describe("worker fetch returns 502 only for the redirect TypeError", () => {
  it("returns a short JSON 502 when a handler rejects with that TypeError", async () => {
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const { ctx } = waitUntilCtx();
    const res = await worker.fetch(
      new Request("https://golfraven.example/api/confirm?token=abc", {
        method: "POST",
      }),
      envWithDb(REDIRECT_TYPE_ERROR),
      ctx,
    );
    expect(res.status).toBe(502);
    expect(res.headers.get("content-type")).toContain("application/json");
    expect(await res.json()).toEqual({ status: "error", error: "upstream redirect" });
    expect(errorSpy).toHaveBeenCalledWith("upstream redirect refused");
  });

  it("a different TypeError stays an internal 500", async () => {
    const { ctx } = waitUntilCtx();
    const res = await worker.fetch(
      new Request("https://golfraven.example/api/confirm?token=abc", {
        method: "POST",
      }),
      envWithDb(new TypeError("Network connection failed: dns")),
      ctx,
    );
    expect(res.status).toBe(500);
    expect(await res.json()).toEqual({ status: "error", error: "internal error" });
  });
});

describe("signup background send logs a redirect and still returns 202", () => {
  it("does not follow a Resend redirect and does not change the generic 202", async () => {
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url.includes("challenges.cloudflare.com")) {
        return new Response(JSON.stringify({ success: true }), { status: 200 });
      }
      expect(url).toBe("https://api.resend.com/emails");
      expect(init?.redirect).toBe("error");
      expect(new Headers(init?.headers).get("Authorization")).toMatch(/^Bearer /);
      throw REDIRECT_TYPE_ERROR;
    });
    vi.stubGlobal("fetch", fetchMock);
    const env = makeTestEnv();
    const { ctx, flush } = waitUntilCtx();
    const body = JSON.stringify({
      email: "Player@Example.com",
      ageConfirmed: true,
      consentVersion: "2026-09-23",
      turnstileToken: "good-token",
    });
    const res = await handleSignup(
      new Request("https://golfraven.example/api/signup", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(new TextEncoder().encode(body).byteLength),
          "CF-Connecting-IP": "203.0.113.40",
        },
        body,
      }),
      env,
      ctx,
    );
    expect(res.status).toBe(202);
    await flush();
    expect(errorSpy).toHaveBeenCalledWith("upstream redirect refused");
    expect(errorSpy.mock.calls.some((call) => call[0] === "confirmation email send failed")).toBe(
      false,
    );
  });
});

describe("scheduled handler logs a redirect and leaves other errors alone", () => {
  it("logs upstream redirect refused when the cron rejects with that TypeError", async () => {
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const { ctx, flush } = waitUntilCtx();
    await worker.scheduled({}, envWithDb(REDIRECT_TYPE_ERROR), ctx);
    await flush();
    expect(errorSpy).toHaveBeenCalledWith("upstream redirect refused");
    expect(errorSpy.mock.calls.some((call) => call[0] === "retention cron failed")).toBe(false);
  });

  it("still logs retention cron failed for a non-redirect error", async () => {
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const { ctx, flush } = waitUntilCtx();
    await worker.scheduled({}, envWithDb(new Error("D1 down")), ctx);
    await flush();
    expect(errorSpy).toHaveBeenCalledWith("retention cron failed", "D1 down");
  });
});

describe("Turnstile siteverify refuses redirects", () => {
  it("sends redirect: error and a redirect is the same JSON 502", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const fetchMock = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      expect(init?.redirect).toBe("error");
      throw REDIRECT_TYPE_ERROR;
    });
    vi.stubGlobal("fetch", fetchMock);
    const { ctx } = waitUntilCtx();
    const body = JSON.stringify({
      email: "Player@Example.com",
      ageConfirmed: true,
      consentVersion: "2026-09-23",
      turnstileToken: "good-token",
    });
    const res = await worker.fetch(
      new Request("https://golfraven.example/api/signup", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(new TextEncoder().encode(body).byteLength),
          "CF-Connecting-IP": "203.0.113.41",
        },
        body,
      }),
      makeTestEnv(),
      ctx,
    );
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(res.status).toBe(502);
    expect(await res.json()).toEqual({ status: "error", error: "upstream redirect" });
  });
});
