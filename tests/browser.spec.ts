import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { test, type TestContext } from "node:test";
import { betterAuth } from "better-auth";
import { getMigrations } from "better-auth/db/migration";
import { poppy, type BrowserChecks } from "better-auth-poppy";
import { issueGrant } from "./support/oauth.ts";

const host = "shop.example";
const origin = `https://${host}`;
const endpoint = origin + "/api/auth/poppy/browser-session";
const issuer = "https://issuer.example/api/auth";
const organization = { name: "Shop", domain: host };
const web = { browser_session_endpoint: endpoint };
const scope = "poppy:browser-sign-in";
const hash = (token: string) => createHash("sha256").update(token).digest("base64url");
const deadline = () => Math.floor(Date.now() / 1000) + 90;

function cookie(response: Response, name: string) {
  const header = response.headers.getSetCookie().find((item) => item.startsWith(name + "="));
  assert(header, `Missing ${name}`);
  return header.split(";")[0];
}

async function fixture(
  t: TestContext,
  checks: Partial<BrowserChecks> = {},
  clientId = "client",
  oauth: { issuer: string; disabled?: boolean } | null = { issuer },
  store?: { database: DatabaseSync; secret: string },
) {
  const { database, secret } = store ?? {
    database: new DatabaseSync(":memory:"),
    secret: crypto.randomUUID(),
  };
  if (!store) t.after(() => database.close());
  const errors: string[] = [];
  const site = poppy({ organization, web, oauth: oauth ?? undefined });
  const auth = betterAuth({
    database,
    baseURL: origin,
    secret,
    logger: {
      level: "error",
      log(_level, message) {
        errors.push(message);
      },
    },
    emailAndPassword: { enabled: true },
    plugins: [
      site.browserSession({
        async verifySession(jwt, request) {
          assert.deepEqual(request, {
            method: "POST",
            url: endpoint + "/authorize",
            audience: oauth?.issuer ?? origin,
          });
          if (jwt === "bad") return null;
          return {
            sid: "session",
            sub: "poppy-user",
            iss: clientId,
            exp: deadline(),
            ...(jwt === "guest" ? {} : { ath: jwt }),
          };
        },
        async verifyAccessToken() {
          return null;
        },
        async isActive() {
          return true;
        },
        ...checks,
      }),
    ],
  });
  if (!store) await (await getMigrations(auth.options)).runMigrations();
  const handle = (request: Request) => site.discovery(request) ?? auth.handler(request);
  const document = await (await handle(new Request(origin + "/.well-known/poppy.json"))).json();
  const endpoint: string = document.web.browser_session_endpoint;
  assert.equal(endpoint, web.browser_session_endpoint);
  async function open() {
    const page = await handle(new Request(endpoint));
    assert.equal(page.status, 200);
    assert.match(page.headers.get("content-type")!, /^text\/html/);
    assert.equal(page.headers.get("cache-control"), "no-store");
    assert.match(page.headers.get("content-security-policy")!, /frame-ancestors 'none'/);
    assert.equal(page.headers.get("cross-origin-opener-policy"), "same-origin");
    assert.equal(page.headers.get("referrer-policy"), "same-origin");
    const [header] = page.headers.getSetCookie();
    assert.equal(page.headers.getSetCookie().length, 1);
    for (const flag of ["Secure", "HttpOnly", "SameSite=Strict", "Path=/", "Max-Age=60"])
      assert(header.includes(flag));
    const code = (await page.text()).match(/name="code" value="([^"]+)"/)?.[1];
    assert(code);
    return { code, nonce: cookie(page, "__Host-poppy_join") };
  }
  const authorize = (code: string, token?: string, extra: Record<string, string> = {}) =>
    handle(
      new Request(endpoint + "/authorize", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Poppy-Version": "1.0",
          "Poppy-Session": token ? hash(token) : "guest",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
          ...extra,
        },
        body: JSON.stringify({ code }),
      }),
    );
  const submit = (code: string, cookies: string, source: string | null = origin) =>
    handle(
      new Request(endpoint, {
        method: "POST",
        headers: { ...(source === null ? {} : { origin: source }), cookie: cookies },
        body: new URLSearchParams({ code }),
      }),
    );
  const read = (cookie: string, domain = host) =>
    auth.api.getPoppySession({ headers: new Headers({ host: domain, cookie }) });
  const signOut = (cookie: string) =>
    handle(
      new Request(origin + "/api/auth/sign-out", {
        method: "POST",
        headers: { origin, cookie, "content-type": "application/json" },
        body: "{}",
      }),
    );
  return { auth, database, secret, errors, handle, open, authorize, submit, read, signOut };
}

test("OAuth authorization code + PKCE → browser join → scope-gated Better Auth session", async (t) => {
  const grant = await issueGrant(t);
  assert.equal(grant.issuer, issuer);
  let connected = true;
  const site = await fixture(
    t,
    {
      verifyAccessToken: grant.verifyAccessToken,
      async isActive() {
        return connected;
      },
    },
    grant.clientId,
  );
  const { adapter } = await site.auth.$context;
  await adapter.create({
    model: "user",
    forceAllowId: true,
    data: {
      id: grant.userId,
      name: "Shopper",
      email: "buyer@example.test",
      emailVerified: true,
      createdAt: new Date(),
      updatedAt: new Date(),
    },
  });
  async function login() {
    const { code, nonce } = await site.open();
    assert.equal((await site.authorize(code, grant.token + "invalid")).status, 401);
    const authorized = await site.authorize(code, grant.token);
    assert.equal(authorized.status, 204);
    assert(!authorized.headers.has("set-cookie"));
    assert.equal((await site.authorize(code, grant.token)).status, 400);
    const response = await site.submit(code, nonce);
    assert.equal(response.status, 303);
    assert.equal(await response.text(), "");
    assert.equal(response.headers.get("location"), "/");
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.equal(cookie(response, "__Host-poppy_join"), "__Host-poppy_join=");
    const pair = cookie(response, "__Host-poppy_session");
    assert(!pair.includes(grant.token));
    assert.equal((await site.submit(code, nonce)).status, 400);
    return pair;
  }
  const pair = await login();
  const session = await site.read(pair);
  assert(session?.signedIn);
  assert.equal(session.userIdFor("orders:read"), grant.userId);
  assert.equal(session.userIdFor("orders:write"), null);
  assert.equal(session.userIdFor(scope), null);
  assert.equal(session.poppyUserId, "poppy-user");
  assert.equal(session.clientId, grant.clientId);
  assert.equal(await site.read(pair, "other.example"), null);
  assert.equal(await site.auth.api.getSession({ headers: new Headers({ cookie: pair }) }), null);
  const list = await site.handle(
    new Request(origin + "/api/auth/list-sessions", { headers: { cookie: pair } }),
  );
  assert.equal(list.status, 401);
  const { internalAdapter } = await site.auth.$context;
  const sessions = await internalAdapter.listSessions(grant.userId);
  assert.equal(sessions.length, 1);
  assert(!pair.includes(sessions[0].token));
  assert(sessions[0].expiresAt.getTime() <= deadline() * 1000);
  for (const next of [{ issuer: origin }, null, { issuer, disabled: true }]) {
    const other = await fixture(t, {}, grant.clientId, next, site);
    assert.equal(await other.read(pair), null);
    const { code, nonce } = await site.open();
    assert.equal((await site.authorize(code, grant.token)).status, 204);
    assert.equal((await other.submit(code, nonce)).status, 400);
    assert.equal((await internalAdapter.listSessions(grant.userId)).length, 1);
  }
  assert.equal((await site.read(pair))?.userIdFor("orders:read"), grant.userId);
  await internalAdapter.deleteSession(sessions[0].token);
  assert.equal(await site.read(pair), null);
  const signedIn = await login();
  await site.signOut(signedIn);
  assert.equal(await site.read(signedIn), null);
  const second = await login();
  connected = false;
  assert.equal(await site.read(second), null);
  connected = true;
  assert.equal(await site.read(second), null);
  const third = await login();
  const { code, nonce } = await site.open();
  assert.equal((await site.authorize(code)).status, 204);
  const guest = await site.submit(code, nonce + "; " + third);
  assert.equal((await site.read(cookie(guest, "__Host-poppy_session")))?.signedIn, false);
  assert.equal(await site.read(third), null);
  const corrupted = await login();
  site.database.exec(
    `UPDATE verification SET value = json_set(value, '$.grant.scopes', 'poppy:browser-sign-in orders:read:all') WHERE identifier LIKE '%:session:%'`,
  );
  assert.equal(await site.read(corrupted), null);
});

test("a rejected origin spends the first POST even with the genuine cookie", async (t) => {
  const site = await fixture(t);
  for (const source of [null, "null", "https://foreign.example"]) {
    const { code, nonce } = await site.open();
    const tickets = site.database
      .prepare("SELECT value FROM verification WHERE identifier LIKE ?")
      .all("%:" + code);
    assert.deepEqual(
      tickets.map((row) => row.value),
      Array(2).fill(hash(nonce.split("=")[1])),
    );
    assert.equal((await site.authorize(code)).status, 204);
    for (const attempt of [source, origin]) {
      const response = await site.submit(code, nonce, attempt);
      assert.equal(response.status, 400);
      assert.equal(response.headers.get("cache-control"), "no-store");
      assert.match(response.headers.get("content-type")!, /^text\/html/);
      assert(!response.headers.has("set-cookie"));
    }
  }
});

test("removing a same-origin issuer invalidates even an unredeemed ticket", async (t) => {
  const site = await fixture(t, {}, "client", { issuer: origin });
  const guest = await fixture(t, {}, "client", null, site);
  const { code, nonce } = await site.open();
  assert.equal((await guest.authorize(code)).status, 400);
  assert.equal((await site.authorize(code)).status, 204);
  assert.equal((await guest.submit(code, nonce)).status, 400);
  const pair = cookie(await site.submit(code, nonce), "__Host-poppy_session");
  assert.equal(await guest.read(pair), null);
  assert.equal((await site.read(pair))?.sid, "session");
});

test("verifier outages deny requests, but only an explicit disconnect revokes a join", async (t) => {
  const unavailable = () => {
    throw new Error("sensitive details");
  };
  let offline = true;
  const site = await fixture(t, {
    verifySession(jwt) {
      if (jwt === "offline") unavailable();
      return Promise.resolve({
        sid: "sid",
        iss: "client",
        sub: "guest",
        exp: deadline(),
        ...(jwt === "guest" ? {} : { ath: jwt }),
      });
    },
    async verifyAccessToken() {
      return unavailable();
    },
    async isActive(grant) {
      assert.equal(grant.company, issuer);
      return offline ? unavailable() : true;
    },
  });
  const { code, nonce } = await site.open();
  for (const response of [
    await site.authorize(code, undefined, { "Poppy-Session": "offline" }),
    await site.authorize(code, "token"),
    await site.authorize(code),
  ]) {
    assert.equal(response.status, 503);
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.doesNotMatch(await response.text(), /sensitive details/);
  }
  offline = false;
  assert.equal((await site.authorize(code)).status, 204);
  const pair = cookie(await site.submit(code, nonce), "__Host-poppy_session");
  offline = true;
  await assert.rejects(site.read(pair), { status: "SERVICE_UNAVAILABLE" });
  offline = false;
  assert.equal((await site.read(pair))?.sid, "sid");
  assert.deepEqual(site.errors, Array(4).fill("Poppy verification unavailable"));
});

test("corrupt grants fail closed and a broken verification store never blocks host sign-out", async (t) => {
  const site = await fixture(t);
  const tamper = (kind: string, value: string) =>
    site.database
      .prepare(
        `UPDATE verification SET value = ${value} WHERE identifier LIKE ? AND json_valid(value)`,
      )
      .run(`%:${kind}:%`);
  for (const value of ["'{'", "json_set(value, '$.grant.company', 'https://other.example')"]) {
    const { code, nonce } = await site.open();
    assert.equal((await site.authorize(code)).status, 204);
    tamper("grant", value);
    assert.equal((await site.submit(code, nonce)).status, 400);
    const next = await site.open();
    assert.equal((await site.authorize(next.code)).status, 204);
    const pair = cookie(await site.submit(next.code, next.nonce), "__Host-poppy_session");
    tamper("session", value);
    assert.equal(await site.read(pair), null);
  }
  const login = await site.auth.api.signUpEmail({
    body: { email: "shopper@example.test", password: crypto.randomUUID(), name: "Shopper" },
    asResponse: true,
  });
  const { code, nonce } = await site.open();
  assert.equal((await site.authorize(code)).status, 204);
  const pair = cookie(await site.submit(code, nonce), "__Host-poppy_session");
  const pending = await site.open();
  site.database.exec("DROP TABLE verification");
  const unavailable = await site.submit(pending.code, pending.nonce);
  assert.equal(unavailable.status, 503);
  assert.equal(unavailable.headers.get("cache-control"), "no-store");
  assert.deepEqual(await unavailable.json(), { error: "temporarily_unavailable" });
  assert(!unavailable.headers.has("set-cookie"));
  assert(site.errors.includes("Poppy ticket storage unavailable"));
  const response = await site.signOut(
    pair + "; " + cookie(login, "__Secure-better-auth.session_token"),
  );
  assert.equal(response.status, 200);
  assert.equal(
    cookie(response, "__Secure-better-auth.session_token"),
    "__Secure-better-auth.session_token=",
  );
  assert.equal(cookie(response, "__Host-poppy_session"), "__Host-poppy_session=");
  assert(site.errors.includes("Poppy session cleanup unavailable"));
});

test("first form submission consumes the code even with a missing or mismatched cookie", async (t) => {
  const site = await fixture(t);
  for (const wrong of ["", (await site.open()).nonce]) {
    const { code, nonce } = await site.open();
    assert.equal((await site.authorize(code)).status, 204);
    for (const cookies of [wrong, nonce]) {
      const response = await site.submit(code, cookies);
      assert.equal(response.status, 400);
      assert(!response.headers.has("set-cookie"));
    }
  }
  const { code, nonce } = await site.open();
  assert.equal((await site.submit(code, nonce)).status, 400);
  assert.equal((await site.authorize(code)).status, 400);
});

test("a guest join preserves the browser's independent login and cannot be replayed", async (t) => {
  const site = await fixture(t);
  const login = await site.auth.api.signUpEmail({
    body: { email: "person@example.test", password: crypto.randomUUID(), name: "Shopper" },
    asResponse: true,
  });
  const previous = cookie(login, "__Secure-better-auth.session_token");
  const { code, nonce } = await site.open();
  const attempts = await Promise.all([site.authorize(code), site.authorize(code)]);
  assert.deepEqual(attempts.map((r) => r.status).sort(), [204, 400]);
  const submit = () => site.submit(code, nonce + "; " + previous);
  const responses = await Promise.all([submit(), submit()]);
  assert.deepEqual(responses.map((r) => r.status).sort(), [303, 400]);
  const response = responses.find((r) => r.status === 303)!;
  assert(!response.headers.get("set-cookie")!.includes("better-auth"));
  const joined = cookie(response, "__Host-poppy_session");
  const guest = await site.read(joined);
  assert.equal(guest?.signedIn, false);
  assert.equal(guest?.userIdFor("orders:read"), null);
  const headers = new Headers({ cookie: joined + "; " + previous });
  assert(await site.auth.api.getSession({ headers }));
  await site.signOut(headers.get("cookie")!);
  assert.equal((await site.read(joined))?.sid, "session");
});

test("rejects invalid proofs and tokens without consuming the pending code", async (t) => {
  const claims = {
    active: true,
    iss: issuer,
    aud: origin,
    client_id: "client",
    sub: "account",
    exp: deadline(),
    scope,
  };
  let current: Awaited<ReturnType<BrowserChecks["verifyAccessToken"]>> = claims;
  const site = await fixture(t, {
    async verifyAccessToken() {
      return current;
    },
  });
  const { code } = await site.open();
  for (const [name, value, error] of [
    ["Poppy-Version", "2.0", "version_unsupported"],
    ["Poppy-Session", "bad", "invalid_session"],
    ["Poppy-Session", "guest", "invalid_session"],
    ["Authorization", "Basic abc", "invalid_token"],
  ]) {
    const response = await site.authorize(code, "token", { [name]: value });
    assert.deepEqual(await response.json(), { error });
  }
  for (const change of [
    { active: false },
    { exp: 0 },
    { iss: "https://other.example" },
    { cnf: { jkt: "bound" } },
    { aud: origin + "/mcp" },
  ]) {
    current = { ...claims, ...change };
    const response = await site.authorize(code, "token");
    assert.equal(response.status, 401);
    assert.match(response.headers.get("www-authenticate")!, /invalid_token/);
    if (change.aud) assert.match(response.headers.get("www-authenticate")!, /resource_metadata=/);
  }
  current = { ...claims, client_id: "someone-else" };
  assert.deepEqual(await (await site.authorize(code, "token")).json(), {
    error: "invalid_session",
  });
  current = { ...claims, scope: "orders:read poppy:browser-sign-in-extra" };
  const denied = await site.authorize(code, "token");
  assert.equal(denied.status, 403);
  assert.equal(
    denied.headers.get("www-authenticate"),
    `Bearer error="insufficient_scope", scope="${scope}"`,
  );
  assert.equal((await site.authorize(code)).status, 204);
});

test("denied hosts, expired tickets and ended Sessions do not start a login", async (t) => {
  let live = false;
  const site = await fixture(t, {
    async isActive() {
      return live;
    },
  });
  assert.equal(
    (await site.handle(new Request(endpoint, { headers: { host: "shop.example:443:443" } })))
      .status,
    404,
  );
  const { code, nonce } = await site.open();
  assert.deepEqual(await (await site.authorize(code)).json(), { error: "session_ended" });
  live = true;
  assert.equal((await site.authorize(code)).status, 204);
  site.database.exec("UPDATE verification SET expiresAt = 0");
  const result = await site.submit(code, nonce);
  assert.equal(result.status, 400);
  assert(!result.headers.has("set-cookie"));
});
