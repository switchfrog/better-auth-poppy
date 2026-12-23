import type { BetterAuthPlugin, GenericEndpointContext } from "better-auth";
import { createAuthEndpoint, createAuthMiddleware } from "better-auth/api";
import { deleteSessionCookie } from "better-auth/cookies";
import type { ParsedOptions } from "poppy-core";

const path = "/poppy/browser-session";
const signIn = "poppy:browser-sign-in";
const join = "__Host-poppy_join";
const browser = "__Host-poppy_session";
const cookie = { secure: true, httpOnly: true, sameSite: "strict", path: "/" } as const;
const lifetime = 60;
const ticket = /^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/;

export type Grant = Readonly<{
  company: string;
  sid: string;
  clientId: string;
  poppyUserId: string;
  userId: string | null;
  scopes: readonly string[];
  expiresAt: number;
  authorizedAt: number;
}>;
type Binding = { grant: Grant; token?: string };

export interface BrowserChecks {
  /** Verify the delegated Session JWT, its request binding, freshness and replay (§5.3). */
  verifySession(
    jwt: string,
    request: { audience: string; url: string; method: "POST" },
  ): Promise<
    | {
        sid: string;
        iss: string;
        sub: string;
        ath?: string;
        /** Session deadline, in Unix seconds. */
        exp: number;
      }
    | "session_ended"
    | null
  >;
  /** Authenticate a user access token with the issuer. Never just decode a JWT. */
  verifyAccessToken(token: string): Promise<
    | {
        active: boolean;
        iss: string;
        sub: string;
        aud: string | string[];
        client_id: string;
        exp: number;
        scope: string;
        cnf?: unknown;
      }
    | { active: false }
    | null
  >;
  /** Check Session termination and account disconnects before each use. */
  isActive(grant: Grant): Promise<boolean>;
}

function error(error: string, status = 400, resource?: string) {
  const headers = new Headers({ "Cache-Control": "no-store" });
  if (status === 401 || status === 403) {
    let challenge = `Bearer error="${error}"`;
    if (status === 403) challenge += `, scope="${signIn}"`;
    if (resource)
      challenge += `, resource_metadata="${resource}/.well-known/oauth-protected-resource"`;
    headers.set("WWW-Authenticate", challenge);
  }
  return Response.json({ error }, { status, headers });
}

function validId(id: unknown): id is string {
  return typeof id === "string" && !!id.trim();
}

function failedJoin() {
  return new Response("<!doctype html><title>Join failed</title>Start again.", {
    status: 400,
    headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
  });
}

async function verify<T>(ctx: GenericEndpointContext, check: () => Promise<T>): Promise<T> {
  try {
    return await check();
  } catch {
    // Verifier errors can contain credentials; only record which boundary failed.
    ctx.context.logger.error("Poppy verification unavailable");
    ctx.setHeader("Cache-Control", "no-store");
    throw ctx.error("SERVICE_UNAVAILABLE", { message: "Poppy verification unavailable" });
  }
}

async function tokenHash(token: string) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  return btoa(String.fromCharCode(...new Uint8Array(digest)))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
}

async function grantFor(
  ctx: GenericEndpointContext & { request: Request },
  checks: BrowserChecks,
  endpoint: NonNullable<ParsedOptions["join"]>,
  company: string,
  oauth: ParsedOptions["document"]["auth"],
): Promise<Grant | Response> {
  const headers = ctx.request.headers;
  if (!/^1\.(?:0|[1-9]\d*)$/.test(headers.get("poppy-version") ?? ""))
    return error("version_unsupported");
  const jwt = headers.get("poppy-session");
  // Fetch folds repeated headers into a comma-separated value.
  if (!jwt || jwt.includes(",")) return error("invalid_session");
  const auth = headers.get("authorization");
  const token = /^Bearer +([a-z0-9._~+/-]+=*)$/i.exec(auth ?? "")?.[1];
  if (auth !== null && (!token || !oauth || oauth.disabled)) return error("invalid_token", 401);
  const session = await verify(ctx, () =>
    checks.verifySession(jwt, {
      audience: company,
      url: endpoint.url + "/authorize",
      method: "POST",
    }),
  );
  if (session === "session_ended") return error(session);
  if (
    !session ||
    !validId(session.sid) ||
    !validId(session.iss) ||
    !validId(session.sub) ||
    !Number.isSafeInteger(session.exp) ||
    session.ath !== (token ? await tokenHash(token) : undefined)
  )
    return error("invalid_session");
  const expiresAt = Math.min(session.exp * 1000, Date.now() + 300_000);
  if (expiresAt <= Date.now()) return error("session_ended");
  const identity = {
    company,
    sid: session.sid,
    clientId: session.iss,
    poppyUserId: session.sub,
    expiresAt,
    authorizedAt: Date.now(),
  };
  if (!token) return { ...identity, userId: null, scopes: [] };
  const claims = await verify(ctx, () => checks.verifyAccessToken(token));
  if (
    !claims ||
    claims.active !== true ||
    claims.iss !== oauth?.issuer ||
    // A Bearer exchange cannot prove possession of a sender-constrained token.
    claims.cnf !== undefined ||
    !validId(claims.sub) ||
    !Number.isSafeInteger(claims.exp) ||
    claims.exp * 1000 <= Date.now() ||
    typeof claims.scope !== "string"
  )
    return error("invalid_token", 401);
  const origin = `https://${endpoint.domain}`;
  if (!(Array.isArray(claims.aud) ? claims.aud.includes(origin) : claims.aud === origin))
    return error("invalid_token", 401, origin);
  if (claims.client_id !== session.iss) return error("invalid_session");
  const scopes = claims.scope.split(" ");
  if (!scopes.every((scope) => /^[\x21\x23-\x5b\x5d-\x7e]+$/.test(scope)))
    return error("invalid_token", 401);
  if (!scopes.includes(signIn)) return error("insufficient_scope", 403);
  return {
    ...identity,
    userId: claims.sub,
    scopes,
    expiresAt: Math.min(expiresAt, claims.exp * 1000),
  };
}

export function browserSession(config: ParsedOptions, checks: BrowserChecks) {
  const {
    join: endpoint,
    hosts,
    document: { auth, web },
  } = config;
  if (!endpoint || web.unscoped || !endpoint.path.endsWith(path))
    throw new TypeError(`Expected a scoped web.browser_session_endpoint ending in ${path}`);
  for (const method of ["verifySession", "verifyAccessToken", "isActive"] as const)
    if (typeof checks?.[method] !== "function")
      throw new TypeError(`Expected BrowserChecks.${method}`);
  const { domain: host, path: pathname } = endpoint;
  if (hosts.length !== 1 || hosts[0] !== host)
    throw new TypeError("Browser join requires one serving host matching the endpoint");
  const origin = `https://${host}`;
  const company = auth?.issuer ?? origin;
  const signed = !!auth && !auth.disabled;
  const prefix = `poppy:1:${JSON.stringify([endpoint.url, company, signed])}:`;
  const key = (kind: string, id: string) => prefix + kind + ":" + id;
  const siteFor = (headers: Headers, fallback = "") =>
    (headers.get("host") ?? fallback).toLowerCase().replace(/^([^:]+):443$/, "$1") === host;
  const matches = (request: Request, suffix = "") => {
    const url = new URL(request.url);
    return (
      config.enabled && url.pathname === pathname + suffix && siteFor(request.headers, url.host)
    );
  };
  const active = async (ctx: GenericEndpointContext, grant: Grant) =>
    (await verify(ctx, () => checks.isActive(grant))) === true && grant.expiresAt > Date.now();

  function stored(value: string): Binding | null {
    try {
      const row: Binding = JSON.parse(value);
      // A string here would turn scope membership into a substring check.
      return row?.grant?.company === company && Array.isArray(row.grant.scopes) ? row : null;
    } catch {
      return null;
    }
  }

  async function current(ctx: GenericEndpointContext, revoke = false): Promise<Binding | null> {
    const id = await ctx.getSignedCookie(browser, ctx.context.secret);
    if (!id) return null;
    const db = ctx.context.internalAdapter;
    const identifier = key("session", id);
    const entry = revoke
      ? await db.consumeVerificationValue(identifier)
      : await db.findVerificationValue(identifier);
    if (!entry) return null;
    const binding = stored(entry.value);
    if (revoke && binding?.token) await db.deleteSession(binding.token);
    return binding;
  }

  const submitted = new WeakMap<Request, { code: string; digest: string }>();
  return {
    id: "poppy",
    async onRequest(request, ctx) {
      if (request.method !== "POST" || !matches(request)) return;
      if (
        request.headers.get("content-type")?.split(";")[0].trim().toLowerCase() !==
        "application/x-www-form-urlencoded"
      )
        return { response: failedJoin() };
      const body = await request.text().catch(() => null);
      if (!body) return { response: failedJoin() };
      const fields = new URLSearchParams(body);
      const code = fields.get("code");
      if (!code || !ticket.test(code)) return { response: failedJoin() };
      // Better Auth runs CSRF before endpoint handlers; even a rejected first submission spends the code.
      let form;
      try {
        form = await ctx.internalAdapter.consumeVerificationValue(key("form", code));
      } catch {
        ctx.logger.error("Poppy ticket storage unavailable");
        return { response: error("temporarily_unavailable", 503) };
      }
      const source =
        request.headers.get("origin") ?? URL.parse(request.headers.get("referer") ?? "")?.origin;
      if (!form || source !== origin || fields.getAll("code").length !== 1)
        return { response: failedJoin() };
      submitted.set(request, { code, digest: form.value });
    },
    endpoints: {
      poppyPage: createAuthEndpoint(path, { method: "GET", requireRequest: true }, async (ctx) => {
        if (!matches(ctx.request)) return error("not_found", 404);
        const code = crypto.randomUUID();
        const nonce = crypto.randomUUID();
        const digest = await tokenHash(nonce);
        const expiresAt = new Date(Date.now() + lifetime * 1000);
        // Separate single-use tickets keep authorization and first submission atomic, even on different workers.
        for (const kind of ["form", "permit"]) {
          if (
            !(await ctx.context.internalAdapter.createVerificationValue({
              identifier: key(kind, code),
              value: digest,
              expiresAt,
            }))
          )
            return error("server_error", 500);
        }
        ctx.setCookie(join, nonce, { ...cookie, maxAge: lifetime });
        ctx.setHeader("Cache-Control", "no-store");
        ctx.setHeader(
          "Content-Security-Policy",
          "default-src 'none'; frame-ancestors 'none'; form-action 'self'",
        );
        ctx.setHeader("Cross-Origin-Opener-Policy", "same-origin");
        ctx.setHeader("Referrer-Policy", "same-origin");
        // Better Call forces bare strings to text/plain.
        return new Blob(
          [
            `<!doctype html><title>Connecting</title><form method="post"><input type="hidden" name="code" value="${code}"><button>Continue</button></form>`,
          ],
          { type: "text/html; charset=utf-8" },
        );
      }),
      authorizePoppy: createAuthEndpoint(
        `${path}/authorize`,
        {
          method: "POST",
          requireRequest: true,
          metadata: { allowedMediaTypes: ["application/json"] },
        },
        async (ctx) => {
          if (!matches(ctx.request, "/authorize")) return error("not_found", 404);
          const grant = await grantFor(ctx, checks, endpoint, company, auth);
          if (grant instanceof Response) return grant;
          if (!(await active(ctx, grant))) return error("session_ended");
          const code = ctx.body?.code;
          if (typeof code !== "string" || !ticket.test(code)) return error("invalid_request");
          const db = ctx.context.internalAdapter;
          const permit = await db.consumeVerificationValue(key("permit", code));
          if (!permit || !(await db.findVerificationValue(key("form", code))))
            return error("invalid_request");
          if (
            !(await db.createVerificationValue({
              identifier: key("grant", code),
              value: JSON.stringify({ grant }),
              expiresAt: permit.expiresAt,
            }))
          )
            return error("server_error", 500);
          return new Response(null, { status: 204, headers: { "Cache-Control": "no-store" } });
        },
      ),
      joinPoppy: createAuthEndpoint(
        path,
        {
          method: "POST",
          requireRequest: true,
          disableBody: true,
        },
        async (ctx) => {
          if (!matches(ctx.request)) return error("not_found", 404);
          const form = submitted.get(ctx.request);
          const nonce = ctx.getCookie(join);
          if (!form || !nonce || form.digest !== (await tokenHash(nonce))) return failedJoin();
          const db = ctx.context.internalAdapter;
          const entry = await db.consumeVerificationValue(key("grant", form.code));
          const grant = entry && stored(entry.value)?.grant;
          if (!grant || !(await active(ctx, grant))) return failedJoin();
          const expiresAt = new Date(grant.expiresAt);
          let token: string | undefined;
          if (grant.userId) {
            if (!(await db.findUserById(grant.userId))) return failedJoin();
            const session = await db.createSession(grant.userId, true, { expiresAt }, true);
            if (!session) return failedJoin();
            token = session.token;
          }
          const id = crypto.randomUUID();
          const saved = await db.createVerificationValue({
            identifier: key("session", id),
            value: JSON.stringify({ grant, token }),
            expiresAt,
          });
          if (!saved || grant.expiresAt <= Date.now()) {
            if (token) await db.deleteSession(token);
            return failedJoin();
          }
          await current(ctx, true);
          if (token) deleteSessionCookie(ctx);
          ctx.setCookie(join, "", { ...cookie, maxAge: 0 });
          // A normal Better Auth login cookie would unlock unscoped routes and rolling refresh.
          await ctx.setSignedCookie(browser, id, ctx.context.secret, {
            ...cookie,
            sameSite: "lax",
            expires: expiresAt,
          });
          ctx.setHeader("Cache-Control", "no-store");
          ctx.setHeader("Location", "/");
          ctx.setStatus(303);
        },
      ),
      getPoppySession: createAuthEndpoint.serverOnly(
        { method: "GET", requireHeaders: true },
        async (ctx) => {
          if (!config.enabled || !siteFor(ctx.headers)) return null;
          const binding = await current(ctx);
          if (!binding) return null;
          const { grant, token } = binding;
          if (!(await active(ctx, grant))) {
            await current(ctx, true);
            return null;
          }
          const { sid, clientId, poppyUserId, userId, scopes } = grant;
          if (token) {
            const login = await ctx.context.internalAdapter.findSession(token);
            if (
              !login ||
              login.user.id !== userId ||
              login.session.expiresAt.getTime() <= Date.now()
            )
              return null;
          }
          return {
            sid,
            clientId,
            poppyUserId,
            signedIn: !!token,
            userIdFor: (scope: string) =>
              token && scope !== signIn && scopes.includes(scope) ? userId : null,
          };
        },
      ),
    },
    hooks: {
      after: [
        {
          matcher: (ctx) => ctx.path === "/sign-out",
          handler: createAuthMiddleware(async (ctx) => {
            if (!ctx.getCookie(browser)) return;
            try {
              const binding = await current(ctx);
              if (binding && !binding.token) return;
              if (binding) await current(ctx, true);
            } catch {
              ctx.context.logger.error("Poppy session cleanup unavailable");
            }
            ctx.setCookie(browser, "", { ...cookie, maxAge: 0 });
          }),
        },
      ],
    },
  } satisfies BetterAuthPlugin;
}
