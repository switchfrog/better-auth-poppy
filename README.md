# better-auth-poppy

Serve [Personal Agent Protocol (Poppy 1.0)](https://personalagentprotocol.org/docs/1.0/spec) discovery and [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) OAuth metadata alongside Better Auth. The optional browser sign-in plugin gives an agent access to specific routes without handing it a regular login cookie.

```sh
npm install better-auth-poppy
```

Requires Node 22.19+ with peer dependencies `better-auth@^1.7.30` and `better-call@~1.4.5`. Ships dual ESM and CommonJS; `better-auth-poppy/discovery` has no Better Auth or Node built-in imports and runs on any Fetch runtime.

## Publish discovery

Better Auth mounts plugin routes under `/api/auth` by default, while Personal Agents look for discovery at the origin root. Compile `discovery` once at startup and run it ahead of your router:

```ts
import { discovery, type PoppyOptions } from "better-auth-poppy/discovery";

const serve = discovery({
  organization: { name: "Shop", domain: "shop.example" },
  manageOAuthRoute: true,
} satisfies PoppyOptions);

export function handle(request: Request) {
  return serve(request) ?? app(request);
}
```

Here `app` is your existing Fetch handler. Send the configured `Host` header when testing locally (`localhost` is rejected and unlisted hosts return `404`):

```sh
curl -i -H 'Host: shop.example' http://127.0.0.1:3000/.well-known/poppy.json
curl -i -H 'Host: shop.example' http://127.0.0.1:3000/.well-known/oauth-protected-resource
```

Expect `200` with `"web":{}` on the first and a JSON `404` (`{"error":"not_found"}`) on the second, both with `Cache-Control: no-store` and `Vary: Host`. A JSON `404` tells an agent cleanly that OAuth isn't configured; an SPA catch-all returning your homepage with `200` does not.

`manageOAuthRoute` defaults to `false` until you configure `oauth`, then `true`. Set `manageOAuthRoute: false` if your app already serves `/.well-known/oauth-protected-resource`. When managed metadata is enabled, the root route publishes `resource: "https://<host>"`, and any same-host MCP endpoint in `apis` (such as `https://shop.example/mcp`, lowercase host with no query or trailing slash) or path in `oauth.resourcePaths` automatically gets its own path-scoped RFC 9728 document at `/.well-known/oauth-protected-resource/<path>`.

## Let an agent sign in

If an agent is approved to read orders, handing its browser a regular Better Auth session cookie would unlock every route in your app—including changing the account email—and allow rolling refresh.

Poppy calls connecting an agent's browser to its Session a _join_. A signed-in join creates a short-lived Better Auth session so the account owner can still list and revoke it from a normal login, without ever sending that session token to the agent's browser. Instead, the browser receives a separate signed `__Host-poppy_session` cookie. **Existing routes that call `auth.api.getSession()` ignore that cookie.** Opt in explicitly on routes where you check a scope.

Swap `discovery` for `poppy`, register `site.browserSession(checks)` on Better Auth, and route `/api/auth/*` to `auth.handler(request)`:

```ts
import { betterAuth } from "better-auth";
import { poppy, type BrowserChecks, type Grant, type PoppyOptions } from "better-auth-poppy";

const baseURL = "https://shop.example";

const checks: BrowserChecks = {
  async verifySession(jwt, request) {
    // Verify the Poppy-Session JWT (§5.3) against request.audience, request.url, and request.method.
    return verifyPoppySessionJwt(jwt, request);
  },
  async verifyAccessToken(token) {
    // Authenticate the user access token with your OAuth issuer (never just decode a JWT).
    // client_id must equal verifySession().iss, and sub must match an existing Better Auth user.id.
    return introspectWithIssuer(token);
  },
  async isActive(grant: Grant) {
    return isSessionAndGrantActive(grant);
  },
};

const site = poppy({
  organization: { name: "Shop", domain: "shop.example" },
  web: {
    browser_session_endpoint: `${baseURL}/api/auth/poppy/browser-session`,
  },
  oauth: {
    issuer: "https://issuer.example/api/auth",
    scopes_supported: ["poppy:browser-sign-in", "orders:read"],
    scopes: {
      "poppy:browser-sign-in": "Use the website with the permissions you approve",
      "orders:read": "View your order history",
    },
    scope_hints: {
      "orders:read": { changes: "none", personal_data: true },
    },
  },
} satisfies PoppyOptions);

export const auth = betterAuth({
  baseURL,
  database, // your existing Better Auth database
  plugins: [site.browserSession(checks)],
});

export function handle(request: Request) {
  const hit = site.discovery(request);
  if (hit) return hit;
  const { pathname } = new URL(request.url);
  if (pathname === "/api/auth" || pathname.startsWith("/api/auth/")) {
    return auth.handler(request);
  }
  return app(request);
}
```

Browser join requires a single HTTPS serving host matching `web.browser_session_endpoint` (ending in `/poppy/browser-session`; adjust `/api/auth` if Better Auth uses a custom `basePath`). All workers must share the same `secret` and Better Auth verification store, with atomic `getAndDelete` on `secondaryStorage` when configured.

No new tables are required, **but for signed-in joins `verifyAccessToken().sub` must match an existing `id` in Better Auth's `user` table** (provision or map the user row before returning `sub`, or the join fails). Don't combine signed-in joins with Better Auth's `multiSession()` plugin, whose extra cookies can restore an earlier login.

### Check the scope on the server

```ts
async function orders(request: Request) {
  const session = await auth.api.getPoppySession({ headers: request.headers });
  if (!session?.signedIn) return ordinaryOrders(request);

  const userId = session.userIdFor("orders:read");
  if (!userId) return new Response("Requires orders:read", { status: 403 });
  return Response.json(await db.orders.listForUser(userId));
}
```

Only fall back to `ordinaryOrders` (and its regular `auth.api.getSession()` check) when there is no signed-in join. On a signed-in join, a missing scope means `403`—even if the browser also carries another login cookie. `poppy:browser-sign-in` only authorizes starting the join; `userIdFor("poppy:browser-sign-in")` always returns `null`.

`getPoppySession` is server-only. Pass `Cookie` and the public `Host` header; it returns `null` unless the host matches and the join is still active. A signed-out (guest) join returns `signedIn: false` with `sid`, `clientId`, and `poppyUserId` (Poppy's user identifier, not a Better Auth `user.id`).

### Verifier contract (`BrowserChecks`)

This package doesn't run an OAuth issuer or decide which agent keys you trust. Implement the three async methods on `BrowserChecks`:

- `verifySession(jwt, { audience, url, method })` verifies the delegated `Poppy-Session` JWT under [Poppy 1.0 §5.3](https://personalagentprotocol.org/docs/1.0/spec), including signature, request binding (`audience` is `oauth.issuer` when configured, otherwise `https://<domain>`; `url` is `<browser_session_endpoint>/authorize`; `method` is `"POST"`), freshness, identity continuity, and replay checks. Return `{ sid, iss, sub, ath?, exp }` (`exp` is your Session deadline in Unix seconds), `null` for an invalid proof, or `"session_ended"`. When `Authorization: Bearer` is sent, `ath` must match the base64url SHA-256 digest of that access token (and be `undefined` on guest joins).
- `verifyAccessToken(token)` authenticates a **user** access token with your issuer, such as via [RFC 7662 introspection](https://www.rfc-editor.org/rfc/rfc7662). Return `{ active: true, iss, sub, aud, client_id, exp, scope, cnf? }`, `{ active: false }`, or `null`. **`client_id` must equal `verifySession().iss`** (otherwise `/authorize` rejects with `400 {"error":"invalid_session"}`), and **`sub` must be an existing Better Auth `user.id`**. The plugin also verifies `iss === oauth.issuer`, site origin in `aud`, `exp` in Unix seconds, space-separated `scope` containing `poppy:browser-sign-in`, and `cnf === undefined` (sender-constrained tokens aren't accepted).
- `isActive(grant)` runs at authorization, form submission, and every `getPoppySession` read to check Session termination, disconnects, or scope revocation. `Grant` provides `{ company, sid, clientId, poppyUserId, userId, scopes, authorizedAt, expiresAt }` (timestamps in Unix milliseconds; `userId` is `null` on guest joins). Returning `false` rejects or revokes the join.

Throw on an upstream verifier outage. The plugin logs a generic message without revoking the join: HTTP endpoints answer `503` and `getPoppySession` throws a `503` error. Let that error propagate instead of catching it and falling back to an ordinary login.

Your OAuth issuer must support `poppy:browser-sign-in` and list `https://<domain>` in `protected_resources`.

### What goes over the wire

1. The agent's browser opens `GET /api/auth/poppy/browser-session` and receives an HTML form with a 60-second one-time `code` bound to a `__Host-poppy_join` cookie (`Secure`, `HttpOnly`, `SameSite=Strict`).
2. The agent—not the browser—sends `POST /api/auth/poppy/browser-session/authorize` with JSON `{"code":"…"}`, `Poppy-Version: 1.0`, `Poppy-Session`, and optional `Authorization: Bearer …`. Expect `204`. A token missing `poppy:browser-sign-in` gets `403`; the agent can retry without `Authorization` for a guest join.
3. The browser submits the form. The first `POST` consumes the form ticket even if the cookie or same-origin check fails, so don't strip `Origin` or override `Referrer-Policy: same-origin` in a proxy. Success redirects (`303`) to `/` with `__Host-poppy_session` lasting at most five minutes, capped by the Session and token deadlines.

A signed-in join clears any previous Better Auth session cookie. A guest join replaces a previous Poppy join while leaving an independent login untouched. Better Auth `/sign-out` clears a signed-in join. Keep tokens, `Poppy-Session` headers, and form codes out of logs.

## Other discovery options

The exported `PoppyOptions` type describes the public document. Keep secrets out of it. Invalid settings throw at startup.

| Option | Use it to |
| --- | --- |
| `organization.logo_uri` | Supply an HTTPS logo URL. |
| `enabled: false` | Return JSON `404` on managed discovery and metadata routes. |
| `web.disabled: true` | Advertise API-only access. List an API or agent and omit the browser join endpoint. |
| `oauth.disabled: true` | Keep the issuer published while pausing agent sign-in. Omit scope lists, descriptions and hints. |
| `agent.protocols` | List `{ type, endpoint, description }` entries. UCP Ask needs `extensions.ucp: [{ version: "1" }]` and the single serving host’s `/.well-known/ucp`. |
| `tasks.endpoint` | Advertise an HTTPS task endpoint. |
| `extensions` | Map extension names to versioned entries, e.g. `{ "example.com/search": [{ version: "1" }] }`. |
| `supported_versions` | Link another version to a distinct document on the same host, e.g. `{ "0.4": "https://example.com/poppy-0.4.json" }`. |

Use exact dotted hostnames or canonical IPv4 addresses in `organization.domain` and `hosts` (no `https://`, path, or `:443`). Preserve the public `Host` header through reverse proxies; `X-Forwarded-Host` is ignored. Discovery and metadata responses send `Cache-Control: no-store` and `Vary: Host`. Changing `web.browser_session_endpoint`, changing or removing `oauth.issuer`, or disabling sign-in invalidates existing joins and pending codes.

If [hono-poppy](https://github.com/switchfrog/hono-poppy) or [next-poppy](https://github.com/switchfrog/next-poppy) already serves discovery, skip `site.discovery` and keep the join settings in sync. [@switchfrog/better-auth](https://github.com/switchfrog/switchfrog-better-auth) can share the same `plugins` array.

## Verification and development

Check a live server against [`poppy-conformance`](https://github.com/switchfrog/poppy-conformance):

```sh
npx poppy-conformance --url http://127.0.0.1:3000 --host shop.example
```

In a package checkout:

```sh
npm ci --ignore-scripts
npm run typecheck
npm test
npm run check:package
```

[MIT](https://github.com/switchfrog/better-auth-poppy/blob/main/LICENSE)
