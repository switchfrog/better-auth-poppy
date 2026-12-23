import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import type { TestContext } from "node:test";
import { oauthProvider, oauthProviderAuthServerMetadata } from "@better-auth/oauth-provider";
import { betterAuth } from "better-auth";
import { toNodeHandler } from "better-auth/node";
import { jwt, testUtils } from "better-auth/plugins";

const issuer = "https://issuer.example/api/auth";
const resource = "https://shop.example";
const redirectUri = "https://client.example/callback";
const scopes = ["poppy:browser-sign-in", "orders:read"];
const scope = scopes.join(" ");

export async function issueGrant(t: TestContext) {
  const auth = betterAuth({
    baseURL: issuer,
    secret: randomBytes(32).toString("hex"),
    plugins: [
      testUtils(),
      jwt(),
      oauthProvider({
        loginPage: "/login",
        consentPage: "/consent",
        scopes,
        resources: [resource],
        extensions: [{ metadata: () => ({ protected_resources: [resource] }) }],
      }),
    ],
  });
  const { test } = await auth.$context;
  const metadata = await oauthProviderAuthServerMetadata(auth)(
    new Request("https://issuer.example/.well-known/oauth-authorization-server/api/auth"),
  );
  const document = await metadata.json();
  assert.equal(document.issuer, issuer);
  assert.deepEqual(document.protected_resources, [resource]);
  const { id: userId } = await test.saveUser(test.createUser());
  const headers = await test.getAuthHeaders({ userId });
  const { client_id, client_secret } = await auth.api.adminCreateOAuthClient({
    headers,
    body: {
      redirect_uris: [redirectUri],
      resources: [resource],
      token_endpoint_auth_method: "client_secret_post",
      grant_types: ["authorization_code"],
      skip_consent: true,
      require_pkce: true,
      scope,
    },
  });
  assert(client_secret);
  const grant = { client_id, redirect_uri: redirectUri, resource };
  const verifier = randomBytes(32).toString("base64url");
  const query = new URLSearchParams({
    ...grant,
    response_type: "code",
    scope,
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
  });
  const response = await auth.handler(
    new Request(`${issuer}/oauth2/authorize?${query}`, { headers }),
  );
  const location = response.headers.get("location");
  assert(location);
  const callback = new URL(location).searchParams;
  const code = callback.get("code");
  assert(code, callback.get("error_description") ?? "Expected an authorization code");
  // Cross a real HTTP boundary so the issuer never inherits the resource server's adapter context.
  const server = createServer(toNodeHandler(auth));
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => {
    server.close();
  });
  const addr = server.address();
  assert(addr && typeof addr !== "string");
  const base = `http://127.0.0.1:${addr.port}/api/auth/oauth2`;
  async function post(path: string, params: Record<string, string>) {
    const response = await fetch(`${base}/${path}`, {
      method: "POST",
      body: new URLSearchParams(params),
    });
    assert.equal(response.status, 200);
    return response.json();
  }
  const { access_token: token } = await post("token", {
    ...grant,
    grant_type: "authorization_code",
    client_secret,
    code,
    code_verifier: verifier,
  });
  assert(typeof token === "string");

  return {
    token,
    userId,
    issuer,
    clientId: client_id,
    async verifyAccessToken(token: string) {
      const claims = await post("introspect", {
        client_id,
        client_secret,
        token,
        token_type_hint: "access_token",
      });
      const { active, iss, aud, exp, sub, client_id: clientId, scope } = claims;
      if (!active) return null;
      assert(active === true && iss && typeof aud === "string" && exp && sub);
      assert(typeof clientId === "string" && typeof scope === "string");
      return { active, iss, aud, exp, sub, client_id: clientId, scope } as const;
    },
  };
}
