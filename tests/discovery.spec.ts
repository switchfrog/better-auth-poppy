import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { getCACertificates, setDefaultCACertificates } from "node:tls";
import { poppy, type PoppyOptions } from "better-auth-poppy";
import { discovery as discoveryOnly } from "better-auth-poppy/discovery";
import { runPoppyConformance } from "poppy-conformance";
import suite from "poppy-conformance/vectors/config-vectors.json" with { type: "json" };

const organization = { name: "Shop", domain: "shop.example" };
const issuer = "https://auth.example";
const origin = "https://shop.example";
const discovery = origin + "/.well-known/poppy.json";
const metadata = new Request(origin + "/.well-known/oauth-protected-resource");

assert.equal(suite.vectors.length, 50);
for (const { id, config, valid } of suite.vectors) {
  test(`config: ${id}`, () => {
    const build = () => poppy(config as PoppyOptions);
    if (valid) assert.doesNotThrow(build);
    else assert.throws(build, TypeError);
  });
}

test("only configured routes take precedence over the app", async () => {
  const site = poppy({ organization });
  for (const request of [
    metadata,
    new Request(discovery + "/"),
    new Request(origin + "/api/auth/get-session"),
  ])
    assert.equal(site.discovery(request), undefined);
  const managed = poppy({ organization, manageOAuthRoute: true });
  const missing = managed.discovery(metadata)!;
  assert.equal(missing.status, 404);
  assert.equal(missing.headers.get("cache-control"), "no-store");
  assert.deepEqual(await missing.json(), { error: "not_found" });
  assert.equal(
    poppy({ organization, oauth: { issuer }, manageOAuthRoute: false }).discovery(metadata),
    undefined,
  );
});

test("both entry points publish the complete site and resource documents", async () => {
  const declarations = {
    organization,
    web: { browser_session_endpoint: origin + "/api/auth/poppy/browser-session" },
    apis: [{ type: "mcp", url: origin + "/mcp", description: "Read orders" }],
    tasks: { endpoint: origin + "/tasks" },
    agent: {
      protocols: [
        {
          type: "poppy",
          endpoint: origin + "/agent",
          description: "Ask about orders",
          access: "signed_in",
        },
      ],
    },
    supported_versions: { "0.3": origin + "/poppy-0.3.json" },
    extensions: {
      "mediated-sign-in": [
        {
          version: "1",
          scopes: ["orders:read"],
          fields: [{ name: "pin", label: "PIN", secret: true }],
        },
      ],
    },
  } as const;
  const scopes_supported = ["orders:read"];
  const options = { ...declarations, oauth: { issuer, scopes_supported } };
  for (const serve of [poppy(options).discovery, discoveryOnly(options)]) {
    assert.deepEqual(await serve(new Request(discovery))!.json(), {
      protocol_version: "1.0",
      ...declarations,
      auth: { issuer },
    });
    assert.deepEqual(await serve(metadata)!.json(), {
      resource: origin,
      authorization_servers: [issuer],
      scopes_supported,
    });
  }
});

test("alternate versions must point to distinct same-host JSON documents", () => {
  const join = origin + "/api/auth/poppy/browser-session";
  for (const supported_versions of [
    { "1.0": origin + "/other" },
    { "01.2": origin + "/other" },
    { "0.3": issuer + "/other" },
    { "0.3": join },
    { "0.3": join + "/authorize" },
    { "0.3": discovery + "?old" },
    { "0.3": origin + "/old", "0.4": origin + "/%6Fld" },
  ])
    assert.throws(
      () => poppy({ organization, web: { browser_session_endpoint: join }, supported_versions }),
      /supported_versions/,
    );
});

test("agent access and mediated sign-in fields cannot override protocol parameters", () => {
  const protocol = {
    type: "poppy",
    endpoint: origin + "/agent",
    description: "Chat",
    access: "signed_in",
  } as const;
  assert.throws(() => poppy({ organization, agent: { protocols: [protocol] } }), /access/);
  for (const change of [{ type: "other" }, { endpoint: origin + "/agent/" }]) {
    assert.throws(
      () =>
        poppy({
          organization,
          oauth: { issuer },
          agent: { protocols: [{ ...protocol, ...change }] },
        }),
      /agent.protocols/,
    );
  }
  const pin = { name: "pin", label: "PIN", secret: true };
  for (const fields of [
    [pin, pin],
    [{ ...pin, name: "client_id" }],
    [{ ...pin, secret: "true" }],
    [{ ...pin, label: " " }],
  ]) {
    assert.throws(
      () =>
        poppy({
          organization,
          oauth: { issuer },
          extensions: { "mediated-sign-in": [{ version: "1", scopes: ["read"], fields }] },
        }),
      /fields/,
    );
  }
});

test("documents are snapshots, including nested extension data", async () => {
  const data = { feature: true };
  const site = poppy({
    organization,
    oauth: {
      issuer,
      scopes_supported: [],
      scopes: { read: "Read" },
      scope_hints: { read: { changes: "none", personal_data: true } },
    },
    extensions: { "shop.example/catalog": [{ version: "1", data }] },
  });
  data.feature = false;
  const body = await site.discovery(new Request(discovery))!.json();
  assert.equal(body.extensions["shop.example/catalog"][0].data.feature, true);
  assert.equal(body.auth.scope_hints.read.personal_data, true);
  assert.equal(body.auth.scopes.read, "Read");
  assert.deepEqual(await site.discovery(metadata)!.json(), {
    resource: origin,
    authorization_servers: [issuer],
  });
  assert.throws(() =>
    poppy({ organization: { ...organization, toJSON: () => ({}) } as typeof organization }),
  );
  for (const domain of ["0.0.0.0", "123.45.678.9", "127.1", "example.test:8443:443"])
    assert.throws(() => poppy({ organization: { ...organization, domain } }));
  assert.throws(() => poppy({ organization, hosts: [] }));
  assert.throws(() => poppy({ organization, oauth: { issuer: issuer + ":443" } }));
  assert.throws(() =>
    poppy({
      organization,
      apis: [{ type: "mcp", url: origin + "/mcp#foo", description: "Catalog" }],
    }),
  );
});

for (const url of [discovery, metadata.url]) {
  test(`HTTP semantics for ${url}`, () => {
    const { discovery: serve } = poppy({ organization, oauth: { issuer } });
    const get = (headers: Record<string, string>) => serve(new Request(url, { headers }))!;
    assert.equal(get({ "if-match": "*" }).status, 200);
    assert.equal(get({ "if-match": '"tag"', "if-none-match": "*" }).status, 412);
    assert.equal(get({ "if-none-match": "*" }).status, 304);
    assert.equal(get({ host: "shop.example:8443:443" }).status, 404);
    assert.equal(
      serve(
        new Request(url.replace(origin, "http://localhost:3000"), {
          headers: { host: "shop.example" },
        }),
      )?.status,
      200,
    );
    const response = get({});
    assert.equal(response.headers.get("vary"), "Host");
    assert.equal(response.headers.get("x-content-type-options"), "nosniff");
    for (const method of ["POST", "PUT", "DELETE", "OPTIONS"]) {
      const result = serve(new Request(url, { method }))!;
      assert.equal(result.status, 405);
      assert.equal(result.headers.get("allow"), "GET, HEAD");
    }
  });
}

test("discovery over HTTP and trusted HTTPS", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "poppy-tls-"));
  const roots = getCACertificates();
  t.after(() => {
    setDefaultCACertificates(roots);
    rmSync(dir, { recursive: true, force: true });
  });
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:P-256",
      "-nodes",
      "-keyout",
      "key",
      "-out",
      "cert",
      "-days",
      "1",
      "-subj",
      "/CN=127.0.0.1",
      "-addext",
      "subjectAltName=IP:127.0.0.1",
    ],
    { cwd: dir, stdio: "ignore" },
  );
  const cert = readFileSync(join(dir, "cert"), "utf8");
  setDefaultCACertificates([...roots, cert]);
  const hosts = ["shop.example", "app.shop.example", "shop.example:8443", "port.example:80"];
  for (const protocol of ["http", "https"]) {
    for (const oauth of ["none", "configured", "disabled"] as const) {
      const site = poppy({
        organization,
        hosts,
        manageOAuthRoute: true,
        oauth: oauth === "none" ? undefined : { issuer, disabled: oauth === "disabled" },
      });
      const server =
        protocol === "http"
          ? http.createServer()
          : https.createServer({ cert, key: readFileSync(join(dir, "key")) });
      server.on("request", async (req: http.IncomingMessage, res: http.ServerResponse) => {
        const headers = new Headers(req.headers as Record<string, string>);
        const url = URL.parse(`${protocol}://${req.headers.host}${req.url}`);
        if (!url || url.pathname !== req.url) return res.writeHead(400).end();
        const response = site.discovery(new Request(url, { headers, method: req.method! }))!;
        res
          .writeHead(response.status, Object.fromEntries(response.headers))
          .end(await response.text());
      });
      await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
      try {
        const address = server.address();
        assert(address && typeof address !== "string");
        const report = await runPoppyConformance({
          url: `${protocol}://127.0.0.1:${address.port}`,
          host: hosts[0],
          allowHosts: hosts.slice(1),
          oauth,
          issuer: oauth === "none" ? undefined : issuer,
        });
        assert.deepEqual(
          report.checks.filter((check) => !check.ok),
          [],
        );
        t.diagnostic(`${protocol} ${oauth}: ${report.checks.length} checks`);
      } finally {
        await new Promise((resolve) => server.close(resolve));
      }
    }
  }
});
