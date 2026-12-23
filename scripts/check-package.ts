import { execFileSync } from "node:child_process";
import { copyFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";

const archive = resolve(
  execFileSync("npm", ["pack", "--ignore-scripts", "--silent"], { encoding: "utf8" }).trim(),
);
execFileSync("publint", ["--strict", archive], { stdio: "inherit" });
execFileSync("attw", [archive], { stdio: "inherit" });

// Resolve peers from the locked install, not today's npm registry.
const cwd = mkdtempSync(resolve(".poppy-consumer-"));
try {
  writeFileSync(resolve(cwd, "package.json"), '{"type":"module","private":true}');
  copyFileSync("scripts/smoke.ts", resolve(cwd, "smoke.ts"));
  const core = execFileSync(
    "npm",
    [
      "pack",
      "./node_modules/poppy-core",
      "--ignore-scripts",
      "--silent",
      "--pack-destination",
      cwd,
    ],
    { encoding: "utf8" },
  ).trim();
  const options = { cwd, stdio: "inherit" } as const;
  execFileSync(
    "npm",
    [
      "install",
      "--offline",
      "--ignore-scripts",
      "--legacy-peer-deps",
      "--prefix",
      cwd,
      archive,
      resolve(cwd, core),
    ],
    options,
  );
  for (const module of ["NodeNext", "Preserve"])
    execFileSync(
      "tsc",
      [
        "--ignoreConfig",
        "--declaration",
        "--emitDeclarationOnly",
        "--target",
        "ES2022",
        "--module",
        module,
        "--strict",
        "--skipLibCheck",
        "--exactOptionalPropertyTypes",
        "smoke.ts",
      ],
      options,
    );
  execFileSync(process.execPath, ["smoke.ts"], options);
  const load = createRequire(resolve(cwd, "package.json"));
  const { poppy }: typeof import("better-auth-poppy") = load("better-auth-poppy");
  const { discovery }: typeof import("better-auth-poppy/discovery") = load(
    "better-auth-poppy/discovery",
  );
  const route = poppy({ organization: { name: "Shop", domain: "shop.example" } });
  const request = new Request("https://shop.example/.well-known/poppy.json");
  if (route.discovery(request)?.status !== 200) throw new Error("Invalid CommonJS route");
  if (
    discovery({ organization: { name: "Shop", domain: "shop.example" } })(request)?.status !== 200
  )
    throw new Error("Missing CommonJS discovery");
} finally {
  rmSync(cwd, { recursive: true, force: true });
}
