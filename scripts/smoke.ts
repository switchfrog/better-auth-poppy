import { betterAuth } from "better-auth";
import { poppy } from "better-auth-poppy";
import { discovery } from "better-auth-poppy/discovery";

const baseURL = "https://shop.example";
const endpoint = baseURL + "/api/auth/poppy/browser-session";
const organization = { name: "Shop", domain: "shop.example" };
const serve = discovery({ organization });
if (serve(new Request(baseURL + "/.well-known/poppy.json"))?.status !== 200)
  throw new Error("Missing discovery document");
export const site = poppy({
  organization,
  web: { browser_session_endpoint: endpoint },
});
export const auth = betterAuth({
  baseURL,
  secret: crypto.randomUUID(),
  plugins: [
    site.browserSession({
      async verifySession() {
        return null;
      },
      async verifyAccessToken() {
        return null;
      },
      async isActive() {
        return false;
      },
    }),
  ],
});
const response = await auth.handler(new Request(endpoint));
if (!response.ok || !(await response.text()).includes('name="code"'))
  throw new Error("Missing join form");
const session = await auth.api.getPoppySession({ headers: new Headers({ host: "shop.example" }) });
if (session !== null) throw new Error("Unexpected login");
