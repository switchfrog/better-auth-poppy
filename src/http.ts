import type { Poppy } from "poppy-core";

export function serve(core: Poppy) {
  return ({ url, method, headers }: Request) => {
    const { pathname, host } = new URL(url);
    const result = core.respond({
      path: pathname,
      method,
      // Behind a reverse proxy the URL can point at the internal listener.
      host: headers.get("host") ?? host,
      ifMatch: headers.get("if-match"),
      ifNoneMatch: headers.get("if-none-match"),
    });
    if (result) return new Response(result.body, result);
  };
}
