import { createPoppy, type PoppyOptions } from "poppy-core";
import { browserSession, type BrowserChecks } from "./browser";
import { serve } from "./http";

export type { BrowserChecks, Grant } from "./browser";
export type { PoppyOptions };

export function poppy(options: PoppyOptions) {
  const core = createPoppy(options);
  return {
    discovery: serve(core),
    browserSession: (checks: BrowserChecks) => browserSession(core.config, checks),
  };
}
