import { createPoppy, type PoppyOptions } from "poppy-core";
import { serve } from "./http";

export type { PoppyOptions };

export function discovery(options: PoppyOptions) {
  return serve(createPoppy(options));
}
