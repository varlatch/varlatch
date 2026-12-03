// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * A Coolify application integration's per-name exposure: names Varlatch
 * creates as runtime-only or build-only variables (runtimeOnly, buildOnly).
 * A name in neither gets Coolify's default for a new variable; a variable
 * that exists already keeps its own flags (Varlatch's updates send none).
 */

/** The server takes runtimeOnly and buildOnly on a create and an update. */
export const COOLIFY_EXPOSURE_CAPABILITY = "sync.coolify-exposure";

/** The most names each list may hold. */
export const EXPOSURE_MAX = 500;

const ENV_KEY = /^[A-Za-z_][A-Za-z0-9_]*$/;

/** Names typed or stored as a list: split on commas and spaces, each once. */
export function nameList(text: string | undefined): string[] {
  return [...new Set((text ?? "").split(/[\s,]+/).filter(Boolean))];
}

/** What is wrong with one list, given the other ("" when nothing). */
export function exposureError(names: string[], other: string[], otherLabel: string): string | null {
  if (names.some((n) => !ENV_KEY.test(n))) return "Env keys only: letters, digits and _, not starting with a digit, separated by commas.";
  if (names.length > EXPOSURE_MAX) return `At most ${EXPOSURE_MAX} names.`;
  const both = names.filter((n) => other.includes(n));
  if (both.length > 0) return `${both.join(", ")} ${both.length === 1 ? "is" : "are"} also ${otherLabel}: a name is one or the other.`;
  return null;
}

/** Both lists' errors. */
export function exposureErrors(runtimeOnly: string[], buildOnly: string[]): { runtime: string | null; build: string | null } {
  return {
    runtime: exposureError(runtimeOnly, [], ""),
    build: exposureError(buildOnly, runtimeOnly, "runtime only"),
  };
}

export const RUNTIME_ONLY_HINT =
  "Optional. New variables with these names are not available while Coolify builds, so a secret never ends up in an image layer.";
/** An older Coolify has a single build-time setting, and gives such a variable to the running app too. */
export const BUILD_ONLY_CAVEAT = "An older Coolify with a single build-time setting makes them available to the running app too.";
export const BUILD_ONLY_HINT = `Optional. New variables with these names are available while Coolify builds, not to the running app. ${BUILD_ONLY_CAVEAT}`;
/** What the lists leave alone: shown wherever they are set. */
export const EXPOSURE_EXISTING =
  "Every other name gets Coolify's default for a new variable. A variable that already exists in Coolify keeps its own setting: check and change it in Coolify itself. On an older Coolify with a single build-time setting, pause this integration first, wait until it shows Paused and then about 15 seconds more (a request sent just before the pause can still land), and resume it after the change.";
/** An integration's lists, changed: they apply from the save on. */
export const EXPOSURE_NOTE = `These apply to variables Varlatch creates from the moment you save; a push already under way may still create one with the previous setting. ${EXPOSURE_EXISTING}`;
