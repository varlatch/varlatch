// SPDX-License-Identifier: AGPL-3.0-or-later
import { createContext, useContext } from "react";
import type { QueryClient } from "@tanstack/react-query";
import type { OrganizationPermissions } from "@varlatch/protocol";

/**
 * The lifetime of one Organization view: the pages the shell mounted for
 * the caller's role in it (shell/roleView.ts). The view ends, at once and
 * before anything is unmounted, when the role changes, the person leaves
 * the Organization's pages or loses access to it. What the view started and
 * what outlives its components then has no effect: a download is not
 * written, and a confirmation or an approval it asked for is dismissed as
 * cancelled.
 */
export class ViewScope {
  private ended = false;
  private readonly listeners = new Set<() => void>();

  get alive(): boolean {
    return !this.ended;
  }

  /** Runs `fn` when the view ends (at once if it has). Returns the way to stop listening. */
  onEnd(fn: () => void): () => void {
    if (this.ended) {
      fn();
      return () => {};
    }
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  end(): void {
    if (this.ended) return;
    this.ended = true;
    const listeners = [...this.listeners];
    this.listeners.clear();
    for (const fn of listeners) fn();
  }
}

/** Pages outside an Organization: a view that never ends. */
const ALWAYS = new ViewScope();

export const ViewScopeContext = createContext<ViewScope>(ALWAYS);

/** The view this component was mounted in. */
export function useViewScope(): ViewScope {
  return useContext(ViewScopeContext);
}

// The view on screen, for what is asked from outside the page's tree: the
// global confirmation dialog and the approval of a change (both above the
// shell). They are asked for by the page on screen, synchronously.
let active: ViewScope | null = null;

export function activeViewScope(): ViewScope | null {
  return active;
}

export function setActiveViewScope(scope: ViewScope | null): void {
  active = scope;
}

/**
 * Writes a file to this computer, unless the view that started it has ended
 * meanwhile (for instance, the caller's role changed while it was read).
 * Returns whether it was written.
 */
export function downloadIn(scope: ViewScope, blob: Blob, filename: string): boolean {
  if (!scope.alive) return false;
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.append(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  return true;
}

type Role = OrganizationPermissions["role"];

// The role each Organization's cached data was loaded under, per cache: it
// lives as long as that data, and goes with it when the Organization's
// queries are dropped (a reset, or the Organization lost).
const verified = new WeakMap<QueryClient, Map<string, Role>>();

function rolesOf(qc: QueryClient): Map<string, Role> {
  let roles = verified.get(qc);
  if (!roles) verified.set(qc, (roles = new Map()));
  return roles;
}

/** The role `org`'s cached data was loaded under; undefined when there is none. */
export function verifiedRole(qc: QueryClient, org: string): { role: Role } | undefined {
  const roles = rolesOf(qc);
  return roles.has(org) ? { role: roles.get(org) as Role } : undefined;
}

export function setVerifiedRole(qc: QueryClient, org: string, role: Role): void {
  rolesOf(qc).set(org, role);
}

export function forgetVerifiedRole(qc: QueryClient, org: string): void {
  rolesOf(qc).delete(org);
}
