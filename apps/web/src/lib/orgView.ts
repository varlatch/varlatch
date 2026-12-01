// SPDX-License-Identifier: AGPL-3.0-or-later
import { createContext, createElement, Fragment, useCallback, useContext, useRef, useSyncExternalStore, type ReactNode } from "react";
import type { QueryClient } from "@tanstack/react-query";
import type { OrganizationPermissions } from "@varlatch/protocol";
import type { VarlatchClient } from "@varlatch/sdk";

/**
 * The lifetime of one Organization view: the pages the shell mounted for
 * the caller's role in it (shell/roleView.ts). The view ends, at once and
 * before anything is unmounted, when the role changes, the person leaves
 * the Organization's pages or loses access to it. What the view started and
 * what outlives its components then has no effect: a download is not
 * written, and a confirmation or an approval it asked for is dismissed as
 * cancelled.
 *
 * A view can also be hidden while the caller's role is read again: its
 * pages stay mounted but hidden and inert, its dialogs, drawers and
 * popovers (portals outside the pages) are not rendered, and its keyboard
 * shortcuts do nothing.
 */
export class ViewScope {
  private ended = false;
  private shown = true;
  private readonly listeners = new Set<() => void>();
  private readonly visibility = new Set<() => void>();

  get alive(): boolean {
    return !this.ended;
  }

  /** Shown and not ended: what it renders may be seen, and its shortcuts act. */
  get visible(): boolean {
    return this.shown && !this.ended;
  }

  setVisible(visible: boolean): void {
    if (this.shown === visible) return;
    this.shown = visible;
    for (const fn of [...this.visibility]) fn();
  }

  /** Visibility changes, for useSyncExternalStore. */
  subscribe = (fn: () => void): (() => void) => {
    this.visibility.add(fn);
    return () => this.visibility.delete(fn);
  };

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
    for (const fn of [...this.visibility]) fn();
  }
}

/** Pages outside an Organization: a view that never ends. */
const ALWAYS = new ViewScope();

export const ViewScopeContext = createContext<ViewScope>(ALWAYS);

/** Renders `children` as part of `scope`'s view, when there is one (a dialog asked for from it). */
export function InScope({ scope, children }: { scope: ViewScope | undefined; children: ReactNode }) {
  return scope ? createElement(ViewScopeContext.Provider, { value: scope }, children) : createElement(Fragment, null, children);
}

/** The view this component was mounted in. */
export function useViewScope(): ViewScope {
  return useContext(ViewScopeContext);
}

/** Whether the view this component was mounted in may be seen now (portals render nothing otherwise). */
export function useViewVisible(): boolean {
  const scope = useViewScope();
  return useSyncExternalStore(scope.subscribe, () => scope.visible);
}

/** For a keyboard shortcut: whether the view it belongs to may act now. */
export function useViewActive(): () => boolean {
  const scope = useViewScope();
  const ref = useRef(scope);
  ref.current = scope;
  return useCallback(() => ref.current.visible, []);
}

/**
 * The client of the view's pages (useSession gives it to them): a step-up
 * approval a request asks for belongs to the view the request started in,
 * and is withdrawn, never approved, once that view ended.
 */
export const ViewApiContext = createContext<VarlatchClient | null>(null);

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
/**
 * `trusted`: nothing since it was read could have changed it unseen (no
 * membership signal for the caller, no gap in live updates), so the
 * Organization's pages may show at once while it is read again.
 */
export type VerifiedRole = { role: Role; trusted: boolean };

// The role each Organization's cached data was loaded under, per cache: it
// lives as long as that data, and goes with it when the Organization's
// queries are dropped (a reset, or the Organization lost).
const verified = new WeakMap<QueryClient, Map<string, VerifiedRole>>();

function rolesOf(qc: QueryClient): Map<string, VerifiedRole> {
  let roles = verified.get(qc);
  if (!roles) verified.set(qc, (roles = new Map()));
  return roles;
}

/** The role `org`'s cached data was loaded under; undefined when there is none. */
export function verifiedRole(qc: QueryClient, org: string): VerifiedRole | undefined {
  return rolesOf(qc).get(org);
}

export function setVerifiedRole(qc: QueryClient, org: string, role: Role): void {
  rolesOf(qc).set(org, { role, trusted: true });
}

/** A change may have been missed: every Organization but `except` is read before it shows again. */
export function distrustVerifiedRoles(qc: QueryClient, except?: string): void {
  for (const [org, entry] of rolesOf(qc)) if (org !== except) entry.trusted = false;
}

export function forgetVerifiedRole(qc: QueryClient, org: string): void {
  rolesOf(qc).delete(org);
}
