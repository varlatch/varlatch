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
 * written, a confirmation, an approval or a toast it asked for is
 * dismissed (as cancelled), and every request it sent is aborted: one not
 * yet answered is never sent again (for instance after a token refresh),
 * and a loop of writes stops before its next one.
 *
 * A view can also be hidden while the caller's role is read again: its
 * pages stay mounted but hidden and inert, its dialogs, drawers and
 * popovers (portals outside the pages) are not rendered, and its keyboard
 * shortcuts do nothing.
 */
export class ViewScope {
  private ended = false;
  private shown = true;
  private readonly controller = new AbortController();
  private readonly listeners = new Set<() => void>();
  private readonly visibility = new Set<() => void>();

  get alive(): boolean {
    return !this.ended;
  }

  /** Aborted when the view ends: every request of the view carries it. */
  get signal(): AbortSignal {
    return this.controller.signal;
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
    this.controller.abort(new DOMException(VIEW_ENDED, "AbortError"));
    const listeners = [...this.listeners];
    this.listeners.clear();
    for (const fn of listeners) fn();
    for (const fn of [...this.visibility]) fn();
  }
}

const VIEW_ENDED = "The view ended";

/** A request aborted because its view ended (not a network failure). */
export function isViewEnded(err: unknown): boolean {
  return err instanceof DOMException && err.name === "AbortError" && err.message === VIEW_ENDED;
}

/**
 * The session's own scope, which never ends: pages outside an Organization,
 * and what the session-level clients ask for (an installation upgrade's
 * approval, say). Passing it says "not a view's": no view adopts it.
 */
export const SESSION_SCOPE = new ViewScope();

export const ViewScopeContext = createContext<ViewScope>(SESSION_SCOPE);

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
 * The client of the view's pages (useSession gives it to them): its
 * requests carry the view's signal (viewFetch), and a step-up approval one
 * of them asks for belongs to that view, withdrawn, never approved, once it
 * ended.
 */
export const ViewApiContext = createContext<VarlatchClient | null>(null);

/** `fetchImpl` for one view: every request carries the view's signal as well as its own. */
export function viewFetch(fetchImpl: typeof fetch, scope: ViewScope): typeof fetch {
  return (input, init) => {
    const own = init?.signal;
    const signal = own ? anySignal([own, scope.signal]) : scope.signal;
    if (signal.aborted) return Promise.reject(signal.reason);
    return fetchImpl(input, { ...init, signal });
  };
}

function anySignal(signals: AbortSignal[]): AbortSignal {
  const any = (AbortSignal as unknown as { any?: (s: AbortSignal[]) => AbortSignal }).any;
  if (any) return any(signals);
  const controller = new AbortController();
  for (const s of signals) {
    if (s.aborted) {
      controller.abort(s.reason);
      break;
    }
    s.addEventListener("abort", () => controller.abort(s.reason), { once: true });
  }
  return controller.signal;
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
export type VerifiedRole = { role: Role };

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
  rolesOf(qc).set(org, { role });
}

export function forgetVerifiedRole(qc: QueryClient, org: string): void {
  rolesOf(qc).delete(org);
}
