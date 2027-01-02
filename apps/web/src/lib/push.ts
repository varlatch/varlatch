// SPDX-License-Identifier: AGPL-3.0-or-later
import type { PushSubscriptionInput } from "@varlatch/sdk";

/** This browser's side of phone notifications (ADR-0082 Decision 5): its permission and its web push subscription. */

/** The query of the caller's phone notifications. */
export const pushKey = ["me-push"] as const;

/**
 * - ready: it can ask for permission.
 * - home-screen: an iPhone or iPad, which allows it only to an app opened from the Home Screen.
 * - unsupported: it has no web push.
 */
export type PushSupport = "ready" | "home-screen" | "unsupported";

const APPLE = /iPhone|iPad|iPod/;

export function pushSupport(): PushSupport {
  if ("serviceWorker" in navigator && "PushManager" in window && "Notification" in window) return "ready";
  // An iPad says it is a Mac, but no Mac has a touch screen.
  const apple = APPLE.test(navigator.userAgent) || (/Macintosh/.test(navigator.userAgent) && navigator.maxTouchPoints > 1);
  return apple ? "home-screen" : "unsupported";
}

/** What people call this device. */
export function deviceWord(): "phone" | "tablet" | "computer" {
  const ua = navigator.userAgent;
  if (/iPad|Tablet/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1) || (/Android/.test(ua) && !/Mobile/.test(ua))) return "tablet";
  return /iPhone|iPod|Android|Mobile/.test(ua) ? "phone" : "computer";
}

/**
 * What this phone or tablet is called by its maker ("Pixel 9a"), when its
 * browser says so and it is a name people know: some give only a code
 * ("SM-S921B"). Undefined for computers, which never say.
 */
export async function deviceModel(): Promise<string | undefined> {
  type ClientHints = { getHighEntropyValues(hints: string[]): Promise<{ model?: string }> };
  const hints = (navigator as Navigator & { userAgentData?: ClientHints }).userAgentData;
  if (!hints || deviceWord() === "computer") return undefined;
  try {
    const model = (await hints.getHighEntropyValues(["model"])).model?.trim() ?? "";
    if (/^SM-/.test(model)) return `Samsung ${deviceWord()}`;
    return /[a-z]{3}/.test(model) ? model.slice(0, 64) : undefined;
  } catch {
    return undefined;
  }
}

export async function localSubscription(): Promise<PushSubscription | null> {
  if (typeof navigator === "undefined" || !("serviceWorker" in navigator)) return null;
  const registration = await navigator.serviceWorker.getRegistration("/");
  return (await registration?.pushManager?.getSubscription()) ?? null;
}

/** Forget this browser's subscription; best effort, since the server decides who is told. */
export async function dropLocalSubscription(): Promise<void> {
  try {
    await (await localSubscription())?.unsubscribe();
  } catch {
    // The server sends nothing to it any more; its push service forgets it in time.
  }
}

export class NotificationsBlocked extends Error {
  override name = "NotificationsBlocked";
}

/** A browser that never used push first registers with its push service: half a minute was seen, and no answer at all when that is blocked. */
const PUSH_SERVICE_MS = 60_000;

function inTime<T>(promise: Promise<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new DOMException("The push service did not answer", "AbortError")), PUSH_SERVICE_MS);
    promise.then(resolve, reject).finally(() => clearTimeout(timer));
  });
}

/**
 * Ask for permission and subscribe with the installation's key. Call it
 * first thing in a click: a browser asks only then.
 */
export async function subscribeHere(publicKey: string): Promise<PushSubscriptionInput> {
  if ((await Notification.requestPermission()) !== "granted") throw new NotificationsBlocked("Notifications are not allowed");
  await navigator.serviceWorker.register("/sw.js", { scope: "/" });
  const registration = await navigator.serviceWorker.ready;
  // One made with another key (the installation's was made anew) cannot be used.
  await (await registration.pushManager.getSubscription())?.unsubscribe();
  const subscription = (await inTime(registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: publicKey }))).toJSON();
  return { endpoint: subscription.endpoint!, p256dh: subscription.keys!.p256dh!, auth: subscription.keys!.auth! };
}
