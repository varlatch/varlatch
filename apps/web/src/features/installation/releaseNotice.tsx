// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { CircleArrowUp } from "lucide-react";
import type { InstallationRelease } from "@varlatch/protocol";
import { VarlatchApiError } from "@varlatch/sdk";
import { useSession } from "../../lib/session";
import { useCapability } from "../projects/hooks";
import { cn } from "../../components/ui";
import { Popover } from "../../components/Popover";

/** Where a newer-release dot leads (ADR-0049). */
export const RELEASE_TAB_PATH = "/installation/settings?tab=release";

/**
 * Whether a read failed because nothing answered: no connection, or a
 * proxy's error while Varlatch restarts. Any answer of Varlatch's own (a
 * refusal) is not that.
 */
export function unanswered(err: unknown): boolean {
  return err instanceof VarlatchApiError ? [502, 503, 504].includes(err.status) : err instanceof TypeError;
}

/**
 * The host's last release check, for Installation Admins. `admin` gates the
 * request: the dashboard asks only once another admin-only read succeeded,
 * so members never see a refusal for something they cannot act on.
 */
export function useInstallationRelease(admin: boolean) {
  const { api } = useSession();
  const supported = useCapability("installation.release");
  return useQuery({
    queryKey: ["installation-release"],
    queryFn: () => api.getInstallationRelease(),
    enabled: admin && supported,
    retry: false,
    refetchInterval: (q) => (unanswered(q.state.error) ? 5_000 : 5 * 60_000),
  });
}

/**
 * Whether the caller is an Installation Admin, and the release check for one.
 * Admin means the admin-only backups read succeeded; the release is asked
 * only after that, so members never ask (ADR-0049).
 */
export function useAdminRelease() {
  const { api } = useSession();
  const backups = useQuery({
    queryKey: ["installation-backups"],
    queryFn: () => api.getInstallationBackups(),
    retry: false,
  });
  const admin = Boolean(backups.data);
  const release = useInstallationRelease(admin);
  return { admin, release: admin ? release.data : undefined };
}

const tagged = (version: string) => (version.startsWith("v") ? version : `v${version}`);

/** What the update icon says: the running version and the latest, when the check knows it. */
export function updateAvailableText(release: InstallationRelease): { tooltip: string; label: string } {
  const latest = release.latest?.version;
  if (!latest) return { tooltip: "Update available", label: "Update available" };
  const from = tagged(release.running);
  const to = tagged(latest);
  return { tooltip: `Update available: ${from} → ${to}`, label: `Update available: ${from} to ${to}` };
}

/**
 * A small update icon beside the brand mark, linking to the Release tab.
 * The arrow shape carries the meaning, not its colour; hover or focus shows
 * the versions, and the link's accessible name names them too.
 */
export function UpdateAvailableLink({ release, className }: { release: InstallationRelease; className?: string | undefined }) {
  const { tooltip, label } = updateAvailableText(release);
  const ref = useRef<HTMLAnchorElement>(null);
  // Hover and focus are tracked apart, so leaving one keeps the text while the
  // other still holds; Escape hides it until the next hover or focus.
  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);
  const [dismissed, setDismissed] = useState(false);
  const open = (hovered || focused) && !dismissed;
  return (
    <>
      <Link
        ref={ref}
        to={RELEASE_TAB_PATH}
        aria-label={label}
        data-testid="sidebar-update-available"
        onMouseEnter={() => {
          setHovered(true);
          setDismissed(false);
        }}
        onMouseLeave={() => setHovered(false)}
        onFocus={() => {
          setFocused(true);
          setDismissed(false);
        }}
        onBlur={() => setFocused(false)}
        onKeyDown={(e) => e.key === "Escape" && setDismissed(true)}
        className={cn(
          "inline-flex size-4 shrink-0 items-center justify-center rounded-full bg-raised text-warn transition-opacity hover:opacity-80 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-accent",
          className,
        )}
      >
        <CircleArrowUp size={13} strokeWidth={2} aria-hidden="true" />
      </Link>
      <Popover
        anchor={ref}
        open={open}
        aria-hidden="true"
        className="pointer-events-none whitespace-nowrap rounded-lg border border-bd bg-raised px-2.5 py-1.5 text-xs text-fg shadow-pop"
      >
        {tooltip}
      </Popover>
    </>
  );
}

/** The newer-release dot: colour plus text for screen readers, never colour alone. */
export function NewerReleaseDot({ className }: { className?: string }) {
  return (
    <span className={cn("inline-flex items-center", className)} data-testid="newer-release-dot">
      <span aria-hidden="true" className="inline-block size-2 shrink-0 rounded-full bg-warn" />
      <span className="sr-only">A newer release is available</span>
    </span>
  );
}
