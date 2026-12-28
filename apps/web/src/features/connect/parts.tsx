// SPDX-License-Identifier: AGPL-3.0-or-later
import React from "react";
import { ShieldAlert } from "lucide-react";
import type { Tier } from "@varlatch/protocol";
import { VarlatchApiError } from "@varlatch/sdk";
import { Callout, Spinner } from "../../components/ui";
import { CenteredCard } from "../../shell/AuthScreens";
import { BrandMark } from "../../shell/BrandMark";
import { approvalOutcomeMessage } from "../security-controls/approval";

/** What the app suggested and doesn't exist yet. No slug or name can be this. */
export const NEW = "+new";

/**
 * How careful Varlatch is with a new environment. A name says too little to be
 * less careful, unless it is one of these.
 */
export function tierOf(name: string): Tier {
  if (/^(dev|development|local|preview|test|testing)$/.test(name)) return "development";
  return name === "staging" ? "staging" : "production";
}

/** What to choose when what is above it changes: something new only when asked again. */
export const again = (was: string, suggested: string) => (was === NEW ? suggested : was);

/** Who may do what in a new environment, as its tier decides. */
export const MEMBERS: Record<Tier, string> = {
  development: "It gets the tier development: everyone in the organization except viewers can read and change what you add.",
  staging: "It gets the tier staging: everyone in the organization except viewers can read what you add.",
  production: "It gets the tier production: members see the names of what you add, not the values, unless a grant lets them.",
};

export function message(err: unknown): string {
  const outcome = approvalOutcomeMessage(err);
  if (outcome) return outcome;
  if (err instanceof VarlatchApiError && err.code === "PERMISSION_DENIED" && !err.details?.reason) {
    return "Only an admin of this organization can connect an app to it. Nothing changed.";
  }
  return err instanceof Error ? err.message : String(err);
}

export function Problem({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <Callout tone="warn" icon={<ShieldAlert size={16} />} title={title} data-testid="connect-problem">
      {children}
    </Callout>
  );
}

export function Loading() {
  return (
    <div className="flex justify-center py-6">
      <Spinner size={20} />
    </div>
  );
}

export function Frame({ children }: { children: React.ReactNode }) {
  return (
    <CenteredCard testId="connect-page">
      <div className="rounded-2xl border border-bd bg-raised px-8 pb-7 pt-8 shadow-pop">
        <div className="mb-5 flex justify-center">
          <BrandMark size={40} />
        </div>
        {children}
      </div>
    </CenteredCard>
  );
}
