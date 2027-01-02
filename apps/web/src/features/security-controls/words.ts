// SPDX-License-Identifier: AGPL-3.0-or-later
import type { SecurityControlMode, SecurityControlName } from "@varlatch/protocol";

/** Each protection as the Security page and the audit log call it. */
export const CONTROL_LABEL: Record<SecurityControlName, string> = {
  "admin-step-up": "Ask for a passkey before admin changes",
  "requirement-protection": "Ask for a passkey before network rules change",
  "passkey-verification": "Only accept sign-ins with a PIN, fingerprint or face",
  "credential-lifetime": "Make machine tokens expire",
};

export const MODE_LABEL: Record<SecurityControlMode, string> = { off: "Off", report: "Only count", enforce: "On" };
