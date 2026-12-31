// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useState } from "react";
import { CircleCheck, TriangleAlert } from "lucide-react";
import { Button, cn } from "../../components/ui";

/** A titled list on the Security page. */
export function Group({
  id,
  title,
  danger = false,
  children,
  "data-testid": testId,
}: {
  id?: string | undefined;
  title: string;
  danger?: boolean | undefined;
  children: React.ReactNode;
  "data-testid"?: string | undefined;
}) {
  return (
    <section id={id} className="scroll-mt-6" data-testid={testId}>
      <h2 className="mb-2 text-[13px] font-medium text-muted">{title}</h2>
      <div className={cn("overflow-hidden rounded-xl border bg-raised", danger ? "border-deny/40" : "border-bd")}>{children}</div>
    </section>
  );
}

/**
 * One thing to look at: a sentence, and one button that shows it below, or
 * does it at once (`onAction`).
 */
export function LookRow({
  id,
  state,
  title,
  line,
  action = "Show",
  onAction,
  children,
}: {
  id: string;
  /** look: someone should act; fine: checked, nothing to do; none: only told. */
  state: "look" | "fine" | "none";
  title: React.ReactNode;
  line?: React.ReactNode;
  action?: React.ReactNode;
  onAction?: (() => void) | undefined;
  children?: React.ReactNode;
}) {
  const [open, setOpen] = useState(false);
  return (
    <div className="border-b border-bd last:border-b-0" data-testid={`look-${id}`} data-state={state}>
      <div className="flex items-center justify-between gap-4 px-5 py-3.5">
        <div className="flex min-w-0 items-start gap-2.5 text-[14px]">
          {state === "look" && <TriangleAlert size={16} className="mt-0.5 shrink-0 text-warn" role="img" aria-label="Worth a look" />}
          {state === "fine" && <CircleCheck size={16} className="mt-0.5 shrink-0 text-accent" role="img" aria-label="Fine" />}
          <div className="min-w-0">
            <p>{title}</p>
            {line && <div className="mt-0.5 break-words text-[13px] text-muted">{line}</div>}
          </div>
        </div>
        {(onAction || children) && (
          <Button
            size="sm"
            variant="secondary"
            className="shrink-0"
            {...(onAction ? {} : { "aria-expanded": open })}
            onClick={onAction ?? (() => setOpen((v) => !v))}
            data-testid={`look-${id}-open`}
          >
            {!onAction && open ? "Hide" : action}
          </Button>
        )}
      </div>
      {open && children && <div className="border-t border-bd bg-inset">{children}</div>}
    </div>
  );
}
