// SPDX-License-Identifier: AGPL-3.0-or-later
import { Link } from "react-router-dom";
import { CircleCheck, CircleMinus, EyeOff } from "lucide-react";
import type { SyncMove, Tier } from "@varlatch/protocol";
import { Badge, Callout, Mono, TierChip } from "../../components/ui";
import { formatDate } from "../../lib/time";
import { EXPOSURE_LABEL, OBSERVED_LABEL, REASON_LABEL, REASON_TEXT, planSummary, splitRows } from "./model";

/**
 * A planned move's projection: what the move takes over, what it leaves in
 * Coolify and why. Names, counts and states only: the projection never
 * holds a value, and this view never asks for one.
 */
export function MovePlanView({
  move,
  org,
  applicationLabel,
  /** Show the link to replace the Connection's credential (an admin's view). */
  canReplaceCredential = false,
  /** A staged plan (false for the nothing-to-adopt projection, which stages nothing). */
  staged = true,
}: {
  move: SyncMove;
  org: string;
  applicationLabel?: string | undefined;
  canReplaceCredential?: boolean;
  staged?: boolean;
}) {
  const { adoptable, excluded } = splitRows(move);
  const withheld = move.observed?.withheld ?? move.rows.filter((r) => r.reason === "withheld").length;
  const name = applicationLabel ?? move.applicationName;
  const app = name ?? move.applicationUuid;
  return (
    <div className="space-y-5" data-testid="move-plan">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[13px] text-muted">
        {app && (
          <span>
            From {name ? <span className="text-fg" title={move.applicationUuid}>{name}</span> : <Mono className="text-fg">{app}</Mono>}
          </span>
        )}
        {move.environmentName && (
          <span className="inline-flex flex-wrap items-center gap-1.5">
            into a new environment <Mono className="text-fg">{move.environmentName}</Mono>
            {move.environmentTier && <TierChip tier={move.environmentTier as Tier} />}
          </span>
        )}
        {move.coolifyVersion && <span>Coolify {move.coolifyVersion}</span>}
      </div>

      <div>
        {staged && (
          <p className="text-[13px] text-muted" data-testid="move-next-step">
            Nothing has changed yet. This is what will happen:
          </p>
        )}
        <p className="text-[17px] font-semibold text-fg" data-testid="move-summary">
          {planSummary(move)}
        </p>
      </div>

      {withheld > 0 && (
        <Callout tone="warn" icon={<EyeOff size={15} />} title={`Coolify hides ${withheld} setting${withheld === 1 ? "" : "s"} from Varlatch`} data-testid="move-withheld">
          Coolify shows values only to a token with the Read sensitive (or root) permission, of a team admin or owner. To move these in too, give
          the connection's token that permission in Coolify, then {canReplaceCredential && move.connectionId ? (
            <Link className="font-medium text-fg underline-offset-2 hover:underline" to={`/o/${org}/connections?replace=${encodeURIComponent(move.connectionId)}`}>
              replace the connection's credential
            </Link>
          ) : (
            "ask an admin to replace the connection's credential"
          )}{" "}
          and plan again.
        </Callout>
      )}

      <section aria-label="Moves in" data-testid="move-adoptable">
        <h3 className="mb-2 flex items-center gap-2 text-[13px] font-semibold text-fg">
          <CircleCheck size={15} className="text-accent" /> Moves in, as secrets ({adoptable.length})
        </h3>
        {adoptable.length === 0 ? (
          <p className="text-[13px] text-muted">None.</p>
        ) : (
          <ul className="divide-y divide-bd rounded-lg border border-bd">
            {adoptable.map((r) => (
              <li key={r.name} className="flex flex-wrap items-center gap-2 px-3 py-1.5" data-row={r.name}>
                <Mono className="min-w-0 flex-1 truncate">{r.name}</Mono>
                {r.form === "default" && (
                  <Badge title="Coolify's default form: Coolify resolves references in it, and a later change in Varlatch must keep to the stricter rule (no quotes, backslashes or line breaks)">
                    Coolify resolves it
                  </Badge>
                )}
                {r.exposure && r.exposure !== "both" && <Badge>{EXPOSURE_LABEL[r.exposure]}</Badge>}
              </li>
            ))}
          </ul>
        )}
      </section>

      <section aria-label="Stays in Coolify" data-testid="move-excluded">
        <h3 className="mb-2 flex items-center gap-2 text-[13px] font-semibold text-fg">
          <CircleMinus size={15} className="text-muted" /> Stays in Coolify ({move.excluded})
        </h3>
        {excluded.length === 0 && move.unnamedRows === 0 ? (
          <p className="text-[13px] text-muted">None: everything moves in.</p>
        ) : (
          <div className="space-y-3">
            {excluded.map((group) => (
              <div key={group.reason} data-reason={group.reason}>
                <p className="text-[13px] font-medium text-fg">
                  {group.reason === "unknown" ? "Does not move" : REASON_LABEL[group.reason]} ({group.rows.length})
                </p>
                {group.reason !== "unknown" && <p className="text-xs text-muted">{REASON_TEXT[group.reason]}</p>}
                <ul className="mt-1.5 flex flex-wrap gap-1.5">
                  {group.rows
                    .filter((r) => r.name)
                    .map((r, i) => (
                      <li key={`${r.name}-${i}`} title={r.observed ? `Coolify gave ${OBSERVED_LABEL[r.observed]}` : undefined}>
                        <Badge long className="font-mono">{r.name}</Badge>
                      </li>
                    ))}
                </ul>
              </div>
            ))}
            {move.unnamedRows > 0 && (
              <p className="text-xs text-muted" data-testid="move-unnamed">
                {move.unnamedRows} more with a name Varlatch does not show.
              </p>
            )}
          </div>
        )}
      </section>

      {(move.previewRows ?? 0) > 0 && (
        <p className="text-xs text-muted">
          Coolify's {move.previewRows} preview-deployment {move.previewRows === 1 ? "variable stays as it is" : "variables stay as they are"}; a move brings in production
          variables only.
        </p>
      )}

      {staged && move.expiresAt && <p className="text-xs text-muted">This plan is good until {formatDate(move.expiresAt)}.</p>}
    </div>
  );
}
