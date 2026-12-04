// SPDX-License-Identifier: AGPL-3.0-or-later
import { Link } from "react-router-dom";
import { useEffect } from "react";
import { useInfiniteQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronRight } from "lucide-react";
import type { SyncMove, Tier } from "@varlatch/protocol";
import { useSession } from "../../lib/session";
import { timeAgo, useNow } from "../../lib/time";
import { Button, Mono, Status, TierChip } from "../../components/ui";
import { errorMessage } from "../../shell/Shell";
import { useDefinitiveAnswer } from "../access/shared";
import { invalidReasonText, moveKeys, moveStateBadge } from "./model";

/** How many moves one page asks for. */
export const MOVES_PAGE = 20;

/**
 * The project's moves the caller may see, newest first, in every state, a
 * page at a time: an admin sees the moves of the tiers they may plan on, a
 * member the moves they planned with an allowance. Each opens its page.
 * A refusal hides the list and drops its cached pages, and the list stays
 * hidden until a read succeeds again: a later failure of another kind does
 * not bring the earlier rows back. Another failure says so and offers a
 * retry.
 */
export function MoveList({
  org,
  project,
  enabled,
  movePath,
}: {
  org: string;
  project: string;
  enabled: boolean;
  movePath: (moveId: string) => string;
}) {
  const { api } = useSession();
  const qc = useQueryClient();
  const now = useNow(60_000);
  const moves = useInfiniteQuery({
    queryKey: moveKeys.list(org, project),
    queryFn: ({ pageParam, signal }) => api.listMoves(org, project, { limit: MOVES_PAGE, ...(pageParam ? { cursor: pageParam } : {}), signal }),
    initialPageParam: "",
    getNextPageParam: (last) => last.nextCursor ?? undefined,
    enabled,
    retry: false,
  });
  const answer = useDefinitiveAnswer(moves, moveKeys.list(org, project));
  useEffect(() => {
    if (answer === "denied") void qc.resetQueries({ queryKey: moveKeys.list(org, project), exact: true });
  }, [answer, qc, org, project]);
  if (!enabled || answer === "denied") return null;
  const items = moves.data?.pages.flatMap((p) => p.items) ?? [];
  return (
    <div className="mt-4" data-testid="project-move-list">
      <h3 className="mb-2 text-[13px] font-semibold text-fg">Moves</h3>
      {moves.isPending ? (
        <p className="text-[13px] text-muted">Loading moves…</p>
      ) : items.length === 0 && !moves.isError ? (
        <p className="text-[13px] text-muted" data-testid="moves-empty">
          No moves yet. A planned move shows here until it is handed over, discarded or expires after 30 days.
        </p>
      ) : (
        items.length > 0 && (
          <ul className="divide-y divide-bd rounded-lg border border-bd">
            {items.map((m) => (
              <MoveRow key={m.id} move={m} now={now} to={movePath(m.id ?? "")} />
            ))}
          </ul>
        )
      )}
      {moves.isError && (
        <p className="mt-2 text-[13px] text-deny" data-testid="moves-load-failed">
          The moves could not be loaded: {errorMessage(moves.error)}{" "}
          <button type="button" className="cursor-pointer font-medium text-fg underline-offset-2 hover:underline" onClick={() => void moves.refetch()}>
            Try again
          </button>
        </p>
      )}
      {moves.hasNextPage && (
        // While the list is read again (after an access change, say), an
        // older page waits for it: the read again replaces every page, and a
        // page fetched now would land on the pages it replaces.
        <Button
          size="sm"
          variant="secondary"
          className="mt-2"
          data-testid="moves-more"
          loading={moves.isFetchingNextPage}
          disabled={moves.isFetching && !moves.isFetchingNextPage}
          onClick={() => void moves.fetchNextPage({ cancelRefetch: false })}
        >
          Show older moves
        </Button>
      )}
    </div>
  );
}

function MoveRow({ move, now, to }: { move: SyncMove; now: number; to: string }) {
  const state = moveStateBadge(move.state);
  return (
    <li data-move={move.id} data-state={move.state}>
      <Link to={to} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5 hover:bg-hover/60" data-testid={`move-link-${move.id}`}>
        {state && <Status tone={state.tone}>{state.label}</Status>}
        <span className="inline-flex min-w-0 items-center gap-1.5 text-[13px]">
          <Mono className="text-fg">{move.environmentName}</Mono>
          {move.environmentTier && <TierChip tier={move.environmentTier as Tier} />}
        </span>
        <span className="min-w-0 truncate text-xs text-muted" title={move.applicationUuid}>
          from <Mono>{move.applicationUuid}</Mono>, {move.adoptable} to take over
          {move.allowanceId ? ", through an import allowance" : ""}
        </span>
        <span className="flex-1" />
        <span className="text-xs text-muted">planned {timeAgo(move.createdAt, now)}</span>
        <ChevronRight size={14} className="text-muted" />
        {move.state === "invalidated" && (
          <span className="basis-full text-xs text-warn" data-testid={`move-invalid-${move.id}`}>
            {invalidReasonText(move.invalidReason)}
          </span>
        )}
      </Link>
    </li>
  );
}
