// SPDX-License-Identifier: AGPL-3.0-or-later
import { useQuery } from "@tanstack/react-query";
import { useSession } from "../../lib/session";
import { useDefinitiveAnswer } from "../access/shared";
import { unanswered } from "./releaseNotice";

const backupsKey = ["installation-backups"] as const;

export function useInstallationBackups() {
  const { api } = useSession();
  const backups = useQuery({
    queryKey: backupsKey,
    queryFn: () => api.getInstallationBackups(),
    retry: false,
    refetchOnMount: "always",
    refetchInterval: (q) => (unanswered(q.state.error) ? 5_000 : 60_000),
  });
  const access = useDefinitiveAnswer(backups, backupsKey);
  return {
    data: access === "granted" ? backups.data : undefined,
    error: backups.error,
    isLoading: backups.isLoading,
    canShowReplica: backups.isSuccess && backups.isFetchedAfterMount,
  };
}
