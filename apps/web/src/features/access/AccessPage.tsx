// SPDX-License-Identifier: AGPL-3.0-or-later
import { useParams, useSearchParams } from "react-router-dom";
import { useOrgRealtime } from "../../lib/realtime";
import { Segmented } from "../../components/ui";
import { PageHeader, Tabs } from "../../components/PageHeader";
import { useOrgName } from "../projects/hooks";
import { HowAccessWorks } from "./HowAccessWorks";
import { MembersTab } from "./MembersTab";
import { MachinesTab } from "./MachinesTab";
import { RolesTab } from "./RolesTab";
import { GrantsTab } from "./GrantsTab";
import { AdvancedTab } from "./AdvancedTab";
import { myPermissionsKey, orgProjectPermissionsKey } from "../security-controls/keys";
import { useAccessView } from "./shared";
import { ACCESS_TABS, shownTabs } from "../../shell/pages";

/**
 * Access: who is here and what each can do (People, Machines), and the
 * parts few need (Advanced): exact grants, roles and teams, network rules.
 * Views live in `?tab=` so links can deep-link. A person sees the tabs their
 * permissions open; the others would only say that they are closed.
 */

export function AccessPage() {
  const { org } = useParams() as { org: string };
  const [searchParams, setSearchParams] = useSearchParams();
  const orgName = useOrgName(org);
  const sees = useAccessView(org);
  const tabs = shownTabs(ACCESS_TABS, { sees });
  const open = tabs.find((t) => t.key === searchParams.get("tab")) ?? ACCESS_TABS[0];
  const tab = open.key;
  const advanced = tabs.filter((t) => t.advanced);
  useOrgRealtime(
    org,
    ["identity", "invitation", "oidc_binding", "grant", "capability", "requirement", "credential", "role", "group", "team", "membership"],
    [
      ["identities", org],
      ["group-members", org],
      ["oidc-bindings", org],
      ["grants", org],
      ["capabilities", org],
      ["requirements", org],
      ["roles", org],
      ["groups", org],
      ["teams", org],
      ["invitations", org],
      myPermissionsKey(org),
      orgProjectPermissionsKey(org),
    ],
  );
  const select = (key: string) =>
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams();
        next.set("tab", key);
        // Builder preselection (?subject=) only applies to the tab it targets.
        if (key === "grants") for (const k of ["subject", "project"]) if (prev.get(k)) next.set(k, prev.get(k)!);
        return next;
      },
      { replace: true },
    );

  return (
    <>
      <PageHeader
        breadcrumbs={[{ label: orgName, to: `/o/${org}/projects` }, { label: "Access" }]}
        title="Access"
        subtitle={`Who can do what in ${orgName}.`}
      />
      <Tabs
        aria-label="Access sections"
        className="mb-6"
        active={open.advanced ? "advanced" : tab}
        onSelect={(key) => select(key === "advanced" ? advanced[0]!.key : key)}
        items={[
          ...tabs.filter((t) => !t.advanced).map((t) => ({ key: t.key, label: t.label, "data-testid": t.testId })),
          ...(advanced.length > 0 ? [{ key: "advanced", label: "Advanced", "data-testid": "access-tab-advanced" }] : []),
        ]}
      />
      <div role="tabpanel">
        {tab === "members" && <MembersTab org={org} onGrant={(id) => setSearchParams({ tab: "grants", subject: id })} />}
        {tab === "machines" && <MachinesTab org={org} onGrant={(id) => setSearchParams({ tab: "grants", subject: id })} />}
        {open.advanced && (
          <>
            <Segmented
              aria-label="Advanced access"
              className="mb-5 max-sm:flex max-sm:flex-col max-sm:items-stretch"
              value={tab}
              onChange={select}
              options={advanced.map((t) => ({ value: t.key, label: t.label, "data-testid": t.testId }))}
            />
            {tab === "grants" && <GrantsTab org={org} />}
            {tab === "roles" && <RolesTab org={org} />}
            {tab === "advanced" && <AdvancedTab org={org} />}
            <div className="mt-6">
              <HowAccessWorks />
            </div>
          </>
        )}
      </div>
    </>
  );
}
