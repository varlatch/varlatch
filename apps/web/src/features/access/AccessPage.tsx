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

/**
 * Access: who is here and what each can do (People, Machines), and the
 * parts few need (Advanced): exact grants, roles and teams, network rules.
 * Views live in `?tab=` so links can deep-link. A person sees the tabs their
 * permissions open; the others would only say that they are closed.
 */

const ADVANCED = [
  { key: "grants", label: "Who may do what", "data-testid": "access-tab-grants" },
  { key: "roles", label: "Roles and teams", "data-testid": "access-tab-roles" },
  { key: "advanced", label: "Network rules", "data-testid": "access-tab-rules" },
] as const;
type AdvancedKey = (typeof ADVANCED)[number]["key"];
type TabKey = "members" | "machines" | AdvancedKey;

export function AccessPage() {
  const { org } = useParams() as { org: string };
  const [searchParams, setSearchParams] = useSearchParams();
  const orgName = useOrgName(org);
  const sees = useAccessView(org);
  const advanced = ADVANCED.find((a) => a.key === searchParams.get("tab"))?.key;
  const asked: TabKey = advanced ?? (searchParams.get("tab") === "machines" ? "machines" : "members");
  const tab: TabKey = advanced ? (sees.policy ? asked : "members") : asked === "machines" && !sees.identities ? "members" : asked;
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
        active={tab === "members" || tab === "machines" ? tab : "grants"}
        onSelect={select}
        items={[
          { key: "members", label: "People", "data-testid": "access-tab-members" },
          ...(sees.identities ? [{ key: "machines", label: "Machines", "data-testid": "access-tab-machines" }] : []),
          ...(sees.policy ? [{ key: "grants", label: "Advanced", "data-testid": "access-tab-advanced" }] : []),
        ]}
      />
      <div role="tabpanel">
        {tab === "members" && <MembersTab org={org} onGrant={(id) => setSearchParams({ tab: "grants", subject: id })} />}
        {tab === "machines" && <MachinesTab org={org} onGrant={(id) => setSearchParams({ tab: "grants", subject: id })} />}
        {tab !== "members" && tab !== "machines" && (
          <>
            <Segmented
              aria-label="Advanced access"
              className="mb-5 max-sm:flex max-sm:flex-col max-sm:items-stretch"
              value={tab}
              onChange={select}
              options={ADVANCED.map(({ key, ...rest }) => ({ value: key, ...rest }))}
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
