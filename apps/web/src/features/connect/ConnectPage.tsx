// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useLocation } from "react-router-dom";
import { Building2, Fingerprint, Plus, ShieldAlert } from "lucide-react";
import type { Tier } from "@varlatch/protocol";
import { VarlatchApiError } from "@varlatch/sdk";
import { Button, Callout, Field, Spinner } from "../../components/ui";
import { Select } from "../../components/Select";
import { useSession } from "../../lib/session";
import { CenteredCard } from "../../shell/AuthScreens";
import { BrandMark } from "../../shell/BrandMark";
import { NewOrgDialog } from "../../shell/Shell";
import { approvalOutcomeMessage } from "../security-controls/approval";
import { answerAddress, connectRequest, type ConnectRequest } from "./request";

/**
 * Connecting an app to an environment: an app the server's operator named
 * (connect_apps) sent the person here for access to one environment's
 * values. They choose which, approve with their passkey, and go back. The
 * server makes the app's machine identity, Grant and credential in one step
 * and answers the credential sealed to the app's key: this page passes on
 * what it cannot read.
 */
export function ConnectPage() {
  const { api } = useSession();
  const { hash } = useLocation();
  const request = connectRequest(hash);
  const apps = useQuery({ queryKey: ["connect-apps"], queryFn: () => api.listConnectApps(), retry: false, enabled: request !== null });
  if (!request) {
    return (
      <Frame>
        <Problem title="There is nothing to connect here">An app sends you to this page when it needs access. Start again from that app.</Problem>
      </Frame>
    );
  }
  const unknown = apps.error instanceof VarlatchApiError && apps.error.status === 404;
  if (apps.data?.items.some((a) => a.returnTo === request.returnTo)) return <Choose request={request} />;
  if (apps.data || unknown) {
    return (
      <Frame>
        <Problem title="This app may not ask for access">
          Whoever runs this Varlatch server has not allowed it. If you trust the app, ask them to add the address below to{" "}
          <span className="font-mono">connect_apps</span>.<span className="mt-2 block break-all font-mono text-[12.5px]">{request.returnTo}</span>
        </Problem>
      </Frame>
    );
  }
  return <Frame>{apps.error ? <Problem title="This page could not be loaded">{message(apps.error)}</Problem> : <Loading />}</Frame>;
}

/** What the app suggested and doesn't exist yet. No slug or name can be this. */
const NEW = "+new";

/**
 * How careful Varlatch is with a new environment. A name says too little to be
 * less careful, unless it is one of these.
 */
function tierOf(name: string): Tier {
  if (/^(dev|development|local|preview|test|testing)$/.test(name)) return "development";
  return name === "staging" ? "staging" : "production";
}

/** What to choose when what is above it changes: something new only when asked again. */
const again = (was: string, suggested: string) => (was === NEW ? suggested : was);

/** Who may do what in a new environment, as its tier decides. */
const MEMBERS: Record<Tier, string> = {
  development: "It gets the tier development: everyone in the organization except viewers can read and change what you add.",
  staging: "It gets the tier staging: everyone in the organization except viewers can read what you add.",
  production: "It gets the tier production: members see the names of what you add, not the values, unless a grant lets them.",
};

function Choose({ request }: { request: ConnectRequest }) {
  const { api } = useSession();
  const client = useQueryClient();
  const { suggested } = request;
  const [chosen, setChosen] = useState({ organization: suggested.organization, project: suggested.project, environment: suggested.environment });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [creatingOrg, setCreatingOrg] = useState(false);
  const host = new URL(request.returnTo).host;

  // Only what exists counts as chosen, so a suggestion nobody can see is none.
  const orgs = useQuery({ queryKey: ["orgs"], queryFn: () => api.listOrganizations() });
  const org = orgs.data?.items.find((o) => o.slug === chosen.organization)?.slug ?? "";
  // Somebody new here has nothing to choose from: they make an organization first.
  const noOrg = orgs.data?.items.length === 0;
  const projects = useQuery({ queryKey: ["projects", org], queryFn: () => api.listProjects(org), enabled: org !== "" });
  // Making what the app suggested is one more thing to choose, never chosen
  // for the person, and only when it isn't there.
  const canMakeProject = projects.data !== undefined && suggested.newProject && !projects.data.items.some((p) => p.slug === suggested.project);
  const makesProject = canMakeProject && chosen.project === NEW;
  const project = makesProject ? suggested.project : (projects.data?.items.find((p) => p.slug === chosen.project)?.slug ?? "");
  const environments = useQuery({
    queryKey: ["environments", org, project],
    queryFn: () => api.listEnvironments(org, project),
    enabled: org !== "" && project !== "" && !makesProject,
  });
  const canMakeEnvironment = makesProject || (environments.data !== undefined && suggested.newEnvironment && !environments.data.items.some((e) => e.name === suggested.environment));
  const makesEnvironment = makesProject || (canMakeEnvironment && chosen.environment === NEW);
  const environment = makesEnvironment ? suggested.environment : (environments.data?.items.find((e) => e.name === chosen.environment)?.name ?? "");
  const noProject = projects.data?.items.length === 0 && !canMakeProject;
  const failed = orgs.error ?? projects.error ?? environments.error;

  const leave = (answer: Record<string, string>) => location.replace(answerAddress(request, answer));
  const connect = async () => {
    setBusy(true);
    setError("");
    // Each step is remembered: when a later one fails or isn't approved, trying
    // again goes on from there.
    let left = "";
    try {
      if (makesProject) {
        await api.createProject(org, { slug: project, name: project, contractAuthority: "managed" });
        left = `The new project ${project} is there now, and empty.`;
        setChosen({ organization: org, project, environment: NEW });
        await client.invalidateQueries({ queryKey: ["projects", org] });
      }
      if (makesEnvironment) {
        await api.createEnvironment(org, project, { name: environment, tier: tierOf(environment) });
        left = `${makesProject ? `The new project ${project} and its environment` : "The new environment"} ${environment} ${makesProject ? "are" : "is"} there now, and empty.`;
        setChosen({ organization: org, project, environment });
        await client.invalidateQueries({ queryKey: ["environments", org, project] });
      }
      const made = await api.connectApp(org, project, environment, { returnTo: request.returnTo, label: request.label, publicKey: request.publicKey });
      leave({ organization: made.organization, project: made.project, environment: made.environment, sealed: made.sealed, expires: made.credentialExpiresAt ?? "" });
    } catch (err) {
      setError(left ? `${message(err).replace("Nothing changed", "The app isn't connected")} ${left}` : message(err));
      setBusy(false);
      // Something may have been made after all, with only its answer lost.
      if (makesEnvironment) {
        void client.invalidateQueries({ queryKey: ["projects", org] });
        void client.invalidateQueries({ queryKey: ["environments", org, project] });
      }
    }
  };

  return (
    <Frame>
      <h1 className="text-[20px] font-semibold">Connect {host}?</h1>
      <p className="mt-3 text-[14px] leading-relaxed">
        <strong>{host}</strong> asks to read every secret and setting of one environment, and of any environment derived from it. It cannot change anything.
      </p>
      <dl className="mt-4 rounded-lg border border-bd bg-inset px-4 py-3 text-[13px]">
        <div className="flex flex-col gap-x-3 gap-y-1 sm:flex-row">
          <dt className="shrink-0 text-muted">It says this is for</dt>
          <dd className="min-w-0 break-words font-mono text-[12.5px]" data-testid="connect-label">
            {request.label}
          </dd>
        </div>
      </dl>
      {noOrg && (
        <Callout tone="info" icon={<Building2 size={16} />} title="You have no organization here yet" className="mt-5" data-testid="connect-no-organization">
          Secrets live in an organization. Create one to go on. If your team already has one, ask an admin there to invite you instead.
          <Button variant="primary" className="mt-3 w-full" icon={<Plus size={16} />} data-testid="connect-create-organization" onClick={() => setCreatingOrg(true)}>
            Create an organization
          </Button>
        </Callout>
      )}
      <div className="mt-5 space-y-3">
        <Field label="Organization" htmlFor="connect-organization">
          <Select
            id="connect-organization"
            data-testid="connect-organization"
            placeholder="Choose an organization"
            value={org}
            disabled={busy || !orgs.data || noOrg}
            options={(orgs.data?.items ?? []).map((o) => ({ value: o.slug, label: o.name, description: o.slug }))}
            onChange={(organization) => setChosen({ organization, project: again(chosen.project, suggested.project), environment: again(chosen.environment, suggested.environment) })}
          />
        </Field>
        <Field label="Project" htmlFor="connect-project">
          <Select
            id="connect-project"
            data-testid="connect-project"
            placeholder="Choose a project"
            value={makesProject ? NEW : project}
            disabled={busy || !projects.data}
            options={[
              ...(projects.data?.items ?? []).map((p) => ({ value: p.slug, label: p.name, description: p.slug })),
              ...(canMakeProject ? [{ value: NEW, label: `Create project ${suggested.project}`, description: "New and empty" }] : []),
            ]}
            onChange={(p) => setChosen({ organization: org, project: p, environment: again(chosen.environment, suggested.environment) })}
          />
        </Field>
        <Field label="Environment" htmlFor="connect-environment">
          <Select
            id="connect-environment"
            data-testid="connect-environment"
            placeholder="Choose an environment"
            value={makesEnvironment ? NEW : environment}
            disabled={busy || makesProject || !environments.data}
            options={[
              ...(makesProject ? [] : (environments.data?.items ?? [])).map((e) => ({ value: e.name, label: e.name })),
              ...(canMakeEnvironment ? [{ value: NEW, label: `Create environment ${suggested.environment}`, description: `New and empty, tier ${tierOf(suggested.environment)}` }] : []),
            ]}
            onChange={(e) => setChosen({ organization: org, project, environment: e })}
          />
        </Field>
      </div>
      {noProject && (
        <p className="mt-4 text-[13px]" data-testid="connect-no-project">
          This organization has no project yet. Create one in Varlatch, then start again from {host}.
        </p>
      )}
      {makesEnvironment && (
        <p className="mt-4 text-[13px]" data-testid="connect-new">
          Varlatch first makes {makesProject ? "project " : "environment "}
          <span className="font-mono">{makesProject ? project : environment}</span>
          {makesProject && (
            <>
              {" "}with environment <span className="font-mono">{environment}</span>
            </>
          )}
          . It starts empty, so add the secrets there afterwards. {MEMBERS[tierOf(environment)]}
        </p>
      )}
      {(error || failed) && (
        <p className="mt-4 text-[13px] text-deny" role="alert" data-testid="connect-error">
          {error || message(failed)}
        </p>
      )}
      <p className="mt-5 text-[13px] font-medium">Continue only if you just started this in {host} yourself.</p>
      <div className="mt-4 flex gap-2">
        <Button
          variant="primary"
          size="lg"
          className="flex-1"
          icon={<Fingerprint size={18} />}
          loading={busy}
          disabled={!environment || busy}
          data-testid="connect-approve"
          onClick={() => void connect()}
        >
          Continue with passkey
        </Button>
        <Button size="lg" disabled={busy} data-testid="connect-cancel" onClick={() => leave({ error: "cancelled" })}>
          Cancel
        </Button>
      </div>
      <p className="mt-4 text-[13px] text-muted">This lasts until you end it under Access, Machines, or until your organization's limit for credentials.</p>
      <NewOrgDialog
        open={creatingOrg}
        onClose={() => setCreatingOrg(false)}
        onCreated={(organization, made) => {
          setCreatingOrg(false);
          setChosen({ organization, project: suggested.project, environment: suggested.environment });
          // It's there, also when the list can't be loaded again right now.
          client.setQueryData<Awaited<ReturnType<typeof api.listOrganizations>>>(["orgs"], (was) => was && { ...was, items: [...was.items, made] });
          void client.invalidateQueries({ queryKey: ["orgs"] });
        }}
      />
    </Frame>
  );
}

function message(err: unknown): string {
  const outcome = approvalOutcomeMessage(err);
  if (outcome) return outcome;
  if (err instanceof VarlatchApiError && err.code === "PERMISSION_DENIED" && !err.details?.reason) {
    return "Only an admin of this organization can connect an app to it. Nothing changed.";
  }
  return err instanceof Error ? err.message : String(err);
}

function Problem({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <Callout tone="warn" icon={<ShieldAlert size={16} />} title={title} data-testid="connect-problem">
      {children}
    </Callout>
  );
}

function Loading() {
  return (
    <div className="flex justify-center py-6">
      <Spinner size={20} />
    </div>
  );
}

function Frame({ children }: { children: React.ReactNode }) {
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
