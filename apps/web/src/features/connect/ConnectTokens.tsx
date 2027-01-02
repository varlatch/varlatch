// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Building2, Fingerprint, Plus } from "lucide-react";
import { Button, Callout, Field } from "../../components/ui";
import { Select } from "../../components/Select";
import { useSession } from "../../lib/session";
import { NewOrgDialog } from "../../shell/Shell";
import { Connected } from "./Connected";
import { lackingNow, type Lacking } from "./lacking";
import { Frame, MEMBERS, message, NEW, tierOf } from "./parts";
import { answerAddress, encodeAnswer, type ConnectRequest, type TokenAccess } from "./request";

/**
 * Connecting an app that signs in with its own tokens: it has the secrets of
 * one or a few environments used by its machines, and holds no credential.
 *
 * Unlike for an app that reads an environment, what it suggested is chosen
 * from the start, also when it has to be made: a place of its own, and
 * empty, is the least that it can be given. The page says so before anything
 * happens, and the person can choose another.
 */
export function ChooseForTokens({ request, access }: { request: ConnectRequest; access: TokenAccess }) {
  const { api } = useSession();
  const client = useQueryClient();
  const { suggested } = request;
  const wanted = access.uses.map((u) => u.environment);
  // null: not chosen by the person yet, so what the app suggested.
  const [organization, setOrganization] = useState<string | null>(null);
  const [chosenProject, setProject] = useState<string | null>(null);
  const [chosenEnvironments, setEnvironments] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [creatingOrg, setCreatingOrg] = useState(false);
  const [done, setDone] = useState<{ org: string; project: string; environments: string[]; lacking: Lacking[]; address: string } | null>(null);
  const host = new URL(request.returnTo).host;

  const orgs = useQuery({ queryKey: ["orgs"], queryFn: () => api.listOrganizations() });
  const items = orgs.data?.items ?? [];
  const org = (items.find((o) => o.slug === (organization ?? suggested.organization)) ?? (organization === null && items.length === 1 ? items[0] : undefined))?.slug ?? "";
  const noOrg = orgs.data?.items.length === 0;
  const projects = useQuery({ queryKey: ["projects", org], queryFn: () => api.listProjects(org), enabled: org !== "" });
  const canMakeProject = projects.data !== undefined && suggested.newProject && !projects.data.items.some((p) => p.slug === suggested.project);
  const makesProject = canMakeProject && (chosenProject ?? NEW) === NEW;
  const project = makesProject ? suggested.project : (projects.data?.items.find((p) => p.slug === (chosenProject === null || chosenProject === NEW ? suggested.project : chosenProject))?.slug ?? "");
  const environments = useQuery({
    queryKey: ["environments", org, project],
    queryFn: () => api.listEnvironments(org, project),
    enabled: org !== "" && project !== "" && !makesProject,
  });
  const there = makesProject ? [] : environments.data?.items.map((e) => e.name);
  // For each environment the app named: which one here, and whether it is made.
  const places = wanted.map((name) => {
    const missing = there !== undefined && !there.includes(name);
    const chosen = chosenEnvironments[name] ?? (missing ? NEW : name);
    const makes = missing && chosen === NEW;
    return { name, missing, makes, environment: makes ? name : (there?.find((e) => e === (chosen === NEW ? name : chosen)) ?? "") };
  });
  const made = places.filter((p) => p.makes);
  const twice = places.some((p, i) => p.environment !== "" && places.findIndex((q) => q.environment === p.environment) !== i);
  const ready = org !== "" && project !== "" && places.every((p) => p.environment !== "") && !twice;
  const failed = orgs.error ?? projects.error ?? environments.error;

  const leave = (answer: Record<string, string>) => location.replace(answerAddress(request, answer));
  const connect = async () => {
    setBusy(true);
    setError("");
    const left: string[] = [];
    try {
      if (makesProject) {
        await api.createProject(org, { slug: project, name: project, contractAuthority: "managed" });
        left.push(`project ${project}`);
      }
      for (const p of made) {
        await api.createEnvironment(org, project, { name: p.environment, tier: tierOf(p.environment) });
        left.push(`environment ${p.environment}`);
      }
      const connected = await api.connectAppWithTokens(org, project, {
        returnTo: request.returnTo,
        label: request.label,
        ...access,
        uses: access.uses.map((u, i) => ({ ...u, environment: places[i]!.environment })),
      });
      const address = answerAddress(request, { answer: encodeAnswer(connected) });
      const given = places.map((p) => p.environment);
      const lacking = await lackingNow(api, org, project, given);
      if (lacking.length > 0) setDone({ org, project, environments: given, lacking, address });
      else location.replace(address);
    } catch (err) {
      setError(left.length > 0 ? `${message(err).replace("Nothing changed", "The app isn't connected")} Made already, and empty: ${left.join(", ")}.` : message(err));
      setBusy(false);
    }
    // Also when only an answer got lost: what is there now is what the next
    // attempt goes on from.
    if (makesProject || made.length > 0) {
      void client.invalidateQueries({ queryKey: ["projects", org] });
      void client.invalidateQueries({ queryKey: ["environments", org, project] });
    }
  };

  if (done) return <Connected {...done} returnTo={request.returnTo} />;
  return (
    <Frame>
      <h1 className="text-[20px] font-semibold">Connect {host}?</h1>
      <p className="mt-3 text-[14px] leading-relaxed">
        <strong>{host}</strong> asks to use the secrets you keep for it, when it works for you. It gets no key to your secrets and can't change them
        {access.entryLinks ? ", but it can send people here to a page where they fill in or change one themselves" : ""}. The machine that uses a secret does get its value.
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
            options={items.map((o) => ({ value: o.slug, label: o.name, description: o.slug }))}
            onChange={(o) => {
              setOrganization(o);
              setProject(null);
              setEnvironments({});
            }}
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
              ...(canMakeProject ? [{ value: NEW, label: `Create project ${suggested.project}`, description: "New and empty" }] : []),
              ...(projects.data?.items ?? []).map((p) => ({ value: p.slug, label: p.name, description: p.slug })),
            ]}
            onChange={(p) => {
              setProject(p);
              setEnvironments({});
            }}
          />
        </Field>
        {!makesProject &&
          places.map((p, i) => (
            <Field key={p.name} label={places.length > 1 ? `Environment for ${p.name}` : "Environment"} htmlFor={`connect-environment-${i}`}>
              <Select
                id={`connect-environment-${i}`}
                data-testid={`connect-environment-${i}`}
                placeholder="Choose an environment"
                value={p.makes ? NEW : p.environment}
                disabled={busy || !environments.data}
                options={[
                  ...(p.missing ? [{ value: NEW, label: `Create environment ${p.name}`, description: `New and empty, tier ${tierOf(p.name)}` }] : []),
                  ...(there ?? []).map((e) => ({ value: e, label: e })),
                ]}
                onChange={(e) => setEnvironments({ ...chosenEnvironments, [p.name]: e })}
              />
            </Field>
          ))}
      </div>
      {ready && (
        <div className="mt-4 space-y-2 text-[13px]" data-testid="connect-places">
          {(makesProject || made.length > 0) && (
            <p>
              Varlatch first makes {makesProject ? `project ${project} with ` : ""}
              {made.length === 1 ? "environment" : "environments"} {made.map((p) => p.environment).join(", ")}, empty.
            </p>
          )}
          {made.map((p) => (
            <p key={p.name}>
              <span className="font-mono">{p.environment}</span>: {MEMBERS[tierOf(p.environment)]}
            </p>
          ))}
          {made.length < places.length && (
            <p>
              It can use every secret in {places.filter((p) => !p.makes).map((p) => p.environment).join(", ")}, now and later, and in environments derived from it.
            </p>
          )}
        </div>
      )}
      {twice && (
        <p className="mt-4 text-[13px] text-deny" role="alert" data-testid="connect-twice">
          Choose a different environment for each.
        </p>
      )}
      {(error || failed) && (
        <p className="mt-4 text-[13px] text-deny" role="alert" data-testid="connect-error">
          {error || message(failed)}
        </p>
      )}
      <p className="mt-5 text-[13px] font-medium">Continue only if you just started this in {host} yourself.</p>
      <div className="mt-4 flex flex-wrap gap-2">
        <Button variant="primary" size="lg" className="flex-1" icon={<Fingerprint size={18} />} loading={busy} disabled={!ready || busy} data-testid="connect-approve" onClick={() => void connect()}>
          Continue with passkey
        </Button>
        <Button size="lg" disabled={busy} data-testid="connect-cancel" onClick={() => leave({ error: "cancelled" })}>
          Cancel
        </Button>
      </div>
      <p className="mt-4 text-[13px] text-muted">This lasts until you end it under Access, Machines.</p>
      <NewOrgDialog
        open={creatingOrg}
        suggested={suggested.organization}
        onClose={() => setCreatingOrg(false)}
        onCreated={(slug, created) => {
          setCreatingOrg(false);
          setOrganization(slug);
          client.setQueryData<Awaited<ReturnType<typeof api.listOrganizations>>>(["orgs"], (was) => was && { ...was, items: [...was.items, created] });
          void client.invalidateQueries({ queryKey: ["orgs"] });
        }}
      />
    </Frame>
  );
}
