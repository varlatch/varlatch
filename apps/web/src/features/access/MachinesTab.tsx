// SPDX-License-Identifier: AGPL-3.0-or-later
import { useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Clock,
  Eye,
  EyeOff,
  Gauge,
  Lock,
  MoreHorizontal,
  Plus,
  ShieldCheck,
  ShieldOff,
  TriangleAlert,
} from "lucide-react";
import type { GrantScope, IssuedMachineCredential, OidcBinding, Tier } from "@varlatch/protocol";
import { VarlatchApiError, type IdentityCredential, type OrgIdentity } from "@varlatch/sdk";
import { useSession } from "../../lib/session";
import { formatDate, formatDateTime, timeAgo, timeUntil, useNow } from "../../lib/time";
import {
  Checkbox,
  Badge,
  Button,
  Callout,
  EmptyState,
  Field,
  Fold,
  IconButton,
  Input,
  Menu,
  SectionCard,
  Select,
  Spinner,
  Status,
  Switch,
  TierDot,
  table,
  cn,
} from "../../components/ui";
import { CodeBlock, CopyButton } from "../../components/CodeBlock";
import { Dialog, useConfirm, usePrompt } from "../../components/Dialog";
import { remoteRenewalAvailable } from "../renewal/renewal";
import { approvalOutcomeMessage } from "../security-controls/approval";
import { FilterInput, Highlight, matchesFilter } from "../../components/FilterInput";
import { Tabs } from "../../components/PageHeader";
import { useToast } from "../../components/Toast";
import { errorMessage } from "../../shell/Shell";
import { useCapability } from "../projects/hooks";
import { expiryText, expiryTone, machineCredentialExpiry, type CredentialExpiry } from "../sync/credentialExpiry";
import { PRESETS, isPermissionDeniedError, useIdentities, useOrganizationPermission } from "./shared";
import { KIND_HELP, KindIcon, MACHINE_WORDS } from "./model";
import { MachineReachPanel, reachKey } from "./MachineReach";
import { LifetimeField, type Lifetime } from "./credentialLifetime";
import { abilityWords, givenSentence, placeWords, useGiven } from "./given";
import { useAccessNames } from "./useAccessNames";

/**
 * An error for the person. With admin-step-up enforced (ADR-0054), creating
 * a machine, issuing a credential, reactivating a machine, and adding or
 * removing an OIDC binding need an approval: a step-up not given, or one
 * the server refused, gets its own words.
 */
const failureMessage = (err: unknown) => approvalOutcomeMessage(err) ?? errorMessage(err);

/**
 * Machines: what each is, what it may do, and until when, in a sentence.
 * Token kinds show their token exactly once at creation; ci federates
 * through OIDC with no stored secret; agents use secrets only through a
 * broker. A new one is asked everything in one go, access included.
 */

type MachineKind = Exclude<OrgIdentity["kind"], "human">;
const TOKEN_KINDS: MachineKind[] = ["service", "workload", "broker"];

type OneTime = {
  id: string;
  name: string;
  credential: string;
  expiresAt: string | null;
  maxUses: number | null;
  /** What it may do, in words; null when it was given nothing. */
  may: string | null;
  /** Why it could not be given what was asked. */
  /** Why it was not given what was chosen; `sure` only when the server refused it. */
  notGiven: { sure: boolean; why: string } | null;
};

export function MachinesTab({ org, onGrant }: { org: string; onGrant: (identityId: string) => void }) {
  const { api } = useSession();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const prompt = usePrompt();
  const toast = useToast();
  const lifecycle = useCapability("identity.lifecycle");
  const reachable = useCapability("identity.reach");
  const identityRead = useOrganizationPermission(org, "identity.read");
  const mayManageIdentities = useOrganizationPermission(org, "identity.manage") !== "denied";
  const mayManagePolicy = useOrganizationPermission(org, "policy.manage") !== "denied";
  const identities = useIdentities(identityRead === "denied" ? undefined : org);
  const machinesDenied = identityRead === "denied" || isPermissionDeniedError(identities.error);
  const [filter, setFilter] = useState("");
  const [showRetired, setShowRetired] = useState(false);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [oneTime, setOneTime] = useState<OneTime | null>(null);
  const now = useNow();

  const all = (identities.data?.items ?? []).filter((i) => i.kind !== "human");
  const retiredCount = all.filter((i) => i.disabled).length;
  const visible = all.filter((i) => (showRetired || !i.disabled) && matchesFilter(filter, i.name, i.kind));
  const given = useGiven(org, !machinesDenied);

  // Rename, retire, reactivate and creation change what Reach shows too.
  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: ["identities", org] });
    void qc.invalidateQueries({ queryKey: reachKey(org) });
  };
  const lifecycleError = (err: unknown) => toast.error("That did not work", { description: failureMessage(err) });
  const rename = useMutation({
    mutationFn: ({ id, next }: { id: string; next: string }) => api.renameIdentity(org, id, next),
    onSuccess: invalidate,
    onError: lifecycleError,
  });
  const retire = useMutation({ mutationFn: (id: string) => api.retireIdentity(org, id), onSuccess: invalidate, onError: lifecycleError });
  const reactivate = useMutation({ mutationFn: (id: string) => api.reactivateIdentity(org, id), onSuccess: invalidate, onError: lifecycleError });

  const askRename = async (i: OrgIdentity) => {
    const next = await prompt({ title: `Rename ${i.name}`, label: "Name", initialValue: i.name, confirmLabel: "Rename" });
    if (next && next !== i.name) rename.mutate({ id: i.id, next });
  };
  const askRetire = async (i: OrgIdentity) => {
    const ok = await confirm({
      title: `End the access of ${i.name}?`,
      description: "Whatever runs with its token stops getting values, from its next request on.",
      consequences: [
        { icon: <ShieldOff size={15} />, text: "Its tokens stop working for good. Letting it in again later takes a new token." },
        { text: "Values it already read are not taken back: replace them if you no longer trust it." },
      ],
      confirmLabel: "End access",
      tone: "danger",
      typeToConfirm: i.name,
    });
    if (ok) retire.mutate(i.id);
  };

  return (
    <div className="space-y-6">
      {(!machinesDenied || mayManageIdentities) && (
        <div className="flex flex-wrap items-center gap-3">
          {!machinesDenied && all.length > 8 && (
            <FilterInput
              className="min-w-64 flex-1"
              value={filter}
              onChange={setFilter}
              placeholder="Filter machines…"
              shown={visible.length}
              total={all.filter((i) => showRetired || !i.disabled).length}
              noun="machine"
              aria-label="Filter machines"
            />
          )}
          {!machinesDenied && retiredCount > 0 && (
            <label className="flex items-center gap-2 text-[13px] text-muted">
              <Switch checked={showRetired} onChange={setShowRetired} label="Show machines whose access has ended" data-testid="show-retired" />
              Show ended ({retiredCount})
            </label>
          )}
          {mayManageIdentities && (
            <Button variant="primary" className="ml-auto" icon={<Plus size={15} />} data-testid="new-machine" onClick={() => setCreating(true)}>
              New machine
            </Button>
          )}
        </div>
      )}

      <SectionCard
        title="Machines"
        description={
          <>
            Servers, apps and pipelines that read values without a person.
            {remoteRenewalAvailable() && (
              <>
                {" "}
                The computers you use yourself are under{" "}
                <Link to="/account/machines" className="link" data-testid="your-machines-link">
                  My computers
                </Link>
                .
              </>
            )}
          </>
        }
        data-testid="machines-section"
      >
        {machinesDenied ? (
          <EmptyState
            data-testid="machines-denied"
            icon={<Lock size={20} />}
            title="You do not have access to see machines"
            description="Ask an admin of this organization if you need it."
          />
        ) : all.length === 0 ? (
          <EmptyState
            title="No machines yet"
            description="Add the server, app or pipeline that should read your values."
            actions={
              mayManageIdentities ? (
                <Button variant="primary" icon={<Plus size={15} />} onClick={() => setCreating(true)}>
                  New machine
                </Button>
              ) : undefined
            }
          />
        ) : (
          <ul>
            {visible.map((i) => {
              const open = expanded === i.id;
              const machine = i as OrgIdentity & { kind: MachineKind };
              const more = [
                ...(mayManagePolicy && !i.disabled
                  ? [{ label: "Give it access…", onSelect: () => onGrant(i.id), "data-testid": `machine-grant-${i.id}` }]
                  : []),
                ...(lifecycle && mayManageIdentities
                  ? [{ label: "Rename…", onSelect: () => void askRename(i), "data-testid": `machine-rename-${i.id}` }]
                  : []),
              ];
              return (
                <li key={i.id} data-identity={i.name} data-identity-id={i.id} className="border-b border-bd last:border-b-0">
                  <div className="flex flex-wrap items-center gap-x-4 gap-y-3 px-5 py-4 max-sm:items-start">
                    <KindIcon kind={i.kind} className={cn("shrink-0 text-muted", i.disabled && "opacity-50")} />
                    <div className="min-w-0 flex-1 basis-52">
                      <p className="break-words text-[14.5px] font-medium">
                        <Highlight text={i.name} needle={filter} />
                      </p>
                      <p className="mt-0.5 text-[13px] text-muted">
                        {MACHINE_WORDS[machine.kind]}.{" "}
                        {i.disabled
                          ? "Its access has ended."
                          : given.known
                            ? givenSentence(given.of(i.id), "Can", given.names, given.actionsOf) || "It can't read anything yet."
                            : given.failed && "Could not check what it can do."}
                      </p>
                      {!i.disabled && (
                        <p className="mt-0.5 text-[13px] text-muted">
                          <SignsInWith org={org} identity={machine} now={now} />{" "}
                          <span title={i.lastSeenAt ? new Date(i.lastSeenAt).toLocaleString() : undefined}>
                            {i.lastSeenAt ? `Last seen ${timeAgo(i.lastSeenAt, now)}.` : "Not seen yet."}
                          </span>
                        </p>
                      )}
                    </div>
                    <span className="flex items-center gap-2">
                      <Button size="sm" variant="secondary" aria-expanded={open} aria-label={`Details of ${i.name}`} data-testid={`machine-credentials-${i.id}`} onClick={() => setExpanded(open ? null : i.id)}>
                        {open ? "Close" : "Details"}
                      </Button>
                      {lifecycle &&
                        mayManageIdentities &&
                        (i.disabled ? (
                          <Button size="sm" variant="secondary" aria-label={`Let ${i.name} in again`} data-testid={`machine-reactivate-${i.id}`} onClick={() => reactivate.mutate(i.id)}>
                            Let in again
                          </Button>
                        ) : (
                          <Button size="sm" variant="danger" aria-label={`End the access of ${i.name}`} data-testid={`machine-retire-${i.id}`} onClick={() => void askRetire(i)}>
                            End access
                          </Button>
                        ))}
                      {more.length > 0 && (
                        <Menu data-testid={`machine-menu-${i.id}`} label={`More for ${i.name}`} items={more}>
                          <MoreHorizontal size={16} />
                        </Menu>
                      )}
                    </span>
                  </div>
                  {open && (
                    <div className="bg-hover/40 px-4 pb-4 pt-3">
                      <MachineDetails org={org} identity={i} lifecycle={lifecycle} />
                    </div>
                  )}
                </li>
              );
            })}
            {visible.length === 0 && (
              <li className="px-4 py-6 text-center text-[13px] text-muted">
                {filter ? `No machine matches “${filter}”.` : "The access of every machine here has ended. Switch on “Show ended” to see them."}
              </li>
            )}
          </ul>
        )}
      </SectionCard>

      <NewMachineDialog
        org={org}
        open={creating}
        mayGive={mayManagePolicy}
        onClose={() => setCreating(false)}
        onCreated={(created) => {
          setCreating(false);
          invalidate();
          void qc.invalidateQueries({ queryKey: ["grants", org] });
          // Without a token there is one thing left to do, under its details.
          if ("credential" in created) setOneTime(created);
          else setExpanded(created.id);
        }}
      />
      {oneTime && (
        <MachineTokenDialog
          oneTime={oneTime}
          onClose={() => setOneTime(null)}
          onGrant={
            mayManagePolicy
              ? () => {
                  const id = oneTime.id;
                  setOneTime(null);
                  onGrant(id);
                }
              : undefined
          }
        />
      )}
    </div>
  );
}

function SignsInWith({ org, identity, now }: { org: string; identity: OrgIdentity & { kind: MachineKind }; now: number }) {
  const { api } = useSession();
  const tokenKind = TOKEN_KINDS.includes(identity.kind);
  const creds = useQuery({
    queryKey: ["identity-credentials", org, identity.id],
    queryFn: () => api.listIdentityCredentials(org, identity.id),
    enabled: tokenKind && !identity.disabled,
    retry: false,
  });
  const bindings = useQuery({
    queryKey: ["oidc-bindings", org, identity.id],
    queryFn: () => api.listOidcBindings(org, identity.id),
    enabled: identity.kind === "ci",
    retry: false,
  });
  if (identity.kind === "ci") {
    if (!bindings.isSuccess) return null;
    return bindings.data.items.length === 0 ? <span className="text-warn">It can't sign in yet: say which pipeline it is under Details.</span> : <>Signs in without a token.</>;
  }
  if (identity.kind === "agent") return <>Uses secrets through a broker.</>;
  if (!creds.isSuccess) return null;
  const active = creds.data.items.filter((c) => !c.revokedAt && c.kind === "service");
  if (active.length === 0) return <>It has no token.</>;
  const soonest = (active.map((c) => c.expiresAt).filter(Boolean) as string[]).sort()[0];
  // Marked by the soonest credential in its last 7 days, as each one is in the list.
  const marked = active
    .map((c) => machineCredentialExpiry(c, now))
    .filter((e): e is CredentialExpiry => e !== null && e.state !== "later")
    .sort((a, b) => a.expiresAt.localeCompare(b.expiresAt))[0];
  const which = active.length === 1 ? "Its token" : "One of its tokens";
  // One without an end date keeps its access going, whatever the others do.
  const text =
    !soonest || (!marked && active.some((c) => !c.expiresAt))
      ? `${which} never stops working.`
      : Date.parse(soonest) <= now
        ? `${which} stopped working.`
        : `${which} stops working ${timeUntil(soonest, now)}.`;
  return marked ? (
    <Status tone={expiryTone(marked)} className="text-[13px]">
      {text}
    </Status>
  ) : (
    <>{text}</>
  );
}

function MachineDetails({ org, identity, lifecycle }: { org: string; identity: OrgIdentity; lifecycle: boolean }) {
  // Reach (ADR-0054 Decision 8): what its grants allow, with conditions.
  const reach = useCapability("identity.reach");
  return (
    <div className="grid grid-cols-1 gap-4 pt-1 lg:grid-cols-2">
      {reach && (
        <div className="lg:col-span-2">
          <MachineReachPanel org={org} identity={identity} />
        </div>
      )}
      <OidcBindings org={org} identity={identity} />
      {lifecycle && <CredentialsList org={org} identity={identity} />}
    </div>
  );
}

/** What a binding's exchanges are limited to (ADR-0060), "" for nothing. */
export function bindingLimits(b: OidcBinding): string {
  const parts: string[] = [];
  if (b.exerciseOnly) parts.push(b.runIdClaim ? `Uses capabilities of the run in its ${b.runIdClaim} claim, and nothing else` : "Uses capabilities, and nothing else");
  if (b.singleExchange) parts.push("each token exchanges once");
  const text = parts.join("; ");
  return text && `${text[0]!.toUpperCase()}${text.slice(1)}.`;
}

/**
 * The claims typed into the form, as the API takes them: a JSON object of
 * texts. Undefined for none; an Error says what is wrong.
 */
export function typedClaims(text: string): Record<string, string> | undefined | Error {
  if (text.trim() === "") return undefined;
  const wrong = new Error('Write claims as JSON with text values, such as {"environment": "production"}.');
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return wrong;
  }
  if (typeof v !== "object" || v === null || Array.isArray(v) || Object.values(v).some((x) => typeof x !== "string")) return wrong;
  return Object.keys(v).length > 0 ? (v as Record<string, string>) : undefined;
}

export function OidcBindings({ org, identity }: { org: string; identity: OrgIdentity }) {
  const { api } = useSession();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const toast = useToast();
  const [issuer, setIssuer] = useState(identity.kind === "ci" ? "https://token.actions.githubusercontent.com" : "");
  const [audience, setAudience] = useState("varlatch");
  const [subject, setSubject] = useState("");
  const [claims, setClaims] = useState("");
  const [exerciseOnly, setExerciseOnly] = useState(false);
  const [runIdClaim, setRunIdClaim] = useState("");
  const [singleExchange, setSingleExchange] = useState(false);
  const [adding, setAdding] = useState(false);
  const canLimit = useCapability("auth.oidc.limits");
  const broker = canLimit && identity.kind === "broker";
  const required = typedClaims(claims);
  const key = ["oidc-bindings", org, identity.id];
  const bindings = useQuery({ queryKey: key, queryFn: () => api.listOidcBindings(org, identity.id) });
  const create = useMutation({
    mutationFn: () => {
      if (required instanceof Error) throw required;
      return api.createOidcBinding(org, identity.id, {
        issuer,
        audience,
        subject,
        ...(required ? { claims: required } : {}),
        ...(broker && exerciseOnly ? { exerciseOnly, ...(runIdClaim.trim() ? { runIdClaim: runIdClaim.trim() } : {}) } : {}),
        ...(canLimit && singleExchange ? { singleExchange } : {}),
      });
    },
    onSuccess: () => {
      setSubject("");
      setClaims("");
      setExerciseOnly(false);
      setRunIdClaim("");
      setSingleExchange(false);
      setAdding(false);
      void qc.invalidateQueries({ queryKey: key });
    },
  });
  const revoke = useMutation({
    mutationFn: (id: string) => api.revokeOidcBinding(org, identity.id, id),
    onSuccess: () => void qc.invalidateQueries({ queryKey: key }),
    onError: (err) => toast.error("Could not remove the binding", { description: failureMessage(err) }),
  });
  const items = bindings.data?.items ?? [];
  return (
    <div className="rounded-lg border border-bd bg-raised" data-testid="oidc-section">
      <div className="flex items-center justify-between gap-3 border-b border-bd px-4 py-2.5">
        <div>
          <p className="text-[13px] font-semibold">Sign-in without a token</p>
          <p className="text-xs text-muted">With the identity its platform gives it, such as GitHub Actions (OIDC).</p>
        </div>
        {!adding && (
          <Button size="sm" variant="secondary" icon={<Plus size={13} />} data-testid="add-oidc-binding" onClick={() => setAdding(true)}>
            Add
          </Button>
        )}
      </div>
      {items.length === 0 && !adding && (
        <p className="px-4 py-3 text-[13px] text-muted">
          {identity.kind === "ci" ? "This pipeline can't sign in yet. Say which one it is." : "Not used. This machine signs in with a token."}
        </p>
      )}
      {items.length > 0 && (
        <ul>
          {items.map((b: OidcBinding) => (
            <li key={b.id} data-oidc-binding={b.subject} className="grid grid-cols-[1fr_auto] items-center gap-2 border-b border-bd px-4 py-2.5 last:border-b-0">
              <div className="min-w-0 space-y-0.5 text-[12.5px]">
                <MonoRow label="Issuer" value={b.issuer} />
                <MonoRow label="Audience" value={b.audience} />
                <MonoRow label="Subject" value={b.subject} />
                {b.claims && Object.keys(b.claims).length > 0 && (
                  <div className="flex min-w-0 gap-2">
                    <span className="w-16 shrink-0 text-muted">Claims</span>
                    <span className="min-w-0 break-all font-mono text-fg">{JSON.stringify(b.claims)}</span>
                  </div>
                )}
                {bindingLimits(b) && <p className="text-xs text-muted" data-testid={`oidc-limits-${b.id}`}>{bindingLimits(b)}</p>}
              </div>
              <Button
                size="sm"
                variant="danger"
                data-testid={`revoke-oidc-${b.id}`}
                onClick={async () => {
                  const ok = await confirm({
                    title: "Remove this OIDC binding?",
                    description: `Workloads matching ${b.subject} can no longer sign in as ${identity.name}.`,
                    confirmLabel: "Remove binding",
                    tone: "danger",
                  });
                  if (ok) revoke.mutate(b.id);
                }}
              >
                Remove
              </Button>
            </li>
          ))}
        </ul>
      )}
      {adding && (
        <form
          className="space-y-3 border-t border-bd px-4 py-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (issuer && audience && subject && !(required instanceof Error)) create.mutate();
          }}
        >
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <Field label="Issuer">
              <Input data-testid="oidc-issuer" mono className="w-full" value={issuer} placeholder="https://token.actions.githubusercontent.com" onChange={(e) => setIssuer(e.target.value)} />
            </Field>
            <Field label="Audience">
              <Input data-testid="oidc-audience" mono className="w-full" value={audience} onChange={(e) => setAudience(e.target.value)} />
            </Field>
            <Field label="Subject" hint="Exact, or a prefix ending in *">
              <Input data-autofocus data-testid="oidc-subject" mono className="w-full" value={subject} placeholder="repo:acme/api:*" onChange={(e) => setSubject(e.target.value)} />
            </Field>
          </div>
          <Field
            label="Required claims (optional)"
            hint="JSON. A token has to carry each of these with exactly this value."
            error={required instanceof Error ? required.message : undefined}
          >
            <Input data-testid="oidc-claims" mono className="w-full" value={claims} placeholder='{"environment": "production"}' onChange={(e) => setClaims(e.target.value)} />
          </Field>
          {broker && (
            <Checkbox
              data-testid="oidc-exercise-only"
              checked={exerciseOnly}
              onChange={setExerciseOnly}
              label="Only use capabilities"
              description="It can use the secrets of a capability that was issued for it, and nothing else. Each token exchanges once, and may not live longer than 24 hours."
            />
          )}
          {broker && exerciseOnly && (
            <Field label="Claim with the run's ID (optional)" hint="Then it can only use the capabilities of the run that its token names.">
              <Input data-testid="oidc-run-claim" mono className="w-full" value={runIdClaim} placeholder="job_id" onChange={(e) => setRunIdClaim(e.target.value)} />
            </Field>
          )}
          {canLimit && !(broker && exerciseOnly) && (
            <Checkbox
              data-testid="oidc-single-exchange"
              checked={singleExchange}
              onChange={setSingleExchange}
              label="Exchange each token once"
              description="Leave this off when a job signs in more than once with one token, or gets tokens that live longer than 24 hours."
            />
          )}
          {create.error && <p className="text-sm text-deny">{failureMessage(create.error)}</p>}
          <div className="flex justify-end gap-2">
            <Button size="sm" variant="ghost" onClick={() => setAdding(false)}>
              Cancel
            </Button>
            <Button size="sm" variant="primary" type="submit" data-testid="create-oidc-binding" loading={create.isPending} disabled={!issuer || !audience || !subject || required instanceof Error}>
              Add binding
            </Button>
          </div>
        </form>
      )}
    </div>
  );
}

function MonoRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex min-w-0 items-center gap-2">
      <span className="w-16 shrink-0 text-muted">{label}</span>
      <span className="truncate font-mono text-fg">{value}</span>
      <CopyButton value={value} label={`Copy ${label.toLowerCase()}`} className="size-6" />
    </div>
  );
}

/**
 * A live service credential that expires within 7 days, or has expired, is
 * marked, however long it was issued for: requests with it carry the
 * Varlatch-Credential-Expires header and the CLI warns about it in
 * VARLATCH_TOKEN. Agent-run and OIDC credentials are renewed by design.
 */
export function MachineCredentialExpiry({ credential, now }: { credential: IdentityCredential; now: number }) {
  if (credential.revokedAt) return null;
  const expiry = machineCredentialExpiry(credential, now);
  if (!expiry || expiry.state === "later") return null;
  return (
    <span className="block" data-testid={`credential-expiry-${credential.id}`} title={formatDateTime(expiry.expiresAt)}>
      <Status tone={expiryTone(expiry)} className="text-xs">
        {expiryText(expiry, formatDate(expiry.expiresAt), "Credential")}
      </Status>
    </span>
  );
}

/** Credential metadata only: never token material, except once, right after issuing. */
function CredentialsList({ org, identity }: { org: string; identity: OrgIdentity }) {
  const { api } = useSession();
  const qc = useQueryClient();
  const confirm = useConfirm();
  const toast = useToast();
  const now = useNow();
  // Another token for a token kind (capability identity.credentials.issue);
  // ci and agent identities never hold one, and a retired one gets none.
  const canIssue =
    useCapability("identity.credentials.issue") && TOKEN_KINDS.includes(identity.kind as MachineKind) && !identity.disabled;
  const [issuing, setIssuing] = useState(false);
  const [issued, setIssued] = useState<IssuedMachineCredential | null>(null);
  const key = ["identity-credentials", org, identity.id];
  const creds = useQuery({ queryKey: key, queryFn: () => api.listIdentityCredentials(org, identity.id) });
  // Issuing or revoking changes the live credentials Reach counts.
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: key });
    void qc.invalidateQueries({ queryKey: reachKey(org, identity.id) });
  };
  const revoke = useMutation({
    mutationFn: (credentialId: string) => api.revokeIdentityCredential(org, identity.id, credentialId),
    onSuccess: refresh,
    // The credential stays live when this is refused: say so.
    onError: (err) => toast.error("Could not revoke the credential", { description: failureMessage(err) }),
  });
  const items = (creds.data?.items ?? []) as (IdentityCredential & { client?: string | null })[];
  return (
    <div className="rounded-lg border border-bd bg-raised" data-testid={`credentials-panel-${identity.id}`}>
      <div className="flex items-center justify-between gap-3 border-b border-bd px-4 py-2.5">
        <div>
          <p className="text-[13px] font-semibold">Tokens</p>
          <p className="text-xs text-muted">Shown once, when they are made.</p>
        </div>
        {canIssue && (
          <Button size="sm" variant="secondary" icon={<Plus size={13} />} data-testid={`issue-credential-${identity.id}`} onClick={() => setIssuing(true)}>
            New token
          </Button>
        )}
      </div>
      {creds.isLoading ? (
        <div className="px-4 py-3">
          <Spinner />
        </div>
      ) : items.length === 0 ? (
        <p className="px-4 py-3 text-[13px] text-muted">No tokens.</p>
      ) : (
        <ul>
          {items.map((c) => (
            <li key={c.id} data-credential={c.id} className="flex items-center gap-3 border-b border-bd px-4 py-2.5 text-[13px] last:border-b-0">
              <Badge className="font-mono">{c.kind}</Badge>
              <span className="min-w-0 flex-1">
                <span className="block truncate">{c.name ?? c.client ?? "Unnamed"}</span>
                {c.exerciseOnly && (
                  <span className="block text-xs text-muted">Uses capabilities{c.runId ? ` of run ${c.runId}` : ""}, and nothing else</span>
                )}
                <span className="block text-xs text-muted">
                  issued {timeAgo(c.createdAt, now)} · used {timeAgo(c.lastUsedAt, now)}
                  {c.expiresAt && ` · expires ${timeUntil(c.expiresAt, now)}`}
                </span>
                <MachineCredentialExpiry credential={c} now={now} />
              </span>
              {c.revokedAt ? (
                <Badge tone="danger">revoked</Badge>
              ) : c.kind === "service" || c.kind === "oidc" ? (
                <Button
                  size="sm"
                  variant="danger"
                  data-testid={`revoke-credential-${c.id}`}
                  onClick={async () => {
                    const ok = await confirm({
                      title: "Revoke this credential?",
                      description: `${identity.name} can no longer authenticate with it, starting with its next request.`,
                      confirmLabel: "Revoke credential",
                      tone: "danger",
                    });
                    if (ok) revoke.mutate(c.id);
                  }}
                >
                  Revoke
                </Button>
              ) : (
                <span className="text-xs text-muted" title="Agent-run credentials are managed by the broker; CLI and browser sessions belong to their owner's account page.">
                  active
                </span>
              )}
            </li>
          ))}
        </ul>
      )}
      <IssueCredentialDialog
        org={org}
        identity={identity}
        open={issuing}
        onClose={() => setIssuing(false)}
        onIssued={(credential) => {
          setIssuing(false);
          setIssued(credential);
          refresh();
        }}
      />
      {issued && <IssuedCredentialDialog identity={identity} issued={issued} onClose={() => setIssued(null)} />}
    </div>
  );
}

/** Another token for a machine, with its grants and its own name, revocable on its own. */
function IssueCredentialDialog({
  org,
  identity,
  open,
  onClose,
  onIssued,
}: {
  org: string;
  identity: OrgIdentity;
  open: boolean;
  onClose: () => void;
  onIssued: (issued: IssuedMachineCredential) => void;
}) {
  const { api } = useSession();
  const [name, setName] = useState("");
  const [lifetime, setLifetime] = useState<Lifetime>("wrong");
  const issue = useMutation({
    mutationFn: () =>
      api.issueMachineCredential(org, identity.id, { name: name.trim(), ...(typeof lifetime === "number" ? { ttlSeconds: lifetime } : {}) }),
    onSuccess: (issued) => {
      setName("");
      onIssued(issued);
    },
  });
  const ready = name.trim() !== "" && lifetime !== "wrong";
  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={`New token for ${identity.name}`}
      description="It can do what this machine can. Name it after the program that uses it, so you can revoke it on its own."
      data-testid="issue-credential-dialog"
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" data-testid="issue-credential-submit" loading={issue.isPending} disabled={!ready} onClick={() => issue.mutate()}>
            Make token
          </Button>
        </>
      }
    >
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          if (ready) issue.mutate();
        }}
      >
        <Field label="Name">
          <Input data-autofocus data-testid="issue-credential-name" className="w-full" maxLength={200} placeholder="backup job" value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <LifetimeField org={org} onChange={setLifetime} data-testid="issue-credential-ttl" />
        {issue.error && <p className="text-sm text-deny">{failureMessage(issue.error)}</p>}
        <button type="submit" hidden />
      </form>
    </Dialog>
  );
}

function IssuedCredentialDialog({ identity, issued, onClose }: { identity: OrgIdentity; issued: IssuedMachineCredential; onClose: () => void }) {
  return (
    <Dialog
      open
      onClose={onClose}
      dismissable={false}
      title={`New token for ${identity.name}`}
      description={issued.name}
      icon={
        <span className="flex size-9 items-center justify-center rounded-full border border-accent/50 text-accent">
          <ShieldCheck size={18} />
        </span>
      }
      data-testid="issued-credential"
      footer={
        <Button variant="primary" data-testid="dismiss-issued-credential" onClick={onClose}>
          Done
        </Button>
      }
    >
      <div className="space-y-5">
        <OneTimeToken token={issued.token} tokenTestId="issued-credential-token" copyTestId="copy-issued-credential" />
        <div className="flex flex-wrap gap-x-6 gap-y-2 text-[13px] text-muted" data-testid="issued-credential-limits">
          <span className="inline-flex items-center gap-2">
            <Clock size={15} />
            {issued.expiresAt ? `Works until ${new Date(issued.expiresAt).toLocaleString()}` : "Works until you revoke it"}
          </span>
        </div>
      </div>
    </Dialog>
  );
}

/** A token shown once: blurred until revealed, with a copy button and the warning. */
function OneTimeToken({ token, tokenTestId, copyTestId }: { token: string; tokenTestId: string; copyTestId: string }) {
  const [revealed, setRevealed] = useState(false);
  return (
    <Callout tone="warn" icon={<TriangleAlert size={17} />} title="Copy this token now. You see it only once.">
      <div className="mt-2 flex items-center gap-2">
        <span
          data-testid={tokenTestId}
          className={cn(
            "min-w-0 flex-1 truncate rounded-md border border-bd bg-inset px-3 py-2 font-mono text-[13px] text-fg transition-[filter]",
            !revealed && "select-none blur-[5px]",
          )}
        >
          {token}
        </span>
        <IconButton label={revealed ? "Hide token" : "Show token"} onClick={() => setRevealed((v) => !v)}>
          {revealed ? <EyeOff size={15} /> : <Eye size={15} />}
        </IconButton>
        <CopyButton value={token} data-testid={copyTestId}>
          Copy
        </CopyButton>
      </div>
    </Callout>
  );
}

/** What a new machine is, as offered first; the rest is behind "Something else". */
const FIRST_KINDS: { kind: MachineKind; label: string }[] = [
  { kind: "service", label: "A server or app" },
  { kind: "ci", label: "A CI pipeline" },
  { kind: "agent", label: "An AI agent" },
];
const OTHER_KINDS: { kind: MachineKind; label: string }[] = [
  { kind: "workload", label: "A job or container" },
  { kind: "broker", label: "A broker for AI agents" },
];
/** What went wrong giving a machine its access, told beside the machine that was made. */
function grantFailure(err: unknown): { sure: boolean; why: string } {
  if (!(err instanceof VarlatchApiError) || err.status >= 500) {
    return { sure: false, why: "The server's answer did not arrive. Look at the machine in the list before you give it access again." };
  }
  if (err.code === "STEP_UP_REQUIRED" || err.code === "APPROVAL_INVALID") return { sure: true, why: "Giving it access needs your passkey, and that did not happen." };
  return { sure: true, why: failureMessage(err) };
}

/** Reading for running software; an AI agent gets the same through its broker. */
const READS = { machine: PRESETS.find((p) => p.key === "use-secrets")!.actions, agent: PRESETS.find((p) => p.key === "agent")!.actions };

function NewMachineDialog({
  org,
  open,
  mayGive,
  onClose,
  onCreated,
}: {
  org: string;
  open: boolean;
  /** Whether this person may give access at all. */
  mayGive: boolean;
  onClose: () => void;
  onCreated: (created: OneTime | { id: string }) => void;
}) {
  const { api } = useSession();
  const toast = useToast();
  const { names, projects, environments } = useAccessNames(org);
  const [name, setName] = useState("");
  const [kind, setKind] = useState<MachineKind>("service");
  const [other, setOther] = useState(false);
  const [projectId, setProjectId] = useState("");
  const [environmentId, setEnvironmentId] = useState("");
  const [lifetime, setLifetime] = useState<Lifetime>("wrong");
  const [maxUses, setMaxUses] = useState("");
  const issues = TOKEN_KINDS.includes(kind);
  // A broker reads nothing itself; what it may hand out is set under Advanced.
  const asksAccess = mayGive && kind !== "broker";
  // The lists behind the choices: one not read yet, or not at all, is said, never shown as short.
  const projectList = useQuery({ queryKey: ["projects", org], queryFn: () => api.listProjects(org) });
  const project = projects.find((p) => p.id === projectId);
  const envList = useQuery({
    queryKey: ["environments", org, project?.slug ?? ""],
    queryFn: () => api.listEnvironments(org, project!.slug),
    enabled: project !== undefined,
  });
  const envs = environments.filter((e) => e.projectId === projectId && !e.parentEnvironmentId);
  const scope: GrantScope | null =
    !asksAccess || projectId === "" || projectId === "none" || environmentId === ""
      ? null
      : environmentId === "all"
        ? { kind: "project", projectId }
        : { kind: "environments", projectId, selector: { kind: "environments", environmentIds: [environmentId] } };
  const usesValid = maxUses === "" || /^[1-9][0-9]*$/.test(maxUses);
  const create = useMutation({
    mutationFn: async () => {
      const r = await api.createIdentity(org, {
        name: name.trim(),
        kind,
        ...(issues && typeof lifetime === "number" ? { credentialTtlSeconds: lifetime } : {}),
        ...(issues && maxUses ? { credentialMaxUses: Number(maxUses) } : {}),
      });
      const actions = kind === "agent" ? READS.agent : READS.machine;
      let may: string | null = null;
      let notGiven: OneTime["notGiven"] = null;
      if (scope) {
        // It exists by now, and its token is shown once: a refusal here is
        // told next to the token, never instead of it.
        try {
          await api.createGrant(org, { subjectIdentityId: r.id, scope, actions });
          may = `${abilityWords(actions, scope.kind)} ${placeWords(scope, names)}`;
        } catch (err) {
          notGiven = grantFailure(err);
        }
      }
      return { r, may, notGiven };
    },
    onSuccess: ({ r, may, notGiven }) => {
      if (!r.credential && notGiven) toast.error(notGiven.sure ? `${r.name} was created, but can't read anything yet` : `${r.name} was created, but may not have its access`, { description: notGiven.why });
      onCreated(
        r.credential
          ? { id: r.id, name: r.name, credential: r.credential, expiresAt: r.credentialExpiresAt ?? null, maxUses: maxUses ? Number(maxUses) : null, may, notGiven }
          : { id: r.id },
      );
      setName("");
      setProjectId("");
      setEnvironmentId("");
      setMaxUses("");
    },
  });
  // Its answer holds the token, shown once: nothing may close the form meanwhile.
  const close = () => {
    if (!create.isPending) onClose();
  };
  const ready =
    name.trim() !== "" && (!issues || (lifetime !== "wrong" && usesValid)) && (!asksAccess || projectId === "none" || scope !== null);
  const choice = (label: string, on: boolean, choose: () => void, testId: string) => (
    <button
      key={testId}
      type="button"
      role="radio"
      aria-checked={on}
      data-machine-kind={testId}
      onClick={choose}
      className={cn(
        "cursor-pointer rounded-lg border px-3.5 py-3 text-left text-[13.5px] font-medium transition-colors",
        on ? "border-accent bg-accent/[0.08] ring-1 ring-accent/30" : "border-bd hover:border-bd-strong hover:bg-hover",
      )}
    >
      {label}
    </button>
  );
  return (
    <Dialog
      open={open}
      onClose={close}
      title="New machine"
      data-testid="new-machine-dialog"
      footer={
        <>
          <Button variant="secondary" disabled={create.isPending} onClick={close}>
            Cancel
          </Button>
          <Button variant="primary" data-testid="create-machine" loading={create.isPending} disabled={!ready} onClick={() => create.mutate()}>
            Create machine
          </Button>
        </>
      }
    >
      <form
        className="space-y-5"
        onSubmit={(e) => {
          e.preventDefault();
          if (ready && !create.isPending) create.mutate();
        }}
      >
        <Field label="What is it?" hint={KIND_HELP[kind]}>
          <div className="grid grid-cols-2 gap-2" role="radiogroup" aria-label="What is it?">
            {FIRST_KINDS.map((k) =>
              choice(
                k.label,
                !other && kind === k.kind,
                () => {
                  setOther(false);
                  setKind(k.kind);
                },
                k.kind,
              ),
            )}
            {choice(
              "Something else",
              other,
              () => {
                if (!other) setKind("workload");
                setOther(true);
              },
              "other",
            )}
          </div>
          {other && (
            <div className="mt-2 grid grid-cols-2 gap-2" role="radiogroup" aria-label="Something else">
              {OTHER_KINDS.map((k) => choice(k.label, kind === k.kind, () => setKind(k.kind), k.kind))}
            </div>
          )}
        </Field>
        <Field label="What is it called?" htmlFor="machine-name">
          <Input id="machine-name" data-autofocus data-testid="machine-name" className="w-full" placeholder="Shop server" value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        {asksAccess && (
          <Field label="What may it read?" hint={projectId === "none" ? "You can give it access later." : "It can read names and values there, secrets too, and change nothing."}>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <Select
                data-testid="machine-project"
                aria-label="Project it may read"
                className="w-full"
                placeholder={projectList.isLoading ? "Loading…" : "Choose a project"}
                value={projectId}
                onChange={(v) => {
                  setProjectId(v);
                  setEnvironmentId("");
                }}
                options={[...projects.map((p) => ({ value: p.id, label: p.name })), { value: "none", label: "Nothing yet" }]}
              />
              {projectId !== "" && projectId !== "none" && (
                <Select
                  data-testid="machine-environment"
                  aria-label="Environment it may read"
                  className="w-full"
                  placeholder={envList.isLoading ? "Loading…" : "Choose an environment"}
                  disabled={!envList.isSuccess}
                  value={environmentId}
                  onChange={setEnvironmentId}
                  options={[
                    ...envs.map((e) => ({ value: e.id, label: e.name, icon: <TierDot tier={e.tier as Tier} /> })),
                    { value: "all", label: "Every environment", description: "New ones too" },
                  ]}
                />
              )}
            </div>
            {[projectList, envList].map(
              (q, i) =>
                q.isError && (
                  <p key={i} className="mt-2 flex items-center gap-2 text-[13px] text-deny" role="alert" data-testid="machine-choices-failed">
                    Could not load the {i === 0 ? "projects" : "environments"}.
                    <Button size="sm" variant="secondary" loading={q.isFetching} onClick={() => void q.refetch()}>
                      Try again
                    </Button>
                  </p>
                ),
            )}
          </Field>
        )}
        {issues && <LifetimeField org={org} onChange={setLifetime} data-testid="machine-ttl" />}
        {issues && (
          <Fold title="Limit how often its token can be used" open={!usesValid}>
            <Field label="Number of requests" hint="Leave empty for no limit. With 1, the token works once." error={!usesValid ? "A whole number, at least 1." : undefined}>
              <Input data-testid="machine-max-uses" inputMode="numeric" className="w-full" value={maxUses} invalid={!usesValid} onChange={(e) => setMaxUses(e.target.value.trim())} />
            </Field>
          </Fold>
        )}
        {create.error && <p className="text-sm text-deny">{failureMessage(create.error)}</p>}
        <button type="submit" hidden />
      </form>
    </Dialog>
  );
}

function MachineTokenDialog({ oneTime, onClose, onGrant }: { oneTime: OneTime; onClose: () => void; onGrant: (() => void) | undefined }) {
  const [tab, setTab] = useState("shell");
  const origin = window.location.origin;
  const snippets: Record<string, string[]> = {
    shell: [`export VARLATCH_SERVER=${origin}`, "export VARLATCH_TOKEN=<paste the token>", "varlatch run -- node server.js"],
    github: [
      "env:",
      `  VARLATCH_SERVER: ${origin}`,
      "  VARLATCH_TOKEN: ${{ secrets.VARLATCH_TOKEN }}",
      "run: varlatch run -- npm start",
    ],
    docker: [`docker run -e VARLATCH_SERVER=${origin} -e VARLATCH_TOKEN your-image \\`, "  varlatch run -- node server.js"],
  };
  return (
    <Dialog
      open
      onClose={onClose}
      dismissable={false}
      title={`${oneTime.name} is ready`}
      description={oneTime.may ? `It can ${oneTime.may}.` : oneTime.notGiven && !oneTime.notGiven.sure ? "Varlatch could not confirm what it can read." : "It can't read anything yet."}
      icon={
        <span className="flex size-9 items-center justify-center rounded-full border border-accent/50 text-accent">
          <ShieldCheck size={18} />
        </span>
      }
      data-testid="one-time-credential"
      footer={
        <>
          {!oneTime.may && oneTime.notGiven?.sure !== false && onGrant && (
            <Button variant="secondary" data-testid="credential-grant" onClick={onGrant}>
              Give it access…
            </Button>
          )}
          <Button variant="primary" data-testid="dismiss-credential" onClick={onClose}>
            I have copied it
          </Button>
        </>
      }
    >
      <div className="space-y-5">
        {oneTime.notGiven && (
          <Callout tone="danger" data-testid="credential-not-given" title={oneTime.notGiven.sure ? "It was not given what you chose" : "It may or may not have what you chose"}>
            {oneTime.notGiven.why}
          </Callout>
        )}
        <OneTimeToken token={oneTime.credential} tokenTestId="one-time-credential-token" copyTestId="copy-credential" />
        <div className="flex flex-wrap gap-x-6 gap-y-2 text-[13px] text-muted" data-testid="one-time-credential-limits">
          <span className="inline-flex items-center gap-2">
            <Clock size={15} />
            {oneTime.expiresAt ? `Works until ${new Date(oneTime.expiresAt).toLocaleString()}` : "Works until you end its access"}
          </span>
          {oneTime.maxUses !== null && (
            <span className="inline-flex items-center gap-2">
              <Gauge size={15} />
              Works for {oneTime.maxUses} request{oneTime.maxUses === 1 ? "" : "s"}
            </span>
          )}
        </div>
        <div>
          <p className="mb-1 text-[13px] font-semibold">Use it</p>
          <Tabs
            className="mb-3"
            active={tab}
            onSelect={setTab}
            items={[
              { key: "shell", label: "Shell" },
              { key: "github", label: "GitHub Actions" },
              { key: "docker", label: "Docker" },
            ]}
          />
          <CodeBlock lines={snippets[tab] ?? []} />
        </div>
      </div>
    </Dialog>
  );
}
