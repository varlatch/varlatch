// SPDX-License-Identifier: AGPL-3.0-or-later
import React, { lazy, Suspense, useEffect, useMemo } from "react";
import { createBrowserRouter, Navigate, Outlet, RouterProvider, type RouteObject } from "react-router-dom";
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { ConvexReactClient, ConvexProviderWithAuth } from "convex/react";
import { LiveUpdatesStatus, RealtimeUnavailable, SseLiveUpdatesStatus } from "./components/LiveUpdatesStatus";
import { RestartNotice } from "./components/RestartNotice";
import { backend } from "./lib/backend";
import { SessionProvider, useSession } from "./lib/session";
import { SseProvider } from "./lib/sseProvider";
import { TailnetConnectionProvider } from "./lib/tailnetConnection";
import { showPreferredTheme } from "./lib/theme";
import { DialogProvider } from "./components/Dialog";
import { ToastProvider } from "./components/Toast";
import { Shell, lastOrg } from "./shell/Shell";
import { NotFoundPage, PageError, ScreenError } from "./shell/RouteScreens";
import { NOT_FOUND } from "./shell/notFound";
import { ApprovalDialogProvider } from "./features/security-controls/approval";
import { trackDefinitiveAnswers } from "./features/access/shared";
import {
  FullPageLoading,
  MaintenanceBanner,
  PasskeyVerificationBanner,
  MaintenanceScreen,
  SignInScreen,
  WelcomeScreen,
} from "./shell/AuthScreens";
import { PushKeeper } from "./features/renewal/PushKeeper";

const ProjectsPage = lazy(() => import("./features/projects/ProjectsPage").then((m) => ({ default: m.ProjectsPage })));
const ProjectLayout = lazy(() => import("./features/projects/ProjectLayout").then((m) => ({ default: m.ProjectLayout })));
const ProjectValues = lazy(() => import("./features/projects/ValuesGrid").then((m) => ({ default: m.ValuesGrid })));
const ContractPage = lazy(() => import("./features/projects/ContractPage").then((m) => ({ default: m.ContractPage })));
const MovePage = lazy(() => import("./features/moves/MovePage").then((m) => ({ default: m.MovePage })));
const ProjectActivity = lazy(() => import("./features/projects/ProjectActivity").then((m) => ({ default: m.ProjectActivity })));
const ProjectIntegrations = lazy(() =>
  import("./features/projects/ProjectIntegrations").then((m) => ({ default: m.ProjectIntegrations })),
);
const EnvironmentLayout = lazy(() =>
  import("./features/environments/EnvironmentLayout").then((m) => ({ default: m.EnvironmentLayout })),
);
const EditorPage = lazy(() => import("./features/environments/EditorPage").then((m) => ({ default: m.EditorPage })));
const EnvironmentActivity = lazy(() =>
  import("./features/environments/EnvironmentActivity").then((m) => ({ default: m.EnvironmentActivity })),
);
const IntegrationsPage = lazy(() => import("./features/sync/IntegrationsPage").then((m) => ({ default: m.IntegrationsPage })));
const AccessPage = lazy(() => import("./features/access/AccessPage").then((m) => ({ default: m.AccessPage })));
const ConnectionsPage = lazy(() => import("./features/sync/ConnectionsPage").then((m) => ({ default: m.ConnectionsPage })));
const GitHubAppCallbackPage = lazy(() => import("./features/sync/GitHubApp").then((m) => ({ default: m.GitHubAppCallbackPage })));
const AuditPage = lazy(() => import("./features/audit/AuditPage").then((m) => ({ default: m.AuditPage })));
const SettingsPage = lazy(() => import("./features/settings/SettingsPage").then((m) => ({ default: m.SettingsPage })));
const OrgSecurityPage = lazy(() =>
  import("./features/security-controls/OrgSecurityPage").then((m) => ({ default: m.OrgSecurityPage })),
);
const AccountLayout = lazy(() => import("./features/account/AccountLayout").then((m) => ({ default: m.AccountLayout })));
const ProfilePage = lazy(() => import("./features/settings/ProfilePage").then((m) => ({ default: m.ProfilePage })));
const SecurityPage = lazy(() => import("./features/account/SecurityPage").then((m) => ({ default: m.SecurityPage })));
const YourMachinesPage = lazy(() => import("./features/account/YourMachinesPage").then((m) => ({ default: m.YourMachinesPage })));
const SessionsPage = lazy(() => import("./features/account/SessionsPage").then((m) => ({ default: m.SessionsPage })));
const DevicePage = lazy(() => import("./features/device/DevicePage").then((m) => ({ default: m.DevicePage })));
const ConnectPage = lazy(() => import("./features/connect/ConnectPage").then((m) => ({ default: m.ConnectPage })));
const OAuthCallbackPage = lazy(() => import("./features/oauth/OAuthCallbackPage").then((m) => ({ default: m.OAuthCallbackPage })));
const ApprovalPage = lazy(() => import("./features/security-controls/ApprovalPage").then((m) => ({ default: m.ApprovalPage })));
const RenewalRequestPage = lazy(() =>
  import("./features/renewal/RenewalRequestPage").then((m) => ({ default: m.RenewalRequestPage })),
);
const EnrollmentPage = lazy(() => import("./features/renewal/EnrollmentPage").then((m) => ({ default: m.EnrollmentPage })));
const InstallationPage = lazy(() =>
  import("./features/installation/InstallationPage").then((m) => ({ default: m.InstallationPage })),
);

const CONVEX_URL =
  // Runtime config first (prebuilt release images set it via the container
  // entrypoint), then the Vite dev/build-time env. `||` not `??`: unset
  // values arrive as "" and must fall back.
  (window as { __VARLATCH__?: { convexUrl?: string } }).__VARLATCH__?.convexUrl ||
  (import.meta as { env?: Record<string, string> }).env?.VITE_CONVEX_URL ||
  "http://localhost:3210";
// No Convex client at all on a server without it (lib/backend.ts): the Go
// server, whose live updates are its own server-sent events (realtime.sse)
// or none.
const realtime = backend().realtime;
const convex = realtime === "convex" ? new ConvexReactClient(CONVEX_URL) : null;

// Secrets never enter this cache: disclosures are imperative mutations only.
const queryClient = new QueryClient({
  defaultOptions: { queries: { retry: 1, staleTime: 15_000 } },
});
// What the server last answered definitively for each access query, from
// the first request on (features/access/shared.tsx).
trackDefinitiveAnswers(queryClient);

/** Route-preserving auth gate (design R2 §Q4). */
function AuthGate({ children }: { children: React.ReactNode }) {
  const { needsAuth, identityId, maintenance } = useSession();
  // Maintenance is never "signed out" (ADR-0036 D6): the session exchange
  // retries by itself and the page continues where it was.
  if (maintenance && !identityId) return <MaintenanceScreen />;
  if (needsAuth) return <SignInScreen />;
  return (
    <React.Fragment key={identityId}>
      {maintenance && <MaintenanceBanner />}
      <PasskeyVerificationBanner />
      <PushKeeper />
      {children}
    </React.Fragment>
  );
}

/** "/" lands in the last organization visited, else the first one. */
function OrgIndexRedirect() {
  const { api } = useSession();
  const orgs = useQuery({ queryKey: ["orgs"], queryFn: () => api.listOrganizations() });
  if (!orgs.data) return <FullPageLoading />;
  const remembered = lastOrg();
  const target = orgs.data.items.find((o) => o.slug === remembered) ?? orgs.data.items[0];
  if (!target) return <WelcomeScreen />;
  return <Navigate to={`/o/${target.slug}/projects`} replace />;
}

function ConvexWithSession({ children }: { children: React.ReactNode }) {
  const { identityId, mintConvexToken, accessEpoch } = useSession();
  // A new function on an access change makes Convex mint a token again, so
  // its claims follow the person's organizations (ADR-0052 Decision 9).
  const auth = useMemo(
    () => ({
      isLoading: false,
      isAuthenticated: identityId !== null,
      fetchAccessToken: async () => (void accessEpoch, mintConvexToken()),
    }),
    [identityId, mintConvexToken, accessEpoch],
  );
  if (realtime === "sse") {
    return (
      <SseProvider enabled={identityId !== null}>
        <SseLiveUpdatesStatus />
        <RestartNotice />
        {children}
      </SseProvider>
    );
  }
  if (!convex) {
    return (
      <>
        <RealtimeUnavailable />
        {children}
      </>
    );
  }
  return (
    <ConvexProviderWithAuth client={convex} useAuth={() => auth}>
      <LiveUpdatesStatus />
      {children}
    </ConvexProviderWithAuth>
  );
}

function Lazy() {
  return (
    <Suspense fallback={<FullPageLoading />}>
      <Outlet />
    </Suspense>
  );
}

/**
 * Every page. A page that fails keeps the shell around it (PageError, on the
 * shell's children); what fails outside the shell, or the shell itself, gets
 * a screen of its own (ScreenError). No address is left without a page: an
 * unknown one is NotFoundPage, in the shell.
 */
export const routes: RouteObject[] = [
  {
    errorElement: <ScreenError />,
    children: [
      { path: "/", element: <OrgIndexRedirect /> },
      // Old locations of the account pages.
      { path: "/credentials", element: <Navigate to="/account/sessions" replace /> },
      { path: "/profile", element: <Navigate to="/account" replace /> },
      // Device sign-in's verification page: a CLI's code is approved here (outside the shell).
      { path: "/device", element: <Lazy />, children: [{ index: true, element: <DevicePage /> }] },
      // Where an app sends a person for access to an environment (outside the shell).
      { path: "/connect", element: <Lazy />, children: [{ index: true, element: <ConnectPage /> }] },
      // Where an OAuth provider sends the browser back to (ADR-0062), outside the shell: one address per provider.
      { path: "/oauth/callback/:server", element: <Lazy />, children: [{ index: true, element: <OAuthCallbackPage /> }] },
      // A step-up approval's page (ADR-0054 Decision 3): the CLI prints its address (outside the shell).
      { path: "/approve/:id", element: <Lazy />, children: [{ index: true, element: <ApprovalPage /> }] },
      // A machine's remote renewal request (ADR-0074 Decision 3), where its notification links, and
      // the page that confirms a machine's enrollment (Decision 1); both open on a phone (outside the shell).
      { path: "/me/renewals/:id", element: <Lazy />, children: [{ index: true, element: <RenewalRequestPage /> }] },
      { path: "/me/renewal-enrollments/:id", element: <Lazy />, children: [{ index: true, element: <EnrollmentPage /> }] },
      {
        element: <Shell />,
        children: [
          {
            element: <Lazy />,
            errorElement: <PageError />,
            children: [
              {
                path: "/account",
                element: <AccountLayout />,
                children: [
                  { index: true, element: <ProfilePage /> },
                  { path: "security", element: <SecurityPage /> },
                  { path: "machines", element: <YourMachinesPage /> },
                  { path: "sessions", element: <SessionsPage /> },
                ],
              },
              { path: "/installation/settings", element: <InstallationPage /> },
              // Any other address outside an Organization.
              { path: "*", element: <NotFoundPage />, handle: NOT_FOUND },
            ],
          },
        ],
      },
      {
        path: "/o/:org",
        element: <Shell />,
        children: [
          {
            element: <Lazy />,
            errorElement: <PageError />,
            children: [
              { index: true, element: <Navigate to="projects" replace /> },
              { path: "projects", element: <ProjectsPage /> },
              {
                path: "p/:project",
                element: <ProjectLayout />,
                children: [
                  { index: true, element: <ProjectValues /> },
                  { path: "contract", element: <ContractPage /> },
                  { path: "integrations", element: <ProjectIntegrations /> },
                  { path: "activity", element: <ProjectActivity /> },
                  { path: "moves/:move", element: <MovePage /> },
                ],
              },
              {
                path: "p/:project/e/:env",
                element: <EnvironmentLayout />,
                children: [
                  { index: true, element: <EditorPage /> },
                  { path: "integrations", element: <IntegrationsPage /> },
                  { path: "activity", element: <EnvironmentActivity /> },
                ],
              },
              { path: "access", element: <AccessPage /> },
              { path: "connections", element: <ConnectionsPage /> },
              { path: "connections/github-app", element: <GitHubAppCallbackPage /> },
              { path: "audit", element: <AuditPage /> },
              { path: "security", element: <OrgSecurityPage /> },
              { path: "settings", element: <SettingsPage /> },
              // Any other address in an Organization.
              { path: "*", element: <NotFoundPage />, handle: NOT_FOUND },
            ],
          },
        ],
      },
    ],
  },
];

// Made with the first render: the router reads the window's address.
let router: ReturnType<typeof createBrowserRouter> | undefined;
const appRouter = () => (router ??= createBrowserRouter(routes));

export function App() {
  useEffect(() => showPreferredTheme(), []);
  return (
    <QueryClientProvider client={queryClient}>
      <ToastProvider>
        <DialogProvider>
          <SessionProvider>
            <ApprovalDialogProvider>
              <AuthGate>
                <TailnetConnectionProvider>
                  <ConvexWithSession>
                    <RouterProvider router={appRouter()} />
                  </ConvexWithSession>
                </TailnetConnectionProvider>
              </AuthGate>
            </ApprovalDialogProvider>
          </SessionProvider>
        </DialogProvider>
      </ToastProvider>
    </QueryClientProvider>
  );
}
