import {
  createRootRoute,
  createRoute,
  createRouter,
  Navigate,
  Outlet,
} from "@tanstack/react-router";
import { Layout } from "./components/Layout";
import { SetupPage } from "./pages/SetupPage";
import { LoginPage } from "./pages/LoginPage";
import { MachinesPage } from "./pages/MachinesPage";
import { KeysPage } from "./pages/KeysPage";
import { MembersPage } from "./pages/MembersPage";
import { SecurityPage } from "./pages/SecurityPage";
import { AdminOidcPage } from "./pages/AdminOidcPage";
import { AdminOrgsPage } from "./pages/AdminOrgsPage";

const rootRoute = createRootRoute({
  component: () => <Outlet />,
  notFoundComponent: () => <Navigate to="/" replace />,
});

const setupRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/setup",
  component: SetupPage,
});

const loginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/login",
  component: LoginPage,
});

const appLayoutRoute = createRoute({
  getParentRoute: () => rootRoute,
  id: "app",
  component: Layout,
});

const machinesIndexRoute = createRoute({
  getParentRoute: () => appLayoutRoute,
  path: "/",
  component: MachinesPage,
});

const machinesRoute = createRoute({
  getParentRoute: () => appLayoutRoute,
  path: "/machines",
  component: MachinesPage,
});

const keysRoute = createRoute({
  getParentRoute: () => appLayoutRoute,
  path: "/keys",
  component: KeysPage,
});

const membersRoute = createRoute({
  getParentRoute: () => appLayoutRoute,
  path: "/members",
  component: MembersPage,
});

const securityRoute = createRoute({
  getParentRoute: () => appLayoutRoute,
  path: "/settings/security",
  component: SecurityPage,
});

const adminOidcRoute = createRoute({
  getParentRoute: () => appLayoutRoute,
  path: "/admin/oidc",
  component: AdminOidcPage,
});

const adminOrgsRoute = createRoute({
  getParentRoute: () => appLayoutRoute,
  path: "/admin/orgs",
  component: AdminOrgsPage,
});

const routeTree = rootRoute.addChildren([
  setupRoute,
  loginRoute,
  appLayoutRoute.addChildren([
    machinesIndexRoute,
    machinesRoute,
    keysRoute,
    membersRoute,
    securityRoute,
    adminOidcRoute,
    adminOrgsRoute,
  ]),
]);

export const router = createRouter({
  routeTree,
  defaultPreload: "intent",
});

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}
