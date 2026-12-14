import { createBrowserRouter } from "react-router"

import { AppLayout } from "@/components/app-layout"
import { RequireAuth, RequireGuest } from "@/components/guards"
import { AboutPage } from "@/pages/about"
import { AccountPage } from "@/pages/account"
import { AssignmentDetailPage } from "@/pages/assignment-detail"
import { AssignmentNewPage } from "@/pages/assignment-new"
import { CertificateDetailPage } from "@/pages/certificate-detail"
import { CertificateImportPage } from "@/pages/certificate-import"
import { CertificateNewPage } from "@/pages/certificate-new"
import { CertificatesPage } from "@/pages/certificates"
import { EventsPage } from "@/pages/events"
import { HelpPage } from "@/pages/help"
import { InstanceDetailPage } from "@/pages/instance-detail"
import { InstanceNewPage } from "@/pages/instance-new"
import { InstancesPage } from "@/pages/instances"
import { LoginPage } from "@/pages/login"
import { ModulesPage } from "@/pages/modules"
import { NotFoundPage } from "@/pages/not-found"
import { OverviewPage } from "@/pages/overview"
import { SettingsPage } from "@/pages/settings"
import { UsersPage } from "@/pages/users"
import { BackupsPage } from "@/pages/backups"

export const router = createBrowserRouter([
  {
    element: <RequireGuest />,
    children: [{ path: "/login", element: <LoginPage /> }],
  },
  {
    element: <RequireAuth />,
    children: [
      {
        element: <AppLayout />,
        children: [
          { path: "/", element: <OverviewPage /> },
          { path: "/zertifikate", element: <CertificatesPage /> },
          { path: "/zertifikate/neu", element: <CertificateNewPage /> },
          { path: "/zertifikate/importieren", element: <CertificateImportPage /> },
          { path: "/zertifikate/:id", element: <CertificateDetailPage /> },
          { path: "/zuweisungen/neu", element: <AssignmentNewPage /> },
          { path: "/zuweisungen/:id", element: <AssignmentDetailPage /> },
          { path: "/ziele", element: <InstancesPage kind="target" key="target" /> },
          { path: "/ziele/neu", element: <InstanceNewPage kind="target" key="target" /> },
          { path: "/ziele/:id", element: <InstanceDetailPage kind="target" key="target" /> },
          { path: "/dns", element: <InstancesPage kind="dns" key="dns" /> },
          { path: "/dns/neu", element: <InstanceNewPage kind="dns" key="dns" /> },
          { path: "/dns/:id", element: <InstanceDetailPage kind="dns" key="dns" /> },
          { path: "/protokoll", element: <EventsPage /> },
          { path: "/einstellungen", element: <SettingsPage /> },
          { path: "/benutzer", element: <UsersPage /> },
          { path: "/sicherung", element: <BackupsPage /> },
          { path: "/module", element: <ModulesPage /> },
          { path: "/hilfe/*", element: <HelpPage /> },
          { path: "/hilfe", element: <HelpPage /> },
          { path: "/konto", element: <AccountPage /> },
          { path: "/ueber", element: <AboutPage /> },
          { path: "*", element: <NotFoundPage /> },
        ],
      },
    ],
  },
])
