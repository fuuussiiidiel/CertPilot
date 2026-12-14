import { Navigate, Outlet, useLocation } from "react-router"

import { FullPageSpinner } from "@/components/full-page-spinner"
import { useMe } from "@/hooks/use-auth"

/** Nur für angemeldete Benutzer; leitet sonst zur Anmeldung. */
export function RequireAuth() {
  const me = useMe()
  const location = useLocation()

  if (me.isPending) return <FullPageSpinner />
  if (!me.data) {
    const next = location.pathname !== "/" ? `?next=${encodeURIComponent(location.pathname)}` : ""
    return <Navigate to={`/login${next}`} replace />
  }
  // Pflicht zur Zwei-Faktor-Anmeldung: bis zur Einrichtung nur „Mein Konto“.
  if (me.data.two_factor_required && !me.data.two_factor && location.pathname !== "/konto")
    return <Navigate to="/konto" replace />
  return <Outlet />
}

/** Anmeldeseite: wer schon angemeldet ist, landet auf der Übersicht. */
export function RequireGuest() {
  const me = useMe()
  if (me.isPending) return <FullPageSpinner />
  if (me.data) return <Navigate to="/" replace />
  return <Outlet />
}
