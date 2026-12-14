import { useQuery } from "@tanstack/react-query"
import { BookOpen } from "lucide-react"
import { type MouseEvent, useEffect } from "react"
import { Link, Navigate, useLocation, useNavigate } from "react-router"

import { FormError } from "@/components/form-error"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { api } from "@/lib/api"
import type { DocPage } from "@/lib/types"

/**
 * Zeigt die Dokumentation aus docs/ an. Die Adresse bildet den Dateipfad ab
 * (/hilfe/dns/ovh.md = docs/dns/ovh.md), dadurch funktionieren relative Links
 * zwischen den Seiten ohne Umschreiben.
 */
export function HelpPage() {
  const location = useLocation()
  const navigate = useNavigate()
  const path = decodeURIComponent(location.pathname.replace(/^\/hilfe\/?/, ""))
  const query = useQuery({
    queryKey: ["docs", path],
    queryFn: () => api.get<DocPage>(`/docs/${path}`),
    enabled: path !== "",
  })

  // Mit Anker (z. B. /hilfe/installation.md#sicherung-und-wiederherstellung) an die Stelle springen.
  useEffect(() => {
    if (query.data && location.hash) {
      document.getElementById(decodeURIComponent(location.hash.slice(1)))?.scrollIntoView()
    }
  }, [query.data, location.hash])

  // Links innerhalb der Doku in der App öffnen, externe Links in einem neuen Fenster.
  function onClick(event: MouseEvent<HTMLDivElement>) {
    const link = (event.target as HTMLElement).closest("a")
    if (!link || event.ctrlKey || event.metaKey || event.shiftKey) return
    // Relativ zur angezeigten Datei auflösen, nicht zur Adresse im Browser.
    const base = new URL(`/hilfe/${path}`, window.location.origin)
    const url = new URL(link.getAttribute("href") ?? "", base)
    if (url.origin !== window.location.origin) {
      link.target = "_blank"
      link.rel = "noreferrer"
      return
    }
    event.preventDefault()
    if (url.pathname === location.pathname && url.hash) {
      document.getElementById(url.hash.slice(1))?.scrollIntoView()
      return
    }
    navigate(url.pathname + url.hash)
    window.scrollTo(0, 0)
  }

  // Ohne Dateinamen würden relative Links neben /hilfe statt darunter landen.
  if (path === "") return <Navigate to="/hilfe/README.md" replace />

  return (
    <div className="grid min-w-0 grid-cols-1 gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <Button asChild variant="outline" size="sm">
          <Link to="/hilfe/README.md">
            <BookOpen /> Inhaltsverzeichnis
          </Link>
        </Button>
        <span className="font-mono text-xs text-muted-foreground">docs/{query.data?.path ?? path}</span>
      </div>
      <Card className="min-w-0">
        <CardContent className="min-w-0">
          {query.isPending && <Skeleton className="h-64 w-full" />}
          <FormError error={query.error} />
          {query.data && (
            // HTML stammt aus der eigenen Doku, serverseitig aus Markdown ohne eingebettetes HTML erzeugt.
            <div className="doc" onClick={onClick} dangerouslySetInnerHTML={{ __html: query.data.html }} />
          )}
        </CardContent>
      </Card>
    </div>
  )
}
