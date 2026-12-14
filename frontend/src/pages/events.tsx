import { useQuery } from "@tanstack/react-query"

import { PageHeader } from "@/components/page-header"
import { Pill } from "@/components/status"
import { Card } from "@/components/ui/card"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Skeleton } from "@/components/ui/skeleton"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api } from "@/lib/api"
import { formatDateTime } from "@/lib/format"
import type { EventEntry } from "@/lib/types"
import { useSearchParams } from "react-router"

const CATEGORIES: Record<string, string> = {
  zertifikat: "Zertifikate",
  verteilung: "Verteilungen",
  pruefung: "Prüfungen",
  zuweisung: "Zuweisungen",
  target: "Ziele",
  dns: "DNS-Zugänge",
  einstellungen: "Einstellungen",
  anmeldung: "Anmeldungen",
  konto: "Konto",
  mail: "E-Mail",
  sicherung: "Sicherungen",
}
const ALL = "alle"

export function EventsPage() {
  const [params, setParams] = useSearchParams()
  const category = params.get("bereich") ?? ALL
  const query = useQuery({
    queryKey: ["events", category],
    queryFn: () =>
      api.get<{ limit: number; events: EventEntry[] }>(
        category === ALL ? "/events" : `/events?category=${encodeURIComponent(category)}`,
      ),
    refetchInterval: 30_000,
  })

  return (
    <>
      <PageHeader
        title="Protokoll"
        description={`Die letzten ${query.data?.limit ?? 200} Ereignisse, neueste zuerst: jede Ausstellung, Verteilung, Änderung und Anmeldung.`}
        actions={
          <Select value={category} onValueChange={(v) => setParams(v === ALL ? {} : { bereich: v })}>
            <SelectTrigger className="w-48" aria-label="Bereich">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={ALL}>Alle Bereiche</SelectItem>
              {Object.entries(CATEGORIES).map(([value, label]) => (
                <SelectItem key={value} value={value}>
                  {label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        }
      />
      <Card className="py-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="pl-4">Zeit</TableHead>
              <TableHead>Bereich</TableHead>
              <TableHead>Ergebnis</TableHead>
              <TableHead>Meldung</TableHead>
              <TableHead className="hidden pr-4 md:table-cell">Benutzer</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {query.isPending && (
              <TableRow>
                <TableCell colSpan={5} className="pl-4">
                  <Skeleton className="h-8 w-full" />
                </TableCell>
              </TableRow>
            )}
            {query.data?.events.length === 0 && (
              <TableRow>
                <TableCell colSpan={5} className="py-10 text-center text-muted-foreground">
                  Keine Ereignisse.
                </TableCell>
              </TableRow>
            )}
            {query.data?.events.map((e) => (
              <TableRow key={e.id}>
                <TableCell className="pl-4 text-sm whitespace-nowrap tabular-nums">{formatDateTime(e.created_at)}</TableCell>
                <TableCell className="text-sm">
                  {CATEGORIES[e.category] ?? e.category}
                  <div className="text-xs text-muted-foreground">{e.action}</div>
                </TableCell>
                <TableCell>{e.success ? <Pill tone="ok">OK</Pill> : <Pill tone="error">Fehler</Pill>}</TableCell>
                <TableCell className="max-w-xl text-sm whitespace-normal break-words">{e.message}</TableCell>
                <TableCell className="hidden pr-4 text-sm text-muted-foreground md:table-cell">{e.username ?? "–"}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Card>
    </>
  )
}
