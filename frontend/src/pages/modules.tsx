import { useQuery } from "@tanstack/react-query"
import { BookOpen, TriangleAlert } from "lucide-react"
import { Link } from "react-router"

import { PageHeader } from "@/components/page-header"
import { Pill } from "@/components/status"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api } from "@/lib/api"
import type { ModuleInfo, ModulesResponse } from "@/lib/types"

function ModuleTable({ title, rows }: { title: string; rows: ModuleInfo[] }) {
  return (
    <Card className="gap-0 py-0">
      <CardHeader className="border-b py-4">
        <CardTitle className="text-base">{title}</CardTitle>
      </CardHeader>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead className="pl-4">Modul</TableHead>
            <TableHead className="hidden md:table-cell">Beschreibung</TableHead>
            <TableHead>Version</TableHead>
            <TableHead className="pr-4 text-right">Anleitung</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((m) => (
            <TableRow key={m.id}>
              <TableCell className="pl-4">
                <div className="font-medium">{m.name}</div>
                <div className="font-mono text-xs text-muted-foreground">{m.id}</div>
                <div className="mt-1 flex flex-wrap gap-1">
                  {m.uses_ssh && <Pill tone="muted">SSH</Pill>}
                  {m.supports_dry_run && <Pill tone="muted">Trockenlauf</Pill>}
                  {m.supports_rollback && <Pill tone="muted">Rückgängig</Pill>}
                </div>
              </TableCell>
              <TableCell className="hidden max-w-md text-sm whitespace-normal text-muted-foreground md:table-cell">
                {m.description}
              </TableCell>
              <TableCell className="font-mono text-sm">{m.version}</TableCell>
              <TableCell className="pr-4 text-right">
                {m.docs && (
                  <Link to={`/hilfe/${m.docs}`} className="inline-flex items-center gap-1 text-sm underline-offset-2 hover:underline">
                    <BookOpen className="size-3.5" /> öffnen
                  </Link>
                )}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </Card>
  )
}

export function ModulesPage() {
  const query = useQuery({ queryKey: ["modules"], queryFn: () => api.get<ModulesResponse>("/modules") })
  return (
    <>
      <PageHeader
        title="Module"
        description="Alle verfügbaren Module und Zertifikatsformate. Ein neues Modul ist ein neuer Ordner – CertPilot findet ihn beim Start."
      />
      {query.isPending ? (
        <Skeleton className="h-64 w-full" />
      ) : (
        <div className="grid gap-6">
          {query.data!.errors.length > 0 && (
            <div className="rounded-md border border-destructive/30 bg-destructive/10 p-3 text-sm">
              <p className="flex items-center gap-2 font-medium text-destructive">
                <TriangleAlert className="size-4" /> Module mit Fehlern (werden nicht verwendet)
              </p>
              <ul className="mt-2 ml-6 list-disc">
                {query.data!.errors.map((e) => (
                  <li key={`${e.kind}/${e.folder}`}>
                    <span className="font-mono">{e.kind}/{e.folder}</span>: {e.message}
                  </li>
                ))}
              </ul>
            </div>
          )}
          <ModuleTable title="Zielmodule" rows={query.data!.target} />
          <ModuleTable title="DNS-Module" rows={query.data!.dns} />
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Zertifikatsformate</CardTitle>
              <CardDescription>Stehen allen Zielmodulen und dem Download zur Verfügung.</CardDescription>
            </CardHeader>
            <CardContent>
              <dl className="grid gap-3 sm:grid-cols-2">
                {query.data!.formats.map((f) => (
                  <div key={f.id}>
                    <dt className="font-medium">
                      {f.name} <span className="font-mono text-xs text-muted-foreground">{f.id}</span>
                    </dt>
                    <dd className="text-sm text-muted-foreground">{f.description}</dd>
                  </div>
                ))}
              </dl>
            </CardContent>
          </Card>
        </div>
      )}
    </>
  )
}
