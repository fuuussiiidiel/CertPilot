import { useQuery } from "@tanstack/react-query"
import { Globe, Plus, Server } from "lucide-react"
import { Link } from "react-router"

import { PageHeader } from "@/components/page-header"
import { Pill } from "@/components/status"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api } from "@/lib/api"
import { formatDateTime } from "@/lib/format"
import { KINDS } from "@/lib/kinds"
import type { InstanceSummary, ModuleKind } from "@/lib/types"

export function InstancesPage({ kind }: { kind: ModuleKind }) {
  const k = KINDS[kind]
  const rows = useQuery({ queryKey: [kind === "dns" ? "dns" : "targets"], queryFn: () => api.get<InstanceSummary[]>(k.api) })
  const Icon = kind === "dns" ? Globe : Server
  const cols = kind === "target" ? 4 : 3

  return (
    <>
      <PageHeader
        title={k.title}
        description={k.intro}
        actions={
          <Button asChild>
            <Link to={`${k.path}/neu`}>
              <Plus /> {k.add}
            </Link>
          </Button>
        }
      />
      <Card className="py-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="pl-4">Name</TableHead>
              <TableHead>Modul</TableHead>
              {kind === "target" && <TableHead className="text-right">Zuweisungen</TableHead>}
              <TableHead className="hidden pr-4 md:table-cell">Geändert</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.isPending && (
              <TableRow>
                <TableCell colSpan={cols} className="pl-4">
                  <Skeleton className="h-8 w-full" />
                </TableCell>
              </TableRow>
            )}
            {rows.data?.length === 0 && (
              <TableRow>
                <TableCell colSpan={cols} className="py-10 text-center text-muted-foreground">
                  {k.empty}
                </TableCell>
              </TableRow>
            )}
            {rows.data?.map((r) => (
              <TableRow key={r.id}>
                <TableCell className="pl-4">
                  <Link to={`${k.path}/${r.id}`} className="flex items-center gap-2 font-medium hover:underline">
                    <Icon className="size-4 shrink-0 text-muted-foreground" /> {r.name}
                  </Link>
                </TableCell>
                <TableCell className="text-sm">
                  {r.module_missing ? <Pill tone="error">Modul „{r.module_id}“ fehlt</Pill> : r.module_name}
                </TableCell>
                {kind === "target" && <TableCell className="text-right tabular-nums">{r.assignment_count}</TableCell>}
                <TableCell className="hidden pr-4 text-sm text-muted-foreground md:table-cell">
                  {formatDateTime(r.updated_at)}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Card>
    </>
  )
}
