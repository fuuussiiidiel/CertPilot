import { useQuery } from "@tanstack/react-query"
import { FileUp, Plus } from "lucide-react"
import { Link } from "react-router"

import { PageHeader } from "@/components/page-header"
import { CertificateState, StagingPill } from "@/components/status"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api } from "@/lib/api"
import { formatDate } from "@/lib/format"
import type { CertificateSummary } from "@/lib/types"

export function CertificatesPage() {
  const certs = useQuery({
    queryKey: ["certificates"],
    queryFn: () => api.get<CertificateSummary[]>("/certificates"),
    // Solange etwas ausgestellt wird, regelmäßig nachsehen.
    refetchInterval: (q) => (q.state.data?.some((c) => c.running) ? 3000 : false),
  })

  return (
    <>
      <PageHeader
        title="Zertifikate"
        description="Von Let's Encrypt (auch Wildcards) oder importiert. CertPilot erneuert und verteilt sie."
        actions={
          <>
            <Button asChild variant="outline">
              <Link to="/zertifikate/importieren">
                <FileUp /> Importieren
              </Link>
            </Button>
            <Button asChild>
              <Link to="/zertifikate/neu">
                <Plus /> Zertifikat anlegen
              </Link>
            </Button>
          </>
        }
      />
      <Card className="py-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="pl-4">Name</TableHead>
              <TableHead className="hidden md:table-cell">Domains</TableHead>
              <TableHead className="hidden lg:table-cell">Herkunft</TableHead>
              <TableHead>Gültig bis</TableHead>
              <TableHead>Zustand</TableHead>
              <TableHead className="hidden text-right sm:table-cell">Ziele</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {certs.isPending && (
              <TableRow>
                <TableCell colSpan={6} className="pl-4">
                  <Skeleton className="h-8 w-full" />
                </TableCell>
              </TableRow>
            )}
            {certs.data?.length === 0 && (
              <TableRow>
                <TableCell colSpan={6} className="py-10 text-center text-muted-foreground">
                  Noch keine Zertifikate. Lege eines an oder importiere ein vorhandenes.
                </TableCell>
              </TableRow>
            )}
            {certs.data?.map((c) => (
              <TableRow key={c.id}>
                <TableCell className="pl-4">
                  <Link to={`/zertifikate/${c.id}`} className="font-medium hover:underline">
                    {c.name}
                  </Link>{" "}
                  <StagingPill origin={c.current?.origin} />
                  {c.source === "acme" && !c.auto_renew && (
                    <div className="text-xs text-muted-foreground">automatische Erneuerung aus</div>
                  )}
                </TableCell>
                <TableCell className="hidden max-w-xs text-sm text-muted-foreground md:table-cell">
                  <div className="truncate" title={c.domains.join(", ")}>
                    {c.domains.join(", ")}
                  </div>
                </TableCell>
                <TableCell className="hidden text-sm lg:table-cell">
                  {c.source === "acme" ? `Let's Encrypt · ${c.dns_instance_name ?? "–"}` : "Import"}
                </TableCell>
                <TableCell className="text-sm tabular-nums">{formatDate(c.current?.not_after)}</TableCell>
                <TableCell>
                  <CertificateState cert={c} />
                </TableCell>
                <TableCell className="hidden pr-4 text-right tabular-nums sm:table-cell">{c.assignment_count}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Card>
    </>
  )
}
