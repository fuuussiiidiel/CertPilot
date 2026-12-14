import { CircleCheck, CircleDashed, CircleX, FileBadge, Plus, Send, TriangleAlert } from "lucide-react"
import type { ReactNode } from "react"
import { Link } from "react-router"

import { useOverview } from "@/components/app-layout"
import { PageHeader } from "@/components/page-header"
import { Notice } from "@/components/result-box"
import { CertificateState, StagingPill } from "@/components/status"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { formatDate } from "@/lib/format"
import { cn } from "@/lib/utils"

function Tile({ label, value, icon, tone }: { label: string; value: ReactNode; icon: ReactNode; tone?: string }) {
  return (
    <Card className="gap-2 py-4">
      <CardContent className="flex items-center justify-between px-4">
        <div>
          <div className="text-xs text-muted-foreground">{label}</div>
          <div className={cn("text-2xl font-semibold tabular-nums", tone)}>{value}</div>
        </div>
        <div className="text-muted-foreground [&>svg]:size-5">{icon}</div>
      </CardContent>
    </Card>
  )
}

export function OverviewPage() {
  const { data, isPending } = useOverview()
  const certs = data?.certificates ?? []
  const soon = certs.filter((c) => c.current && (c.current.days_left ?? 99) <= 30).length
  const errors = certs.filter((c) => c.last_error).length
  const stepsOpen = data?.steps.some((s) => !s.done)

  return (
    <>
      <PageHeader
        title="Übersicht"
        description="Alle Zertifikate, ihre Verteilung und der Zustand von CertPilot."
        actions={
          <Button asChild>
            <Link to="/zertifikate/neu">
              <Plus /> Zertifikat anlegen
            </Link>
          </Button>
        }
      />

      <div className="grid gap-6">
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
          <Tile label="Zertifikate" value={isPending ? "…" : certs.length} icon={<FileBadge />} />
          <Tile
            label="Ablauf in ≤ 30 Tagen"
            value={isPending ? "…" : soon}
            icon={<TriangleAlert />}
            tone={soon ? "text-amber-700 dark:text-warning" : undefined}
          />
          <Tile label="Mit Fehler" value={isPending ? "…" : errors} icon={<CircleX />} tone={errors ? "text-destructive" : undefined} />
          <Tile
            label="Zuweisungen mit Fehler"
            value={isPending ? "…" : `${data?.assignments.failed ?? 0} / ${data?.assignments.total ?? 0}`}
            icon={<Send />}
            tone={data?.assignments.failed ? "text-destructive" : undefined}
          />
        </div>

        {data?.acme_server === "staging" && (
          <Notice tone="warn">
            Let&apos;s Encrypt läuft in der <strong>Testumgebung</strong>: Browser vertrauen diesen Zertifikaten nicht.
            Wenn ein Test geklappt hat, unter <Link to="/einstellungen" className="underline">Einstellungen</Link> auf
            „Produktion“ umstellen.
          </Notice>
        )}

        {stepsOpen && (
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Erste Schritte</CardTitle>
              <CardDescription>Was noch einzurichten ist.</CardDescription>
            </CardHeader>
            <CardContent>
              <ol className="grid gap-3">
                {data!.steps.map((s, i) => (
                  <li key={i} className="flex items-start gap-3">
                    {s.done ? (
                      <CircleCheck className="mt-0.5 size-5 shrink-0 text-success" />
                    ) : (
                      <CircleDashed className="mt-0.5 size-5 shrink-0 text-muted-foreground" />
                    )}
                    <div>
                      <Link to={s.href} className={cn("font-medium hover:underline", s.done && "text-muted-foreground line-through")}>
                        {s.title}
                      </Link>
                      {!s.done && <p className="text-sm text-muted-foreground">{s.text}</p>}
                    </div>
                  </li>
                ))}
              </ol>
            </CardContent>
          </Card>
        )}

        <Card className="gap-0 py-0">
          <CardHeader className="border-b py-4">
            <CardTitle className="text-base">Zertifikate</CardTitle>
            <CardDescription>Dringendste zuerst.</CardDescription>
          </CardHeader>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="pl-4">Name</TableHead>
                <TableHead className="hidden md:table-cell">Domains</TableHead>
                <TableHead>Gültig bis</TableHead>
                <TableHead>Zustand</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {isPending && (
                <TableRow>
                  <TableCell colSpan={4} className="pl-4">
                    <Skeleton className="h-8 w-full" />
                  </TableCell>
                </TableRow>
              )}
              {data && certs.length === 0 && (
                <TableRow>
                  <TableCell colSpan={4} className="py-6 text-center text-muted-foreground">
                    Noch keine Zertifikate.
                  </TableCell>
                </TableRow>
              )}
              {certs.map((c) => (
                <TableRow key={c.id}>
                  <TableCell className="pl-4">
                    <Link to={`/zertifikate/${c.id}`} className="font-medium hover:underline">
                      {c.name}
                    </Link>{" "}
                    <StagingPill origin={c.current?.origin} />
                  </TableCell>
                  <TableCell className="hidden max-w-xs truncate text-sm text-muted-foreground md:table-cell">
                    {c.domains.join(", ")}
                  </TableCell>
                  <TableCell className="text-sm tabular-nums">{formatDate(c.current?.not_after)}</TableCell>
                  <TableCell>
                    <CertificateState cert={c} />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Systemstatus</CardTitle>
            <CardDescription>
              {data?.all_ok === false ? "Mindestens eine Prüfung ist fehlgeschlagen." : "Alle Prüfungen erfolgreich."}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <ul className="grid gap-2 sm:grid-cols-2">
              {data?.checks.map((c) => (
                <li key={c.name} className="flex items-start gap-2 text-sm">
                  {c.ok ? (
                    <CircleCheck className="mt-0.5 size-4 shrink-0 text-success" />
                  ) : (
                    <CircleX className="mt-0.5 size-4 shrink-0 text-destructive" />
                  )}
                  <div className="min-w-0">
                    <div className="font-medium">{c.name}</div>
                    <div className="break-words text-muted-foreground">{c.detail}</div>
                  </div>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      </div>
    </>
  )
}
