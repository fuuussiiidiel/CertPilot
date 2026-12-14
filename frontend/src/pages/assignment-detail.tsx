import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { FlaskConical, Loader2, Send, ShieldCheck } from "lucide-react"
import { Link, useNavigate, useParams } from "react-router"
import { toast } from "sonner"

import { AssignmentSettings, type AssignmentValues } from "@/components/assignment-settings"
import { DeployHistory } from "@/components/deploy-history"
import { DeleteDialog, removedToast } from "@/components/delete-dialog"
import { DocLink } from "@/components/doc-link"
import { FormError } from "@/components/form-error"
import { PageHeader } from "@/components/page-header"
import { Notice } from "@/components/result-box"
import { AssignmentState } from "@/components/status"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { api } from "@/lib/api"
import { formatDateTime } from "@/lib/format"
import type { AssignmentDetail, RemovalReport } from "@/lib/types"

export function AssignmentDetailPage() {
  const { id } = useParams()
  const navigate = useNavigate()
  const client = useQueryClient()
  const query = useQuery({
    queryKey: ["assignment", id],
    queryFn: () => api.get<AssignmentDetail>(`/assignments/${id}`),
    refetchInterval: (q) => (q.state.data?.running ? 2000 : false),
  })
  const update = (data: AssignmentDetail) => {
    client.setQueryData(["assignment", id], data)
    client.invalidateQueries({ queryKey: ["certificate", String(data.certificate_id)] })
    client.invalidateQueries({ queryKey: ["overview"] })
  }
  const start = useMutation({
    mutationFn: (kind: "dry-run" | "deploy") => api.post<AssignmentDetail>(`/assignments/${id}/${kind}`),
    onSuccess: (data, kind) => {
      update(data)
      toast.success(kind === "deploy" ? "Verteilung gestartet." : "Trockenlauf gestartet.")
    },
    onError: (e) => toast.error(e.message),
  })
  const check = useMutation({
    mutationFn: () => api.post<AssignmentDetail>(`/assignments/${id}/check`),
    onSuccess: (data) => {
      update(data)
      if (data.running) toast.success("Prüfung gestartet.")
      else if (data.check_ok) toast.success("Prüfung in Ordnung.")
      else toast.error("Prüfung fehlgeschlagen.")
    },
    onError: (e) => toast.error(e.message),
  })
  const save = useMutation({
    mutationFn: (values: AssignmentValues) => api.put<AssignmentDetail>(`/assignments/${id}`, values),
    onSuccess: (data) => {
      update(data)
      toast.success("Gespeichert.")
    },
  })
  const remove = useMutation({
    mutationFn: (removeFiles: boolean) =>
      api.delete<RemovalReport>(`/assignments/${id}${removeFiles ? "?remove_files=true" : ""}`),
    onSuccess: (report) => {
      const certId = query.data?.certificate_id
      client.invalidateQueries({ queryKey: ["overview"] })
      removedToast("Zuweisung gelöscht.", report)
      navigate(certId ? `/zertifikate/${certId}` : "/zertifikate")
    },
  })

  if (query.isPending) return <Skeleton className="h-64 w-full" />
  if (query.error) return <FormError error={query.error} />
  const a = query.data
  const busy = a.running || start.isPending || check.isPending

  return (
    <>
      <PageHeader
        title={`${a.certificate_name} → ${a.display_name}`}
        description={a.module.name}
        actions={
          <>
            <DocLink path={a.module.docs} />
            <DeleteDialog
              title="Zuweisung löschen?"
              description={`„${a.certificate_name}“ wird nicht mehr an „${a.display_name}“ verteilt.`}
              cleanupCount={a.module.supports_cleanup ? 1 : 0}
              pending={remove.isPending}
              error={remove.error}
              onConfirm={(removeFiles) => remove.mutate(removeFiles)}
            />
          </>
        }
      />

      <div className="grid gap-6">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Stand</CardTitle>
            <CardDescription>
              Zertifikat <Link to={`/zertifikate/${a.certificate_id}`} className="underline">{a.certificate_name}</Link>{" "}
              · Ziel <Link to={`/ziele/${a.target_id}`} className="underline">{a.target_name}</Link>
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-4">
            <div className="flex flex-wrap items-center gap-3 text-sm">
              <AssignmentState a={a} />
              <span className="text-muted-foreground">zuletzt: {formatDateTime(a.last_attempt_at)}</span>
            </div>
            {a.last_message && <p className="text-sm">{a.last_message}</p>}
            {a.running && <Notice>Läuft gerade – die Seite aktualisiert sich von selbst.</Notice>}
            {!a.has_version && (
              <Notice tone="warn">Das Zertifikat hat noch keine Version – erst ausstellen oder importieren.</Notice>
            )}
            <div className="flex flex-wrap gap-2">
              {a.module.supports_dry_run && (
                <Button variant="outline" disabled={busy || !a.has_version} onClick={() => start.mutate("dry-run")}>
                  <FlaskConical /> Trockenlauf
                </Button>
              )}
              <Button
                variant="outline"
                disabled={busy || a.deployed_version_id === null}
                onClick={() => check.mutate()}
              >
                <ShieldCheck /> Jetzt prüfen
              </Button>
              <Button disabled={busy || !a.has_version} onClick={() => start.mutate("deploy")}>
                {busy ? <Loader2 className="animate-spin" /> : <Send />} Jetzt verteilen
              </Button>
            </div>
            {a.check_at && (
              <div className="grid gap-1 rounded-md border p-3 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">Letzte Prüfung</span>
                  <span className="text-muted-foreground">{formatDateTime(a.check_at)}</span>
                  <span className={a.check_ok ? "text-success" : "text-destructive"}>
                    {a.check_ok ? "in Ordnung" : "fehlgeschlagen"}
                  </span>
                </div>
                {a.check_message && <p>{a.check_message}</p>}
                {a.check_steps.length > 0 && (
                  <ul className="list-inside list-disc text-xs text-muted-foreground">
                    {a.check_steps.map((s, i) => (
                      <li key={i} className="break-all">{s}</li>
                    ))}
                  </ul>
                )}
              </div>
            )}
            <p className="text-xs text-muted-foreground">
              Jetzt prüfen: schaut nach, ob das Ziel noch die verteilte Version ausliefert, ohne etwas zu
              verändern. Das passiert auch regelmäßig im Hintergrund (Einstellungen).{" "}
              Trockenlauf: prüft, ob die Verteilung klappen würde, ohne etwas zu verändern.
              {a.module.supports_rollback && " Schlägt eine Verteilung fehl, stellt CertPilot den vorherigen Stand wieder her."}
            </p>
          </CardContent>
        </Card>

        <div className="grid gap-6 lg:grid-cols-5">
          <Card className="lg:col-span-2">
            <CardHeader>
              <CardTitle className="text-base">Einstellungen</CardTitle>
              <CardDescription>Änderungen führen bei der nächsten Gelegenheit zu einer neuen Verteilung.</CardDescription>
            </CardHeader>
            <CardContent>
              <AssignmentSettings
                key={a.id}
                fields={a.fields}
                label={a.label}
                autoDeploy={a.auto_deploy}
                submitLabel="Speichern"
                pending={save.isPending}
                error={save.error}
                onSubmit={(v) => save.mutate(v)}
              />
            </CardContent>
          </Card>
          <Card className="gap-0 py-0 lg:col-span-3">
            <CardHeader className="border-b py-4">
              <CardTitle className="text-base">Verlauf</CardTitle>
              <CardDescription>Die letzten 30 Verteilungen und Trockenläufe.</CardDescription>
            </CardHeader>
            <DeployHistory history={a.history} />
          </Card>
        </div>
      </div>
    </>
  )
}
