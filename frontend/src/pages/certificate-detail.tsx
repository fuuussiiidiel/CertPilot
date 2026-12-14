import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Download, Loader2, Plus, RefreshCw } from "lucide-react"
import { type FormEvent, useState } from "react"
import { Link, useNavigate, useParams } from "react-router"
import { toast } from "sonner"

import { AssignmentsTable } from "@/components/assignments-table"
import { CertificateForm } from "@/components/certificate-form"
import { DeleteDialog, removedToast } from "@/components/delete-dialog"
import { FormError } from "@/components/form-error"
import { ImportFields } from "@/components/import-fields"
import { NotifyCard } from "@/components/notify-card"
import { PageHeader } from "@/components/page-header"
import { Notice } from "@/components/result-box"
import { DaysPill, Pill, StagingPill } from "@/components/status"
import { Button } from "@/components/ui/button"
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Skeleton } from "@/components/ui/skeleton"
import { Switch } from "@/components/ui/switch"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { useIsAdmin } from "@/hooks/use-auth"
import { api } from "@/lib/api"
import { formatDate, formatDateTime } from "@/lib/format"
import type { CertificateDetail, ModulesResponse, RemovalReport } from "@/lib/types"

const ORIGIN: Record<string, string> = {
  "acme-staging": "Let's Encrypt (Test)",
  "acme-production": "Let's Encrypt",
  import: "Import",
}

export function useCertificate(id: string | undefined) {
  return useQuery({
    queryKey: ["certificate", id],
    queryFn: () => api.get<CertificateDetail>(`/certificates/${id}`),
    refetchInterval: (q) =>
      q.state.data?.running || q.state.data?.assignments.some((a) => a.running) ? 3000 : false,
  })
}

export function CertificateDetailPage() {
  const { id } = useParams()
  const navigate = useNavigate()
  const client = useQueryClient()
  const cert = useCertificate(id)
  const refresh = (data?: CertificateDetail) => {
    if (data) client.setQueryData(["certificate", id], data)
    client.invalidateQueries({ queryKey: ["certificates"] })
    client.invalidateQueries({ queryKey: ["overview"] })
  }

  const issue = useMutation({
    mutationFn: () => api.post<CertificateDetail>(`/certificates/${id}/issue`),
    onSuccess: (data) => {
      refresh(data)
      toast.success("Ausstellung gestartet.")
    },
    onError: (e) => toast.error(e.message),
  })
  const save = useMutation({
    mutationFn: (values: object) => api.put<CertificateDetail>(`/certificates/${id}`, values),
    onSuccess: (data) => {
      refresh(data)
      toast.success("Gespeichert.")
    },
  })
  const remove = useMutation({
    mutationFn: (removeFiles: boolean) =>
      api.delete<RemovalReport>(`/certificates/${id}${removeFiles ? "?remove_files=true" : ""}`),
    onSuccess: (report) => {
      refresh()
      removedToast("Zertifikat gelöscht.", report)
      navigate("/zertifikate")
    },
  })

  if (cert.isPending) return <Skeleton className="h-64 w-full" />
  if (cert.error) return <FormError error={cert.error} />
  const c = cert.data
  const v = c.current

  return (
    <>
      <PageHeader
        title={c.name}
        description={c.source === "acme" ? `Let's Encrypt über ${c.dns_instance_name ?? "–"}` : "Importiertes Zertifikat"}
        actions={
          <>
            {c.source === "acme" && (
              <Button onClick={() => issue.mutate()} disabled={c.running || issue.isPending}>
                {c.running ? <Loader2 className="animate-spin" /> : <RefreshCw />}
                {v ? "Jetzt erneuern" : "Jetzt ausstellen"}
              </Button>
            )}
            <DeleteDialog
              title={`Zertifikat „${c.name}“ löschen?`}
              description={`Gelöscht werden alle Versionen${c.assignments.length === 1 ? " und die Zuweisung" : c.assignments.length ? ` und ${c.assignments.length} Zuweisungen` : ""}. Das lässt sich nicht rückgängig machen.`}
              cleanupCount={c.assignments.filter((a) => a.can_cleanup).length}
              pending={remove.isPending}
              error={remove.error}
              onConfirm={(removeFiles) => remove.mutate(removeFiles)}
            />
          </>
        }
      />

      <div className="grid gap-6">
        {c.running && (
          <Notice>
            Wird gerade ausgestellt. Das dauert meist ein bis drei Minuten (DNS-Prüfung); die Seite aktualisiert sich von
            selbst. Findet CertPilot den TXT-Eintrag nicht, bricht es je nach DNS-Anbieter nach höchstens 20 Minuten mit
            dem Grund ab. Fortschritt live auf dem Host:{" "}
            <code className="break-all">tail -f /home/certpilot/logs/lego/{c.folder}-*.log</code>
          </Notice>
        )}
        {!c.running && c.last_error && (
          <div className="rounded-md border border-destructive/30 bg-destructive/10 p-3 text-sm">
            <p className="font-medium text-destructive">
              Letzte Ausstellung fehlgeschlagen ({formatDateTime(c.last_attempt_at)})
            </p>
            <pre className="mt-2 max-h-64 overflow-auto rounded bg-background/60 p-2 font-mono text-xs whitespace-pre-wrap">
              {c.last_error}
            </pre>
            <Link to="/hilfe/zertifikate.md" className="mt-2 inline-block underline">
              Hilfe zur Fehlerbehebung
            </Link>
          </div>
        )}

        <div className="grid gap-6 lg:grid-cols-3">
          <Card className="lg:col-span-2">
            <CardHeader>
              <CardTitle className="text-base">Aktuelle Version</CardTitle>
              {c.source === "acme" && (
                <CardDescription>
                  {c.renewal_reason
                    ? `Fällig: ${c.renewal_reason}.`
                    : v
                      ? "Wird automatisch rechtzeitig vor Ablauf erneuert."
                      : ""}
                  {!c.auto_renew && " Automatische Erneuerung ist ausgeschaltet."}
                </CardDescription>
              )}
            </CardHeader>
            <CardContent>
              {v ? (
                <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
                  <dt className="text-muted-foreground">Domains</dt>
                  <dd className="break-words">{v.names.join(", ")}</dd>
                  <dt className="text-muted-foreground">Gültig</dt>
                  <dd className="flex flex-wrap items-center gap-2">
                    {formatDate(v.not_before)} bis {formatDateTime(v.not_after)} <DaysPill days={v.days_left} />
                  </dd>
                  <dt className="text-muted-foreground">Aussteller</dt>
                  <dd className="flex flex-wrap items-center gap-2">
                    {v.issuer} <StagingPill origin={v.origin} />
                    {v.origin === "acme-staging" && (
                      <span className="text-xs text-muted-foreground">Browser vertrauen ihm nicht</span>
                    )}
                  </dd>
                  <dt className="text-muted-foreground">SHA-256</dt>
                  <dd className="font-mono text-xs break-all">{v.fingerprint_sha256}</dd>
                  <dt className="text-muted-foreground">Seriennummer</dt>
                  <dd className="font-mono text-xs break-all">{v.serial}</dd>
                </dl>
              ) : (
                <p className="text-sm text-muted-foreground">Noch keine Version vorhanden.</p>
              )}
            </CardContent>
          </Card>
          {v && <DownloadCard certId={c.id} versionId={v.id} />}
        </div>

        <Card className="gap-0 py-0">
          <CardHeader className="border-b py-4">
            <CardTitle className="text-base">Zuweisungen</CardTitle>
            <CardDescription>
              Wohin dieses Zertifikat verteilt wird. Neue Versionen gehen automatisch an alle Zuweisungen mit „automatisch
              verteilen“.
            </CardDescription>
            <CardAction>
              <Button asChild size="sm">
                <Link to={`/zuweisungen/neu?zertifikat=${c.id}`}>
                  <Plus /> Zuweisung hinzufügen
                </Link>
              </Button>
            </CardAction>
          </CardHeader>
          <AssignmentsTable rows={c.assignments} show="target" />
        </Card>

        <div className="grid gap-6 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Einstellungen</CardTitle>
              {c.source === "acme" && (
                <CardDescription>Geänderte Domains oder ein anderer Schlüsseltyp führen zur Neuausstellung.</CardDescription>
              )}
            </CardHeader>
            <CardContent>
              <CertificateForm
                key={c.id}
                cert={c}
                submitLabel="Speichern"
                pending={save.isPending}
                error={save.error}
                onSubmit={(values) => save.mutate(values)}
              />
            </CardContent>
          </Card>
          <div className="grid content-start gap-6">
            {c.source === "import" && <ImportVersionCard certId={c.id} onDone={refresh} />}
            <NotifyCard key={c.id} cert={c} />
          </div>
        </div>

        <Card className="gap-0 py-0">
          <CardHeader className="border-b py-4">
            <CardTitle className="text-base">Versionen</CardTitle>
          </CardHeader>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="pl-4">Erstellt</TableHead>
                <TableHead>Herkunft</TableHead>
                <TableHead>Gültig bis</TableHead>
                <TableHead className="hidden md:table-cell">SHA-256</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {c.versions.length === 0 && (
                <TableRow>
                  <TableCell colSpan={4} className="py-6 text-center text-muted-foreground">
                    Noch keine Versionen.
                  </TableCell>
                </TableRow>
              )}
              {c.versions.map((ver, i) => (
                <TableRow key={ver.id}>
                  <TableCell className="pl-4 text-sm">
                    {formatDateTime(ver.created_at)} {i === 0 && <Pill tone="ok">aktuell</Pill>}
                  </TableCell>
                  <TableCell className="text-sm">{ORIGIN[ver.origin] ?? ver.origin}</TableCell>
                  <TableCell className="text-sm tabular-nums">{formatDate(ver.not_after)}</TableCell>
                  <TableCell className="hidden max-w-xs truncate font-mono text-xs md:table-cell" title={ver.fingerprint_sha256}>
                    {ver.fingerprint_sha256}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Card>
      </div>
    </>
  )
}

function DownloadCard({ certId, versionId }: { certId: number; versionId: number }) {
  const isAdmin = useIsAdmin()
  const modules = useQuery({ queryKey: ["modules"], queryFn: () => api.get<ModulesResponse>("/modules") })
  const [format, setFormat] = useState("pem_fullchain")
  const [password, setPassword] = useState("")
  const [legacy, setLegacy] = useState(false)
  const download = useMutation({
    mutationFn: () => api.download(`/certificates/${certId}/versions/${versionId}/download`, { format, password, legacy }),
  })
  const isPkcs12 = format === "pkcs12"

  function submit(event: FormEvent) {
    event.preventDefault()
    download.mutate()
  }
  // Private Schlüssel lädt nur ein Administrator herunter (der Server prüft das auch).
  if (!isAdmin) return null

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Herunterladen</CardTitle>
        <CardDescription>Enthält den privaten Schlüssel – sorgsam behandeln. Jeder Download wird protokolliert.</CardDescription>
      </CardHeader>
      <CardContent>
        <form onSubmit={submit} className="grid gap-4">
          <div className="grid gap-2">
            <Label htmlFor="d-format">Format</Label>
            <Select value={format} onValueChange={setFormat}>
              <SelectTrigger id="d-format" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {modules.data?.formats.map((f) => (
                  <SelectItem key={f.id} value={f.id}>
                    {f.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          {isPkcs12 && (
            <>
              <div className="grid gap-2">
                <Label htmlFor="d-pw">Passwort für die PFX-Datei</Label>
                <Input id="d-pw" type="password" autoComplete="new-password" value={password}
                  onChange={(e) => setPassword(e.target.value)} />
              </div>
              <div className="flex items-center gap-3">
                <Switch id="d-legacy" checked={legacy} onCheckedChange={setLegacy} />
                <Label htmlFor="d-legacy">Alte Verschlüsselung (3DES) für ältere Systeme</Label>
              </div>
            </>
          )}
          <FormError error={download.error} />
          <div>
            <Button type="submit" variant="outline" disabled={download.isPending}>
              {download.isPending ? <Loader2 className="animate-spin" /> : <Download />}
              Herunterladen
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  )
}

function ImportVersionCard({ certId, onDone }: { certId: number; onDone: (data: CertificateDetail) => void }) {
  const upload = useMutation({
    mutationFn: (form: FormData) => api.upload<CertificateDetail>(`/certificates/${certId}/import`, form),
    onSuccess: (data) => {
      onDone(data)
      toast.success("Neue Version importiert.")
    },
  })
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    upload.mutate(new FormData(form), { onSuccess: () => form.reset() })
  }
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Neue Version importieren</CardTitle>
        <CardDescription>Zum Beispiel nach einer Verlängerung beim Anbieter. Zuweisungen werden danach neu verteilt.</CardDescription>
      </CardHeader>
      <CardContent>
        <form onSubmit={submit} className="grid gap-4">
          <ImportFields />
          <FormError error={upload.error} />
          <div>
            <Button type="submit" disabled={upload.isPending}>
              {upload.isPending && <Loader2 className="animate-spin" />}
              Importieren
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  )
}
