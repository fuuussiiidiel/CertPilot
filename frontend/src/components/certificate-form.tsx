import { useQuery } from "@tanstack/react-query"
import { Loader2 } from "lucide-react"
import { type FormEvent, useState } from "react"
import { Link } from "react-router"

import { FormError } from "@/components/form-error"
import { textareaClass } from "@/components/module-fields"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Switch } from "@/components/ui/switch"
import { api } from "@/lib/api"
import type { CertificateDetail, CertificateOptions } from "@/lib/types"

export interface AcmeValues {
  name: string
  domains: string
  key_type: string
  dns_instance_id: number | null
  auto_renew: boolean
  issue_now: boolean
}

export function useCertificateOptions() {
  return useQuery({ queryKey: ["certificate-options"], queryFn: () => api.get<CertificateOptions>("/certificates/options") })
}

/** Formular für Let's-Encrypt-Zertifikate (anlegen und bearbeiten). Bei Importen nur der Name. */
export function CertificateForm({
  cert,
  submitLabel,
  pending,
  error,
  onSubmit,
}: {
  cert?: CertificateDetail
  submitLabel: string
  pending: boolean
  error: unknown
  onSubmit: (values: AcmeValues) => void
}) {
  const options = useCertificateOptions()
  const [values, setValues] = useState<AcmeValues>({
    name: cert?.name ?? "",
    domains: cert?.domains.join("\n") ?? "",
    key_type: cert?.key_type || "ec256",
    dns_instance_id: cert?.dns_instance_id ?? null,
    auto_renew: cert?.auto_renew ?? true,
    issue_now: true,
  })
  const set = <K extends keyof AcmeValues>(key: K, value: AcmeValues[K]) => setValues((v) => ({ ...v, [key]: value }))
  const imported = cert?.source === "import"
  const dnsInstances = options.data?.dns_instances ?? []

  function submit(event: FormEvent) {
    event.preventDefault()
    onSubmit(values)
  }

  return (
    <form onSubmit={submit} className="grid gap-5">
      <div className="grid gap-2">
        <Label htmlFor="c-name">
          Name <span className="text-destructive">*</span>
        </Label>
        <Input id="c-name" required value={values.name} onChange={(e) => set("name", e.target.value)}
          placeholder="z. B. Wildcard example.org" />
        <p className="text-xs text-muted-foreground">Frei wählbar, nur zur Anzeige. Daraus entsteht auch der Ordner unter certs/.</p>
      </div>

      {!imported && (
        <>
          <div className="grid gap-2">
            <Label htmlFor="c-domains">
              Domains <span className="text-destructive">*</span>
            </Label>
            <textarea id="c-domains" required className={textareaClass} value={values.domains}
              placeholder={"*.example.org\nexample.org"} onChange={(e) => set("domains", e.target.value)} />
            <p className="text-xs text-muted-foreground">
              Eine Domain je Zeile. Wildcards wie *.example.org decken nur eine Ebene ab; die Hauptdomain zusätzlich eintragen.
            </p>
          </div>

          <div className="grid gap-5 sm:grid-cols-2">
            <div className="grid gap-2">
              <Label htmlFor="c-dns">
                DNS-Zugang <span className="text-destructive">*</span>
              </Label>
              <Select value={values.dns_instance_id ? String(values.dns_instance_id) : ""}
                onValueChange={(v) => set("dns_instance_id", Number(v))}>
                <SelectTrigger id="c-dns" className="w-full">
                  <SelectValue placeholder="Bitte wählen …" />
                </SelectTrigger>
                <SelectContent>
                  {dnsInstances.map((o) => (
                    <SelectItem key={o.value} value={String(o.value)}>
                      {o.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {options.data && dnsInstances.length === 0 ? (
                <p className="text-xs text-destructive">
                  Noch kein DNS-Zugang vorhanden – zuerst unter{" "}
                  <Link to="/dns/neu" className="underline">DNS-Zugänge</Link> anlegen.
                </p>
              ) : (
                <p className="text-xs text-muted-foreground">Damit weist CertPilot gegenüber Let&apos;s Encrypt nach, dass die Domains dir gehören.</p>
              )}
            </div>
            <div className="grid gap-2">
              <Label htmlFor="c-key">Schlüsseltyp</Label>
              <Select value={values.key_type} onValueChange={(v) => set("key_type", v)}>
                <SelectTrigger id="c-key" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {options.data?.key_types.map((o) => (
                    <SelectItem key={o.value} value={String(o.value)}>
                      {o.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>

          <div className="flex items-start gap-3">
            <Switch id="c-renew" checked={values.auto_renew} onCheckedChange={(v) => set("auto_renew", v)} className="mt-0.5" />
            <div className="grid gap-1">
              <Label htmlFor="c-renew">Automatisch erneuern</Label>
              <p className="text-xs text-muted-foreground">
                {options.data ? `${options.data.renew_days_before} Tage vor Ablauf (Einstellungen).` : ""}
              </p>
            </div>
          </div>

          {!cert && (
            <div className="flex items-start gap-3">
              <Switch id="c-now" checked={values.issue_now} onCheckedChange={(v) => set("issue_now", v)} className="mt-0.5" />
              <div className="grid gap-1">
                <Label htmlFor="c-now">Sofort ausstellen</Label>
                <p className="text-xs text-muted-foreground">
                  Läuft im Hintergrund und dauert meist ein bis drei Minuten.
                  {options.data?.acme_server === "staging" && " Let's Encrypt ist auf die Testumgebung eingestellt."}
                </p>
              </div>
            </div>
          )}
        </>
      )}

      <FormError error={error} />
      <div>
        <Button type="submit" disabled={pending}>
          {pending && <Loader2 className="animate-spin" />}
          {submitLabel}
        </Button>
      </div>
    </form>
  )
}
