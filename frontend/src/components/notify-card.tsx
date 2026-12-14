import { useMutation, useQueryClient } from "@tanstack/react-query"
import { Loader2 } from "lucide-react"
import { useState } from "react"
import { Link } from "react-router"
import { toast } from "sonner"

import { FormError } from "@/components/form-error"
import { FormField } from "@/components/form-field"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { useCanEdit } from "@/hooks/use-auth"
import { api, ApiError } from "@/lib/api"
import type { CertificateDetail, CertificateNotify, NotifyChoice } from "@/lib/types"

const EVENTS: { key: "failure" | "success" | "expiry"; label: string; hint: string }[] = [
  { key: "failure", label: "Bei Fehlern", hint: "Erneuerung oder Verteilung im Hintergrund fehlgeschlagen, dazu die Entwarnung." },
  { key: "success", label: "Bei Erfolg", hint: "Jede erfolgreiche Erneuerung und Verteilung im Hintergrund." },
  { key: "expiry", label: "Vor Ablauf warnen", hint: "Zu den Schwellen aus den Einstellungen (z. B. 14, 7, 1 Tage)." },
]

/** E-Mail-Benachrichtigung für ein Zertifikat: übernimmt die Einstellungen oder übersteuert sie. */
export function NotifyCard({ cert }: { cert: CertificateDetail }) {
  const client = useQueryClient()
  const canEdit = useCanEdit()
  const defaults = cert.notify_defaults
  const [values, setValues] = useState<CertificateNotify>(cert.notify)
  const save = useMutation({
    mutationFn: () => api.put<CertificateDetail>(`/certificates/${cert.id}/notifications`, values),
    onSuccess: (data) => {
      client.setQueryData(["certificate", String(cert.id)], data)
      client.invalidateQueries({ queryKey: ["certificate", String(cert.id)] })
      toast.success("Benachrichtigung gespeichert.")
    },
  })
  const fieldErrors = save.error instanceof ApiError ? save.error.fields : {}

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">E-Mail-Benachrichtigung</CardTitle>
        <CardDescription>
          Standard: wie unter <Link to="/einstellungen" className="underline">Einstellungen</Link>. Hier lässt sich jedes
          Ereignis für dieses Zertifikat ein- oder ausschalten.
          {!defaults.enabled && " Die E-Mail-Benachrichtigung ist in den Einstellungen noch ausgeschaltet."}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            save.mutate()
          }}
          className="grid gap-4"
        >
          {EVENTS.map((event) => (
            <div key={event.key} className="grid gap-1.5">
              <Label htmlFor={`notify-${event.key}`}>{event.label}</Label>
              <Select
                value={values[event.key]}
                onValueChange={(v) => setValues({ ...values, [event.key]: v as NotifyChoice })}
                disabled={!canEdit}
              >
                <SelectTrigger id={`notify-${event.key}`} className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="default">Standard ({defaults[event.key] ? "ein" : "aus"})</SelectItem>
                  <SelectItem value="on">Ein</SelectItem>
                  <SelectItem value="off">Aus</SelectItem>
                </SelectContent>
              </Select>
              <p className="text-xs text-muted-foreground">{event.hint}</p>
            </div>
          ))}
          <div className="grid gap-1">
            <FormField
              id="notify-recipients"
              label="Eigene Empfänger"
              placeholder={defaults.recipients || "admin@example.org"}
              value={values.recipients}
              disabled={!canEdit}
              onChange={(e) => setValues({ ...values, recipients: e.target.value })}
              hint="Kommagetrennt. Leer: die Empfänger aus den Einstellungen. Eingetragen: nur diese Adressen."
            />
            {fieldErrors.recipients && <p className="text-xs text-destructive">{fieldErrors.recipients}</p>}
          </div>
          <FormError error={save.error} />
          {canEdit && (
            <div>
              <Button type="submit" disabled={save.isPending}>
                {save.isPending && <Loader2 className="animate-spin" />} Speichern
              </Button>
            </div>
          )}
        </form>
      </CardContent>
    </Card>
  )
}
