import { Loader2 } from "lucide-react"
import { type FormEvent, useState } from "react"

import { FormError } from "@/components/form-error"
import { type FieldValues, initialValues, ModuleFields } from "@/components/module-fields"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Switch } from "@/components/ui/switch"
import { ApiError } from "@/lib/api"
import type { FieldSpec } from "@/lib/types"

export interface AssignmentValues {
  label: string
  auto_deploy: boolean
  values: FieldValues
}

/** Einstellungen einer Zuweisung: Bezeichnung, automatisch verteilen und die Felder des Zielmoduls. */
export function AssignmentSettings({
  fields,
  label = "",
  autoDeploy = true,
  submitLabel,
  pending,
  error,
  onSubmit,
}: {
  fields: FieldSpec[]
  label?: string
  autoDeploy?: boolean
  submitLabel: string
  pending: boolean
  error: unknown
  onSubmit: (values: AssignmentValues) => void
}) {
  const [name, setName] = useState(label)
  const [auto, setAuto] = useState(autoDeploy)
  const [values, setValues] = useState<FieldValues>(() => initialValues(fields))
  const fieldErrors = error instanceof ApiError ? error.fields : {}

  function submit(event: FormEvent) {
    event.preventDefault()
    onSubmit({ label: name, auto_deploy: auto, values })
  }

  return (
    <form onSubmit={submit} className="grid gap-5">
      <div className="grid gap-2">
        <Label htmlFor="a-label">Bezeichnung</Label>
        <Input id="a-label" value={name} maxLength={100} onChange={(e) => setName(e.target.value)}
          placeholder="optional, z. B. „Mail-Relay“" />
        <p className="text-xs text-muted-foreground">Nur nötig, wenn dasselbe Zertifikat mehrfach an dasselbe Ziel geht.</p>
      </div>
      <ModuleFields fields={fields} values={values} onChange={setValues} errors={fieldErrors} idPrefix="a" />
      <div className="flex items-start gap-3">
        <Switch id="a-auto" checked={auto} onCheckedChange={setAuto} className="mt-0.5" />
        <div className="grid gap-1">
          <Label htmlFor="a-auto">Automatisch verteilen</Label>
          <p className="text-xs text-muted-foreground">
            Jede neue Version (z. B. nach einer Erneuerung) wird sofort verteilt. Aus: nur über „Jetzt verteilen“.
          </p>
        </div>
      </div>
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
