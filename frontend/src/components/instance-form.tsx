import { Loader2 } from "lucide-react"
import { type FormEvent, useEffect, useState } from "react"
import { toast } from "sonner"

import { FormError } from "@/components/form-error"
import { type FieldValues, initialValues, ModuleFields } from "@/components/module-fields"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { ApiError } from "@/lib/api"
import type { FieldSpec } from "@/lib/types"

/** Name + Felder des Moduls für ein Ziel bzw. einen DNS-Zugang. */
export function InstanceForm({
  fields,
  name: initialName = "",
  submitLabel,
  pending,
  error,
  onSubmit,
  onValuesChange,
}: {
  fields: FieldSpec[]
  name?: string
  submitLabel: string
  pending: boolean
  error: unknown
  onSubmit: (data: { name: string; values: FieldValues }) => void
  /** Wird bei jeder Änderung der Modulfelder aufgerufen (z. B. für die Skript-Vorschau). */
  onValuesChange?: (values: FieldValues) => void
}) {
  const [name, setName] = useState(initialName)
  const [values, setValues] = useState<FieldValues>(() => initialValues(fields))
  const fieldErrors = error instanceof ApiError ? error.fields : {}

  useEffect(() => {
    onValuesChange?.(values)
  }, [values, onValuesChange])

  /** SSH-Ziele: Der sudo-Haken bestimmt den Benutzer (ohne sudo: root, mit sudo: certpilot). */
  function change(next: FieldValues) {
    if ("use_sudo" in next && "username" in next && next.use_sudo !== values.use_sudo) {
      const user = String(next.username ?? "").trim()
      if (next.use_sudo === false && user !== "root") {
        next = { ...next, username: "root" }
        toast.info("Ohne sudo meldet sich CertPilot als root an. Benutzer auf „root“ gestellt.")
      } else if (next.use_sudo === true && user === "root") {
        next = { ...next, username: "certpilot" }
        toast.info("Mit sudo meldet sich CertPilot als eigener Benutzer an. Benutzer auf „certpilot“ gestellt.")
      }
    }
    setValues(next)
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    onSubmit({ name, values })
  }

  return (
    <form onSubmit={submit} className="grid gap-5">
      <div className="grid gap-2">
        <Label htmlFor="i-name">
          Name <span className="text-destructive">*</span>
        </Label>
        <Input id="i-name" required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />
        <p className="text-xs text-muted-foreground">Frei wählbar, z. B. der Servername.</p>
      </div>
      <ModuleFields fields={fields} values={values} onChange={change} errors={fieldErrors} idPrefix="m" />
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
