import { Lock } from "lucide-react"

import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Switch } from "@/components/ui/switch"
import { useIsAdmin } from "@/hooks/use-auth"
import { cn } from "@/lib/utils"
import type { FieldSpec } from "@/lib/types"

export type FieldValues = Record<string, unknown>

/** Startwerte aus der Feldbeschreibung (Geheimnisse sind immer leer). */
export function initialValues(fields: FieldSpec[]): FieldValues {
  return Object.fromEntries(fields.map((f) => [f.name, f.input === "checkbox" ? Boolean(f.value) : (f.value ?? "")]))
}

export const textareaClass =
  "min-h-24 w-full rounded-md border border-input bg-transparent px-3 py-2 text-sm shadow-xs outline-none placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 aria-invalid:border-destructive dark:bg-input/30"

/** Formularfelder, wie sie ein Modul beschreibt. Die Oberfläche kennt die Module selbst nicht. */
export function ModuleFields({
  fields,
  values,
  onChange,
  errors = {},
  idPrefix = "f",
}: {
  fields: FieldSpec[]
  values: FieldValues
  onChange: (values: FieldValues) => void
  errors?: Record<string, string>
  idPrefix?: string
}) {
  const set = (name: string, value: unknown) => onChange({ ...values, [name]: value })
  const isAdmin = useIsAdmin()

  return (
    <div className="grid gap-5">
      {fields.map((f) => {
        const id = `${idPrefix}-${f.name}`
        const error = errors[f.name]
        const value = values[f.name]
        const locked = f.admin_only && !isAdmin
        const help = locked ? `${f.help ? `${f.help} ` : ""}Nur Administratoren können das ändern.` : f.help
        const label = (
          <span className="inline-flex items-center gap-1.5">
            {f.label}
            {f.required && <span className="text-destructive">*</span>}
            {f.secret && <Lock className="size-3 text-muted-foreground" aria-label="wird verschlüsselt gespeichert" />}
            {locked && <Lock className="size-3 text-muted-foreground" aria-label="nur für Administratoren" />}
          </span>
        )

        if (f.input === "checkbox") {
          return (
            <div key={f.name} className="flex items-start gap-3">
              <Switch
                id={id}
                checked={Boolean(value)}
                disabled={locked}
                onCheckedChange={(v) => set(f.name, v)}
                className="mt-0.5"
              />
              <div className="grid gap-1">
                <Label htmlFor={id}>{label}</Label>
                {help && <p className="text-xs text-muted-foreground">{help}</p>}
                {error && <p className="text-xs text-destructive">{error}</p>}
              </div>
            </div>
          )
        }

        let control
        if (f.input === "select") {
          control = (
            <Select value={String(value ?? "")} disabled={locked} onValueChange={(v) => set(f.name, v)}>
              <SelectTrigger id={id} className="w-full" aria-invalid={!!error}>
                <SelectValue placeholder="Bitte wählen …" />
              </SelectTrigger>
              <SelectContent>
                {f.options.map((o) => (
                  <SelectItem key={o.value} value={o.value}>
                    {o.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          )
        } else if (f.input === "textarea") {
          control = (
            <textarea
              id={id}
              className={textareaClass}
              value={String(value ?? "")}
              placeholder={f.placeholder}
              aria-invalid={!!error}
              readOnly={locked}
              onChange={(e) => set(f.name, e.target.value)}
            />
          )
        } else {
          control = (
            <Input
              id={id}
              type={f.input === "password" ? "password" : f.input === "number" ? "number" : "text"}
              autoComplete={f.secret ? "new-password" : "off"}
              value={String(value ?? "")}
              placeholder={f.placeholder}
              required={f.required}
              aria-invalid={!!error}
              readOnly={locked}
              onChange={(e) => set(f.name, e.target.value)}
            />
          )
        }

        return (
          <div key={f.name} className="grid gap-2">
            <Label htmlFor={id}>{label}</Label>
            {control}
            {help && <p className={cn("text-xs text-muted-foreground")}>{help}</p>}
            {error && <p className="text-xs text-destructive">{error}</p>}
          </div>
        )
      })}
    </div>
  )
}
