import { keepPreviousData, useQuery } from "@tanstack/react-query"
import { Copy, Loader2, Terminal } from "lucide-react"
import { useEffect, useState } from "react"
import { toast } from "sonner"

import type { FieldValues } from "@/components/module-fields"
import { Notice } from "@/components/result-box"
import { Button } from "@/components/ui/button"
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { api } from "@/lib/api"

interface Preview {
  script: string | null
  problems: string[]
}

/**
 * Einrichtungsskript für SSH-Ziele, live aus den aktuellen Formularwerten erzeugt
 * (auch vor dem Speichern). Kopieren und als root auf dem Server einfügen.
 */
export function SetupScriptCard({
  api: apiPath,
  moduleId,
  values,
  instanceId,
}: {
  api: string
  moduleId: string
  values: FieldValues | null
  instanceId?: number
}) {
  const [debounced, setDebounced] = useState(values)
  useEffect(() => {
    const timer = setTimeout(() => setDebounced(values), 300)
    return () => clearTimeout(timer)
  }, [values])

  const preview = useQuery({
    queryKey: ["setup-script", apiPath, moduleId, instanceId, debounced],
    queryFn: () => api.post<Preview>(`${apiPath}/setup-script`, { module_id: moduleId, values: debounced, instance_id: instanceId }),
    enabled: debounced !== null,
    placeholderData: keepPreviousData,
  })
  const script = preview.data?.script ?? null
  const username = String(values?.username ?? "certpilot")
  const sudo = values?.use_sudo !== false

  async function copy() {
    if (!script) return
    try {
      await navigator.clipboard.writeText(script)
      toast.success("Skript kopiert.")
    } catch {
      toast.error("Kopieren nicht möglich – bitte von Hand markieren.")
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <Terminal className="size-4 text-muted-foreground" /> Server einrichten
          {preview.isFetching && <Loader2 className="size-4 animate-spin text-muted-foreground" />}
        </CardTitle>
        <CardDescription>
          Kopieren und als <strong>root</strong> auf dem Server in die Shell einfügen.{" "}
          {username === "root"
            ? "Trägt den Schlüssel von CertPilot für root ein"
            : `Legt den Benutzer „${username}“ an, trägt den Schlüssel von CertPilot ein`}{" "}
          und legt /etc/ssl/certpilot an
          {sudo ? ", dazu eine sudo-Regel genau für die nötigen Befehle." : ". Ohne sudo: keine sudo-Regel, die Befehle laufen direkt."}{" "}
          Am Ende steht „Server eingerichtet“. Passt sich jeder Änderung im Formular an; gefahrlos wiederholbar.
        </CardDescription>
        <CardAction>
          <Button variant="outline" size="sm" onClick={copy} disabled={!script}>
            <Copy /> Kopieren
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent className="grid gap-3">
        {preview.data?.problems.map((p) => (
          <Notice key={p} tone="warn">
            {p}
          </Notice>
        ))}
        {script && (
          <pre className="max-h-72 overflow-y-auto rounded-md bg-muted p-3 font-mono text-xs leading-relaxed break-all whitespace-pre-wrap">
            {script}
          </pre>
        )}
        <p className="text-xs text-muted-foreground">
          Danach <strong>Verbindung testen</strong> und den angezeigten Server-Schlüssel mit der Ausgabe des Skripts vergleichen.
        </p>
      </CardContent>
    </Card>
  )
}
