import { ChevronDown } from "lucide-react"

import { Pill } from "@/components/status"
import { formatDateTime } from "@/lib/format"
import type { Deployment } from "@/lib/types"

/** Verlauf der Verteilungen einer Zuweisung, mit aufklappbaren Einzelschritten. */
export function DeployHistory({ history }: { history: Deployment[] }) {
  if (history.length === 0)
    return <p className="px-4 py-6 text-center text-sm text-muted-foreground">Noch keine Verteilungen.</p>
  return (
    <ul className="divide-y">
      {history.map((d) => (
        <li key={d.id} className="px-4 py-3">
          <details className="group">
            <summary className="flex cursor-pointer list-none flex-wrap items-center gap-x-3 gap-y-1">
              <ChevronDown className="size-4 shrink-0 text-muted-foreground transition-transform group-open:rotate-180" />
              <span className="w-36 shrink-0 text-sm tabular-nums">{formatDateTime(d.started_at)}</span>
              <span className="w-24 shrink-0 text-sm text-muted-foreground">{d.dry_run ? "Trockenlauf" : "Verteilung"}</span>
              {d.success ? (
                <Pill tone="ok">OK</Pill>
              ) : d.rolled_back ? (
                <Pill tone="warn">Fehler, zurückgesetzt</Pill>
              ) : (
                <Pill tone="error">Fehler</Pill>
              )}
              <span className="min-w-0 flex-1 truncate text-sm">{d.message}</span>
            </summary>
            <div className="mt-2 ml-7 grid gap-2">
              <p className="text-xs text-muted-foreground">
                {d.username ? `von ${d.username}` : "automatisch"}
                {d.reason && ` · Anlass: ${d.reason}`}
              </p>
              {d.steps.length > 0 && (
                <pre className="max-h-80 overflow-auto rounded-md bg-muted p-3 font-mono text-xs whitespace-pre-wrap">
                  {d.steps.join("\n")}
                </pre>
              )}
            </div>
          </details>
        </li>
      ))}
    </ul>
  )
}
