import { CircleAlert, CircleCheck } from "lucide-react"

import { cn } from "@/lib/utils"

/** Ergebnis eines Verbindungstests oder einer Prüfung mit Einzelheiten. */
export function ResultBox({ ok, message, details }: { ok: boolean; message: string; details?: string[] }) {
  const Icon = ok ? CircleCheck : CircleAlert
  return (
    <div
      role="status"
      className={cn(
        "min-w-0 rounded-md border px-3 py-2 text-sm [overflow-wrap:anywhere]",
        ok ? "border-success/30 bg-success/10" : "border-destructive/30 bg-destructive/10",
      )}
    >
      <div className={cn("flex items-start gap-2 font-medium", ok ? "text-success" : "text-destructive")}>
        <Icon className="mt-0.5 size-4 shrink-0" />
        <span>{message}</span>
      </div>
      {details && details.length > 0 && (
        <ul className="mt-2 ml-6 list-disc space-y-0.5 text-foreground/80">
          {details.map((d, i) => (
            <li key={i}>
              {d}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

/** Hinweisfläche (z. B. „läuft gerade“). */
export function Notice({ children, tone = "info" }: { children: React.ReactNode; tone?: "info" | "warn" }) {
  return (
    <div
      className={cn(
        "rounded-md border px-3 py-2 text-sm",
        tone === "info"
          ? "border-sky-500/25 bg-sky-500/10 text-sky-800 dark:text-sky-200"
          : "border-warning/30 bg-warning/15 text-amber-800 dark:text-warning",
      )}
    >
      {children}
    </div>
  )
}
