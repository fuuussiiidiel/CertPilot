import { CircleCheck, CircleX, Clock, Loader2, TriangleAlert } from "lucide-react"
import type { ReactNode } from "react"

import { formatDays } from "@/lib/format"
import { cn } from "@/lib/utils"
import type { AssignmentSummary, CertificateSummary } from "@/lib/types"

type Tone = "ok" | "warn" | "error" | "info" | "muted"

const TONES: Record<Tone, string> = {
  ok: "bg-success/12 text-success border-success/25",
  warn: "bg-warning/15 text-amber-700 dark:text-warning border-warning/30",
  error: "bg-destructive/12 text-destructive border-destructive/25",
  info: "bg-sky-500/10 text-sky-700 dark:text-sky-300 border-sky-500/25",
  muted: "bg-muted text-muted-foreground border-border",
}

export function Pill({ tone, children, className }: { tone: Tone; children: ReactNode; className?: string }) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-medium whitespace-nowrap [&>svg]:size-3",
        TONES[tone],
        className,
      )}
    >
      {children}
    </span>
  )
}

/** Ampel nach Restlaufzeit: grün > 30 Tage, gelb ≤ 30, rot ≤ 14 oder abgelaufen. */
export function daysTone(days: number | null | undefined): Tone {
  if (days === null || days === undefined) return "muted"
  if (days <= 14) return "error"
  if (days <= 30) return "warn"
  return "ok"
}

export function DaysPill({ days }: { days: number | null | undefined }) {
  return <Pill tone={daysTone(days)}>{formatDays(days)}</Pill>
}

/** Zustand eines Zertifikats als ein Kennzeichen. */
export function CertificateState({ cert }: { cert: CertificateSummary }) {
  if (cert.running)
    return (
      <Pill tone="info">
        <Loader2 className="animate-spin" /> wird ausgestellt
      </Pill>
    )
  if (cert.last_error)
    return (
      <Pill tone="error">
        <CircleX /> Fehler
      </Pill>
    )
  if (!cert.current) return <Pill tone="muted">noch keine Version</Pill>
  return <DaysPill days={cert.current.days_left} />
}

export function StagingPill({ origin }: { origin?: string }) {
  if (origin !== "acme-staging") return null
  return (
    <Pill tone="warn" className="uppercase">
      Test
    </Pill>
  )
}

/** Zustand einer Zuweisung. */
export function AssignmentState({ a }: { a: AssignmentSummary }) {
  if (a.running)
    return (
      <Pill tone="info">
        <Loader2 className="animate-spin" /> läuft
      </Pill>
    )
  if (a.last_success === false)
    return (
      <Pill tone="error">
        <CircleX /> Fehler
      </Pill>
    )
  if (a.check_ok === false)
    return (
      <Pill tone="error">
        <CircleX /> Prüfung fehlgeschlagen
      </Pill>
    )
  if (a.up_to_date)
    return (
      <Pill tone="ok">
        <CircleCheck /> aktuell
      </Pill>
    )
  if (a.deployed_version_id === null)
    return (
      <Pill tone="muted">
        <Clock /> noch nicht verteilt
      </Pill>
    )
  return (
    <Pill tone="warn">
      <TriangleAlert /> veraltet
    </Pill>
  )
}
