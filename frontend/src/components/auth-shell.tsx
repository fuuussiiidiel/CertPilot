import type { ReactNode } from "react"

import { Logo } from "@/components/logo"

/** Rahmen für Anmeldung und Ersteinrichtung. */
export function AuthShell({ children, footer }: { children: ReactNode; footer?: ReactNode }) {
  return (
    <div className="relative flex min-h-svh flex-col items-center justify-center overflow-hidden bg-muted/40 p-6">
      <div
        aria-hidden
        className="pointer-events-none absolute inset-0 opacity-[0.35] dark:opacity-[0.15]"
        style={{
          backgroundImage:
            "radial-gradient(circle at 20% 15%, color-mix(in oklch, var(--primary) 35%, transparent), transparent 40%), radial-gradient(circle at 85% 85%, color-mix(in oklch, var(--primary) 25%, transparent), transparent 45%)",
        }}
      />
      <div className="relative w-full max-w-sm space-y-6">
        <Logo className="justify-center" />
        {children}
        {footer && <div className="text-center text-xs text-muted-foreground">{footer}</div>}
      </div>
    </div>
  )
}
