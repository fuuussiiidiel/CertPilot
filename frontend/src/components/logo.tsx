import { cn } from "@/lib/utils"

/** Zeichen: Schild mit Haken (geprüftes Zertifikat). */
export function LogoMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" className={cn("size-8", className)} aria-hidden>
      <rect x="1" y="1" width="30" height="30" rx="8" className="fill-primary" />
      <path d="M16 5.2l8.6 3.3v6.4c0 5.5-3.6 9.8-8.6 11.6-5-1.8-8.6-6.1-8.6-11.6V8.5z" fill="#fff" />
      <path d="M16 5.2v21.3c5-1.8 8.6-6.1 8.6-11.6V8.5z" fill="#d6f1f2" />
      <path
        d="M11.9 15.9l2.9 2.9 5.6-5.8"
        fill="none"
        stroke="#0b4f56"
        strokeWidth="2.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  )
}

export function Logo({ className }: { className?: string }) {
  return (
    <div className={cn("flex items-center gap-2", className)}>
      <LogoMark />
      <span className="text-lg font-semibold tracking-tight">CertPilot</span>
    </div>
  )
}
