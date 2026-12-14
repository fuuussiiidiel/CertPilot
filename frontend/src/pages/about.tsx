import { useQuery } from "@tanstack/react-query"

import { LogoMark } from "@/components/logo"
import { PageHeader } from "@/components/page-header"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { useSetupStatus } from "@/hooks/use-auth"
import { COMPONENTS, copyrightLine, LICENSE_TEXT } from "@/lib/about"
import { api } from "@/lib/api"
import type { ModulesResponse, SystemInfo } from "@/lib/types"

export function AboutPage() {
  const status = useSetupStatus()
  const system = useQuery({ queryKey: ["system"], queryFn: () => api.get<SystemInfo>("/system") })
  const modules = useQuery({ queryKey: ["modules"], queryFn: () => api.get<ModulesResponse>("/modules") })
  const version = status.data?.version ?? "…"
  const installed = [...(modules.data?.target ?? []), ...(modules.data?.dns ?? [])]

  return (
    <>
      <PageHeader title="Über CertPilot" description="Version, Urheberrecht und verwendete Bausteine." />
      <div className="grid gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardContent className="flex flex-col gap-5 pt-2 sm:flex-row sm:items-center">
            <LogoMark className="size-16 shrink-0" />
            <div className="grid gap-1">
              <div className="flex flex-wrap items-baseline gap-x-3">
                <span className="text-2xl font-semibold tracking-tight">CertPilot</span>
                <span className="rounded-md bg-muted px-2 py-0.5 font-mono text-sm">Version {version}</span>
              </div>
              <p className="text-sm text-muted-foreground">
                Zentrale Verwaltung von TLS-Zertifikaten – holen, erneuern und an alle Systeme verteilen.
              </p>
              <p className="mt-2 text-sm font-medium">{copyrightLine()}</p>
              <p className="text-sm text-muted-foreground">{LICENSE_TEXT}</p>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Diese Installation</CardTitle>
          </CardHeader>
          <CardContent>
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
              <dt className="text-muted-foreground">Version</dt>
              <dd className="text-right font-mono">{version}</dd>
              <dt className="text-muted-foreground">Datenbank</dt>
              <dd className="text-right">{system.data?.database || "–"}</dd>
              <dt className="text-muted-foreground">Module</dt>
              <dd className="text-right tabular-nums">{system.data?.modules ?? "–"}</dd>
              <dt className="text-muted-foreground">Formate</dt>
              <dd className="text-right tabular-nums">{system.data?.formats ?? "–"}</dd>
            </dl>
          </CardContent>
        </Card>

        <Card className="lg:col-span-3">
          <CardHeader>
            <CardTitle className="text-base">Open-Source-Bausteine</CardTitle>
            <CardDescription>
              CertPilot verwendet diese Projekte. Vielen Dank an alle Beteiligten.
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-x-8 gap-y-1.5 text-sm sm:grid-cols-2 lg:grid-cols-3">
            {COMPONENTS.map((c) => (
              <div key={c.name} className="flex items-baseline justify-between gap-3 border-b border-dashed py-1">
                <span className="min-w-0">
                  {c.name} <span className="text-xs text-muted-foreground">· {c.part}</span>
                  <span className="block font-mono text-[11px] break-words text-muted-foreground">{c.version}</span>
                </span>
                <span className="max-w-[45%] text-right text-xs text-muted-foreground">{c.license}</span>
              </div>
            ))}
          </CardContent>
        </Card>

        <Card className="lg:col-span-3">
          <CardHeader>
            <CardTitle className="text-base">Module dieser Installation</CardTitle>
            <CardDescription>Ziele und DNS-Anbieter, die CertPilot beim Start gefunden hat.</CardDescription>
          </CardHeader>
          <CardContent className="grid gap-x-8 gap-y-1.5 text-sm sm:grid-cols-2 lg:grid-cols-3">
            {installed.map((m) => (
              <div key={`${m.kind}/${m.id}`} className="flex items-baseline justify-between gap-3 border-b border-dashed py-1">
                <span>
                  {m.name}{" "}
                  <span className="text-xs text-muted-foreground">· {m.kind === "dns" ? "DNS-Anbieter" : "Ziel"}</span>
                </span>
                <span className="shrink-0 font-mono text-xs text-muted-foreground">{m.version}</span>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>
    </>
  )
}
