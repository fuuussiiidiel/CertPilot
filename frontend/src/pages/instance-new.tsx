import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ChevronRight, Puzzle } from "lucide-react"
import { useState } from "react"
import { useNavigate, useSearchParams } from "react-router"
import { toast } from "sonner"

import { DocLink } from "@/components/doc-link"
import { InstanceForm } from "@/components/instance-form"
import type { FieldValues } from "@/components/module-fields"
import { SetupScriptCard } from "@/components/setup-script"
import { PageHeader } from "@/components/page-header"
import { SshKeyCard } from "@/components/ssh-key"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { api } from "@/lib/api"
import { KINDS } from "@/lib/kinds"
import type { InstanceDetail, ModuleKind, ModulesResponse, SettingsResponse } from "@/lib/types"

export function InstanceNewPage({ kind }: { kind: ModuleKind }) {
  const k = KINDS[kind]
  const [params, setParams] = useSearchParams()
  const [formValues, setFormValues] = useState<FieldValues | null>(null)
  const modules = useQuery({ queryKey: ["modules"], queryFn: () => api.get<ModulesResponse>("/modules") })
  const module = modules.data?.[kind].find((m) => m.id === params.get("modul"))
  const settings = useQuery({
    queryKey: ["settings"],
    queryFn: () => api.get<SettingsResponse>("/settings"),
    enabled: !!module?.uses_ssh,
  })
  const navigate = useNavigate()
  const client = useQueryClient()
  const create = useMutation({
    mutationFn: (data: object) => api.post<InstanceDetail>(k.api, { ...data, module_id: module!.id }),
    onSuccess: (inst) => {
      client.invalidateQueries({ queryKey: [kind === "dns" ? "dns" : "targets"] })
      client.invalidateQueries({ queryKey: ["overview"] })
      toast.success("Gespeichert. Jetzt „Verbindung testen“.")
      navigate(`${k.path}/${inst.id}`)
    },
  })

  if (modules.isPending) return <Skeleton className="h-64 w-full" />

  if (!module) {
    return (
      <>
        <PageHeader title={k.add} description="Welches Modul passt zu dem System?" />
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {modules.data?.[kind].map((m) => (
            <button key={m.id} type="button" className="text-left" onClick={() => setParams({ modul: m.id })}>
              <Card className="h-full transition-colors hover:border-primary/50 hover:bg-accent/40">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-base">
                    <Puzzle className="size-4 text-muted-foreground" /> {m.name}
                    <ChevronRight className="ml-auto size-4 text-muted-foreground" />
                  </CardTitle>
                  <CardDescription>{m.description}</CardDescription>
                </CardHeader>
              </Card>
            </button>
          ))}
        </div>
      </>
    )
  }

  return (
    <>
      <PageHeader title={`${k.singular}: ${module.name}`} description={module.description} actions={<DocLink path={module.docs} />} />
      <div className="grid gap-6 lg:grid-cols-5">
        <Card className="lg:col-span-3">
          <CardContent>
            <InstanceForm
              fields={module.fields ?? []}
              submitLabel="Speichern"
              pending={create.isPending}
              error={create.error}
              onSubmit={(data) => create.mutate(data)}
              onValuesChange={setFormValues}
            />
          </CardContent>
        </Card>
        {module.uses_ssh && kind === "target" && (
          <div className="lg:col-span-2">
            <SetupScriptCard api={k.api} moduleId={module.id} values={formValues} />
          </div>
        )}
        {module.uses_ssh && kind !== "target" && settings.data && (
          <div className="lg:col-span-2">
            <SshKeyCard sshKey={settings.data.ssh_key} />
          </div>
        )}
      </div>
    </>
  )
}
