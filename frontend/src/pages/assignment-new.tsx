import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ChevronRight, Plus, Server } from "lucide-react"
import { Link, useNavigate, useSearchParams } from "react-router"
import { toast } from "sonner"

import { type AssignmentValues, AssignmentSettings } from "@/components/assignment-settings"
import { DocLink } from "@/components/doc-link"
import { FormError } from "@/components/form-error"
import { PageHeader } from "@/components/page-header"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { useCertificate } from "@/pages/certificate-detail"
import { api } from "@/lib/api"
import type { AssignmentDetail, InstanceSummary, ModulesResponse } from "@/lib/types"

export function AssignmentNewPage() {
  const [params, setParams] = useSearchParams()
  const certId = params.get("zertifikat") ?? undefined
  const targetId = params.get("ziel")
  const cert = useCertificate(certId)
  const targets = useQuery({ queryKey: ["targets"], queryFn: () => api.get<InstanceSummary[]>("/targets") })
  const modules = useQuery({ queryKey: ["modules"], queryFn: () => api.get<ModulesResponse>("/modules") })
  const navigate = useNavigate()
  const client = useQueryClient()
  const create = useMutation({
    mutationFn: (values: AssignmentValues) =>
      api.post<AssignmentDetail>("/assignments", { ...values, certificate_id: Number(certId), target_id: Number(targetId) }),
    onSuccess: (a) => {
      client.invalidateQueries({ queryKey: ["certificate", certId] })
      client.invalidateQueries({ queryKey: ["overview"] })
      toast.success("Zuweisung angelegt.")
      navigate(`/zuweisungen/${a.id}`)
    },
  })

  if (!certId) return <FormError error="Kein Zertifikat angegeben." />
  if (cert.isPending || targets.isPending || modules.isPending) return <Skeleton className="h-64 w-full" />
  if (cert.error) return <FormError error={cert.error} />

  const target = targets.data?.find((t) => String(t.id) === targetId)
  const module = target && modules.data?.target.find((m) => m.id === target.module_id)

  if (!target || !module) {
    return (
      <>
        <PageHeader
          title="Zuweisung hinzufügen"
          description={`An welches Ziel soll „${cert.data.name}“ gehen?`}
          actions={
            <Button asChild variant="outline">
              <Link to="/ziele/neu">
                <Plus /> Neues Ziel
              </Link>
            </Button>
          }
        />
        <Card className="py-0">
          {targets.data?.length === 0 ? (
            <p className="px-4 py-10 text-center text-sm text-muted-foreground">
              Noch keine Ziele. Lege zuerst unter „Ziele“ eines an.
            </p>
          ) : (
            <ul className="divide-y">
              {targets.data?.map((t) => (
                <li key={t.id}>
                  <button
                    type="button"
                    disabled={t.module_missing}
                    onClick={() => setParams({ zertifikat: certId, ziel: String(t.id) })}
                    className="flex w-full items-center gap-3 px-4 py-3 text-left hover:bg-muted/50 disabled:opacity-50"
                  >
                    <Server className="size-4 text-muted-foreground" />
                    <span className="flex-1">
                      <span className="font-medium">{t.name}</span>
                      <span className="block text-xs text-muted-foreground">{t.module_name ?? "Modul fehlt"}</span>
                    </span>
                    <ChevronRight className="size-4 text-muted-foreground" />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </>
    )
  }

  return (
    <>
      <PageHeader
        title="Zuweisung hinzufügen"
        description={`„${cert.data.name}“ → „${target.name}“ (${module.name})`}
        actions={<DocLink path={module.docs} />}
      />
      <Card className="max-w-2xl">
        <CardHeader>
          <CardTitle className="text-base">Einstellungen für dieses Ziel</CardTitle>
          <CardDescription>{module.description}</CardDescription>
        </CardHeader>
        <CardContent>
          <AssignmentSettings
            fields={module.assignment_fields ?? []}
            submitLabel="Speichern"
            pending={create.isPending}
            error={create.error}
            onSubmit={(v) => create.mutate(v)}
          />
        </CardContent>
      </Card>
    </>
  )
}
