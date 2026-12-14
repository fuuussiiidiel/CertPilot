import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Loader2, PlugZap } from "lucide-react"
import { useState } from "react"
import { useNavigate, useParams } from "react-router"
import { toast } from "sonner"

import { AssignmentsTable } from "@/components/assignments-table"
import { DeleteDialog, removedToast } from "@/components/delete-dialog"
import { DocLink } from "@/components/doc-link"
import { FormError } from "@/components/form-error"
import { InstanceForm } from "@/components/instance-form"
import type { FieldValues } from "@/components/module-fields"
import { PageHeader } from "@/components/page-header"
import { ResultBox } from "@/components/result-box"
import { SetupScriptCard } from "@/components/setup-script"
import { SshKeyCard } from "@/components/ssh-key"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { api } from "@/lib/api"
import { KINDS } from "@/lib/kinds"
import type { InstanceDetail, ModuleKind, TestResult, RemovalReport } from "@/lib/types"

export function InstanceDetailPage({ kind }: { kind: ModuleKind }) {
  const k = KINDS[kind]
  const { id } = useParams()
  const navigate = useNavigate()
  const client = useQueryClient()
  const listKey = [kind === "dns" ? "dns" : "targets"]
  const [formValues, setFormValues] = useState<FieldValues | null>(null)
  const query = useQuery({ queryKey: [kind, id], queryFn: () => api.get<InstanceDetail>(`${k.api}/${id}`) })
  const save = useMutation({
    mutationFn: (data: object) => api.put<InstanceDetail>(`${k.api}/${id}`, data),
    onSuccess: (data) => {
      client.setQueryData([kind, id], data)
      client.invalidateQueries({ queryKey: listKey })
      toast.success("Gespeichert.")
    },
  })
  const test = useMutation({ mutationFn: () => api.post<TestResult>(`${k.api}/${id}/test`) })
  const remove = useMutation({
    mutationFn: (removeFiles: boolean) =>
      api.delete<RemovalReport>(`${k.api}/${id}${removeFiles ? "?remove_files=true" : ""}`),
    onSuccess: (report) => {
      client.invalidateQueries({ queryKey: listKey })
      client.invalidateQueries({ queryKey: ["overview"] })
      client.invalidateQueries({ queryKey: ["certificates"] })
      removedToast("Gelöscht.", report)
      navigate(k.path)
    },
  })

  if (query.isPending) return <Skeleton className="h-64 w-full" />
  if (query.error) return <FormError error={query.error} />
  const inst = query.data

  return (
    <>
      <PageHeader
        title={inst.name}
        description={`${k.singular} · ${inst.module.name}`}
        actions={
          <>
            <DocLink path={inst.module.docs} />
            <DeleteDialog
              title={`„${inst.name}“ löschen?`}
              description={
                inst.assignments?.length
                  ? inst.assignments.length === 1
                    ? "Mit dem Ziel wird auch seine Zuweisung gelöscht."
                    : `Mit dem Ziel werden auch seine ${inst.assignments.length} Zuweisungen gelöscht.`
                  : "Das lässt sich nicht rückgängig machen."
              }
              cleanupCount={inst.assignments?.filter((a) => a.can_cleanup).length ?? 0}
              pending={remove.isPending}
              error={remove.error}
              onConfirm={(removeFiles) => remove.mutate(removeFiles)}
            />
          </>
        }
      />
      <div className="grid gap-6">
        <div className="grid gap-6 lg:grid-cols-5">
          <Card className="lg:col-span-3">
            <CardHeader>
              <CardTitle className="text-base">Einstellungen</CardTitle>
              <CardDescription>Mit 🔒 markierte Felder werden verschlüsselt gespeichert und nie wieder angezeigt.</CardDescription>
            </CardHeader>
            <CardContent>
              <InstanceForm
                key={inst.id}
                fields={inst.fields}
                name={inst.name}
                submitLabel="Speichern"
                pending={save.isPending}
                error={save.error}
                onSubmit={(data) => save.mutate(data)}
                onValuesChange={setFormValues}
              />
            </CardContent>
          </Card>
          <div className="grid content-start gap-6 lg:col-span-2">
            {inst.module.uses_ssh && kind === "target" && (
              <SetupScriptCard api={k.api} moduleId={inst.module_id} values={formValues} instanceId={inst.id} />
            )}
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Verbindung testen</CardTitle>
                <CardDescription>Prüft Erreichbarkeit, Zugangsdaten und Rechte, ohne etwas zu verändern.</CardDescription>
              </CardHeader>
              <CardContent className="grid gap-4">
                <div>
                  <Button variant="outline" onClick={() => test.mutate()} disabled={test.isPending}>
                    {test.isPending ? <Loader2 className="animate-spin" /> : <PlugZap />} Verbindung testen
                  </Button>
                </div>
                {test.data && <ResultBox {...test.data} />}
                <FormError error={test.error} />
              </CardContent>
            </Card>
            {inst.ssh_key && !(inst.module.uses_ssh && kind === "target") && <SshKeyCard sshKey={inst.ssh_key} />}
          </div>
        </div>
        {inst.assignments && (
          <Card className="gap-0 py-0">
            <CardHeader className="border-b py-4">
              <CardTitle className="text-base">Zuweisungen</CardTitle>
              <CardDescription>Zertifikate, die an dieses Ziel gehen. Neue Zuweisungen legst du beim Zertifikat an.</CardDescription>
            </CardHeader>
            <AssignmentsTable rows={inst.assignments} show="certificate" />
          </Card>
        )}
      </div>
    </>
  )
}
