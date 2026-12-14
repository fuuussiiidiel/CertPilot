import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { KeyRound, Loader2, Puzzle, Send } from "lucide-react"
import { type FormEvent, useState } from "react"
import { Link } from "react-router"
import { toast } from "sonner"

import { FormError } from "@/components/form-error"
import { type FieldValues, initialValues, ModuleFields } from "@/components/module-fields"
import { PageHeader } from "@/components/page-header"
import { SshKeyCard } from "@/components/ssh-key"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import { api, ApiError } from "@/lib/api"
import { FormField } from "@/components/form-field"
import { ResultBox } from "@/components/result-box"
import { useMe } from "@/hooks/use-auth"
import type { FieldSpec, MailSettingsResponse, SettingsResponse } from "@/lib/types"

export function SettingsPage() {
  const query = useQuery({ queryKey: ["settings"], queryFn: () => api.get<SettingsResponse>("/settings") })
  return (
    <>
      <PageHeader title="Einstellungen" description="Let's Encrypt, Erneuerung, Anmeldung, E-Mail und der SSH-Schlüssel dieser Installation." />
      {query.isPending ? (
        <Skeleton className="h-64 w-full" />
      ) : query.error ? (
        <FormError error={query.error} />
      ) : (
        <div className="grid gap-6 lg:grid-cols-5">
          <Card className="lg:col-span-3">
            <CardHeader>
              <CardTitle className="text-base">Let&apos;s Encrypt und Anmeldung</CardTitle>
              <CardDescription>Jede Änderung wird im Protokoll festgehalten.</CardDescription>
            </CardHeader>
            <CardContent>
              <SettingsForm fields={query.data.fields} />
            </CardContent>
          </Card>
          <MailCard />
          <div className="grid content-start gap-6 lg:col-span-2 lg:col-start-4 lg:row-span-2 lg:row-start-1">
            <SshKeyCard sshKey={query.data.ssh_key}>
              Damit meldet sich CertPilot an allen SSH-Zielen an (Linux-Server, Apache, nginx). Auf dem Zielserver in
              ~certpilot/.ssh/authorized_keys eintragen.
            </SshKeyCard>
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Weiteres</CardTitle>
              </CardHeader>
              <CardContent className="grid gap-2">
                <Button asChild variant="outline" className="justify-start">
                  <Link to="/konto">
                    <KeyRound /> Passwort ändern
                  </Link>
                </Button>
                <Button asChild variant="outline" className="justify-start">
                  <Link to="/module">
                    <Puzzle /> Module und Formate
                  </Link>
                </Button>
                <p className="text-xs text-muted-foreground">
                  Technische Einstellungen (Datenbank, Port, Hauptschlüssel) stehen in der .env auf dem Docker-Host.
                </p>
              </CardContent>
            </Card>
          </div>
        </div>
      )}
    </>
  )
}

function SettingsForm({ fields }: { fields: FieldSpec[] }) {
  const client = useQueryClient()
  const [values, setValues] = useState<FieldValues>(() => initialValues(fields))
  const save = useMutation({
    mutationFn: () => api.put<SettingsResponse>("/settings", { values }),
    onSuccess: (data) => {
      client.setQueryData(["settings"], data)
      client.invalidateQueries({ queryKey: ["overview"] })
      client.invalidateQueries({ queryKey: ["certificate-options"] })
      toast.success(data.changed?.length ? "Gespeichert." : "Keine Änderungen.")
    },
  })
  function submit(event: FormEvent) {
    event.preventDefault()
    save.mutate()
  }
  return (
    <form onSubmit={submit} className="grid gap-5">
      <ModuleFields
        fields={fields}
        values={values}
        onChange={setValues}
        errors={save.error instanceof ApiError ? save.error.fields : {}}
        idPrefix="s"
      />
      <FormError error={save.error} />
      <div>
        <Button type="submit" disabled={save.isPending}>
          {save.isPending && <Loader2 className="animate-spin" />}
          Speichern
        </Button>
      </div>
    </form>
  )
}

function MailCard() {
  const query = useQuery({ queryKey: ["settings-mail"], queryFn: () => api.get<MailSettingsResponse>("/settings/mail") })
  return (
    <Card className="lg:col-span-3">
      <CardHeader>
        <CardTitle className="text-base">E-Mail-Benachrichtigung</CardTitle>
        <CardDescription>
          Mails bei Fehlern, auf Wunsch bei Erfolg und vor Ablauf. Je Zertifikat lässt sich das auf seiner Seite
          übersteuern. Das Passwort wird verschlüsselt gespeichert.
        </CardDescription>
      </CardHeader>
      <CardContent>
        {query.isPending ? (
          <Skeleton className="h-64 w-full" />
        ) : query.error ? (
          <FormError error={query.error} />
        ) : (
          <MailForm fields={query.data.fields} />
        )}
      </CardContent>
    </Card>
  )
}

function MailForm({ fields }: { fields: FieldSpec[] }) {
  const client = useQueryClient()
  const { data: me } = useMe()
  const [values, setValues] = useState<FieldValues>(() => initialValues(fields))
  const [to, setTo] = useState("")
  const save = useMutation({
    mutationFn: () => api.put<MailSettingsResponse>("/settings/mail", { values }),
    onSuccess: (data) => {
      client.setQueryData(["settings-mail"], data)
      setValues(initialValues(data.fields))
      toast.success("Gespeichert.")
    },
  })
  const test = useMutation({
    mutationFn: () => api.post<{ ok: boolean; message: string }>("/settings/mail/test", { to }),
  })
  const isAdmin = me?.role === "admin"

  return (
    <form
      onSubmit={(e: FormEvent) => {
        e.preventDefault()
        save.mutate()
      }}
      className="grid gap-5"
    >
      <ModuleFields
        fields={fields}
        values={values}
        onChange={setValues}
        errors={save.error instanceof ApiError ? save.error.fields : {}}
        idPrefix="m"
      />
      <FormError error={save.error} />
      {isAdmin && (
        <div>
          <Button type="submit" disabled={save.isPending}>
            {save.isPending && <Loader2 className="animate-spin" />}
            Speichern
          </Button>
        </div>
      )}
      {isAdmin && (
        <div className="grid gap-3 border-t pt-5">
          <div className="text-sm font-medium">Testmail</div>
          <p className="text-xs text-muted-foreground">
            Mit den gespeicherten Einstellungen. Ohne Adresse an die eingetragenen Empfänger.
          </p>
          <div className="flex flex-wrap items-start gap-2">
            <FormField id="m-test-to" label="" aria-label="Empfänger der Testmail" placeholder="name@example.org"
              type="email" value={to} onChange={(e) => setTo(e.target.value)} className="max-w-72" />
            <Button type="button" variant="outline" disabled={test.isPending} onClick={() => test.mutate()}>
              {test.isPending ? <Loader2 className="animate-spin" /> : <Send />} Testmail senden
            </Button>
          </div>
          {test.data && <ResultBox ok={test.data.ok} message={test.data.message} />}
          <FormError error={test.error} />
        </div>
      )}
    </form>
  )
}
