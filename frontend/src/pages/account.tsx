import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Copy, KeyRound, Loader2, ShieldAlert, ShieldCheck } from "lucide-react"
import { type FormEvent, useEffect, useState } from "react"
import { useNavigate } from "react-router"
import { toast } from "sonner"

import { FormError } from "@/components/form-error"
import { FormField } from "@/components/form-field"
import { PageHeader } from "@/components/page-header"
import { Pill } from "@/components/status"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { useMe } from "@/hooks/use-auth"
import { api } from "@/lib/api"
import { formatDateTime } from "@/lib/format"
import type { Me, TwoFactorSetup, TwoFactorState } from "@/lib/types"

export function AccountPage() {
  const { data: me } = useMe()
  const mustSetUp = !!me && me.two_factor_required && !me.two_factor

  return (
    <>
      <PageHeader
        title="Mein Konto"
        description={me ? `Angemeldet als ${me.username} (${me.role_label}).` : undefined}
      />
      {mustSetUp && (
        <div className="mb-6 flex max-w-3xl items-start gap-3 rounded-lg border border-amber-500/40 bg-amber-500/10 p-4 text-sm text-amber-900 dark:text-amber-200">
          <ShieldAlert className="mt-0.5 size-5 shrink-0" />
          <div>
            <div className="font-medium">Zwei-Faktor-Anmeldung einrichten</div>
            Sie ist für dein Konto Pflicht. Bis sie eingerichtet ist, steht nur diese Seite zur Verfügung.
          </div>
        </div>
      )}
      <div className="grid max-w-3xl gap-6">
        <TwoFactorCard />
        {me && <ProfileCard me={me} />}
        <PasswordCard />
      </div>
    </>
  )
}

function ProfileCard({ me }: { me: Me }) {
  const client = useQueryClient()
  const [name, setName] = useState(me.display_name)
  const [email, setEmail] = useState(me.email)
  const save = useMutation({
    mutationFn: () => api.put<Me>("/auth/profile", { display_name: name, email }),
    onSuccess: (data) => {
      client.setQueryData(["me"], data)
      toast.success("Profil gespeichert.")
    },
  })

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Profil</CardTitle>
        <CardDescription>Name für die Anzeige, E-Mail-Adresse für Benachrichtigungen.</CardDescription>
      </CardHeader>
      <CardContent>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            save.mutate()
          }}
          className="grid gap-4"
        >
          <FormField id="profile-name" label="Anzeigename" value={name} maxLength={100}
            onChange={(e) => setName(e.target.value)} />
          <FormField id="profile-email" label="E-Mail-Adresse" type="email" value={email}
            placeholder="name@example.org" onChange={(e) => setEmail(e.target.value)} />
          <FormError error={save.error} />
          <div>
            <Button type="submit" disabled={save.isPending}>
              {save.isPending && <Loader2 className="animate-spin" />} Speichern
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  )
}

function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  return (
    <div className="grid gap-3 rounded-lg border border-amber-500/40 bg-amber-500/10 p-4">
      <div className="text-sm font-medium">Wiederherstellungscodes</div>
      <p className="text-sm text-muted-foreground">
        Jetzt sicher aufbewahren (z. B. im Passwortmanager). Jeder Code funktioniert einmal, wenn das Handy nicht zur
        Hand ist. CertPilot zeigt sie nur dieses eine Mal an.
      </p>
      <div className="grid grid-cols-2 gap-1 font-mono text-sm sm:grid-cols-5">
        {codes.map((c) => (
          <span key={c} className="rounded bg-background px-2 py-1 text-center">{c}</span>
        ))}
      </div>
      <div className="flex flex-wrap gap-2">
        <Button
          type="button"
          variant="outline"
          onClick={() => navigator.clipboard?.writeText(codes.join("\n")).then(() => toast.success("Kopiert."))}
        >
          <Copy /> Kopieren
        </Button>
        <Button type="button" onClick={onDone}>Ich habe sie gespeichert</Button>
      </div>
    </div>
  )
}

function TwoFactorCard() {
  const client = useQueryClient()
  const state = useQuery({ queryKey: ["2fa"], queryFn: () => api.get<TwoFactorState>("/auth/2fa") })
  const [setup, setSetup] = useState<TwoFactorSetup | null>(null)
  const [code, setCode] = useState("")
  const [codes, setCodes] = useState<string[] | null>(null)
  const [password, setPassword] = useState("")

  function refresh() {
    client.invalidateQueries({ queryKey: ["2fa"] })
    client.invalidateQueries({ queryKey: ["me"] })
  }

  const start = useMutation({
    mutationFn: () => api.post<TwoFactorSetup>("/auth/2fa/setup"),
    onSuccess: (data) => setSetup(data),
  })
  const activate = useMutation({
    mutationFn: () => api.post<{ recovery_codes: string[] }>("/auth/2fa/activate", { code }),
    onSuccess: (data) => {
      setSetup(null)
      setCode("")
      setCodes(data.recovery_codes)
      refresh()
    },
  })
  const renew = useMutation({
    mutationFn: () => api.post<{ recovery_codes: string[] }>("/auth/2fa/recovery-codes", { code }),
    onSuccess: (data) => {
      setCode("")
      setCodes(data.recovery_codes)
      refresh()
    },
  })
  const disable = useMutation({
    mutationFn: () => api.post<void>("/auth/2fa/disable", { password }),
    onSuccess: () => {
      setPassword("")
      toast.success("Zwei-Faktor-Anmeldung abgeschaltet.")
      refresh()
    },
  })

  useEffect(() => {
    if (state.data?.enabled) setSetup(null)
  }, [state.data?.enabled])

  const s = state.data
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          Zwei-Faktor-Anmeldung
          {s && (s.enabled ? <Pill tone="ok"><ShieldCheck /> eingerichtet</Pill> : <Pill tone="muted">aus</Pill>)}
          {s?.required && <Pill tone="info">Pflicht</Pill>}
        </CardTitle>
        <CardDescription>
          Nach dem Passwort fragt CertPilot zusätzlich einen Code aus einer Authenticator-App ab (z. B. Microsoft
          Authenticator, Google Authenticator, 2FAS, Aegis oder ein Passwortmanager mit TOTP).
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4">
        {codes && <RecoveryCodes codes={codes} onDone={() => setCodes(null)} />}

        {s && !s.enabled && !setup && (
          <div>
            <Button onClick={() => start.mutate()} disabled={start.isPending}>
              {start.isPending ? <Loader2 className="animate-spin" /> : <KeyRound />} Einrichten
            </Button>
            <FormError error={start.error} />
          </div>
        )}

        {setup && (
          <form
            onSubmit={(e: FormEvent) => {
              e.preventDefault()
              activate.mutate()
            }}
            className="grid gap-4"
          >
            <ol className="ml-4 list-decimal space-y-1 text-sm">
              <li>QR-Code mit der Authenticator-App scannen.</li>
              <li>Den angezeigten sechsstelligen Code unten eingeben.</li>
            </ol>
            <div className="flex flex-col gap-4 sm:flex-row sm:items-center">
              <img
                src={`data:image/svg+xml;utf8,${encodeURIComponent(setup.qr_svg)}`}
                alt="QR-Code für die Authenticator-App"
                className="size-44 rounded-md border bg-white p-1"
              />
              <div className="grid min-w-0 gap-1 text-sm">
                <span className="text-muted-foreground">Kein Scan möglich? Schlüssel von Hand eintragen:</span>
                <code className="rounded bg-muted px-2 py-1 font-mono text-xs [overflow-wrap:anywhere]">{setup.secret}</code>
                <span className="text-xs text-muted-foreground">Zeitbasiert (TOTP), 6 Stellen, 30 Sekunden</span>
              </div>
            </div>
            <FormField id="tfa-code" label="Code aus der App" inputMode="numeric" autoComplete="one-time-code"
              required value={code} onChange={(e) => setCode(e.target.value)} className="max-w-48" />
            <FormError error={activate.error} />
            <div className="flex gap-2">
              <Button type="submit" disabled={activate.isPending}>
                {activate.isPending && <Loader2 className="animate-spin" />} Aktivieren
              </Button>
              <Button type="button" variant="outline" onClick={() => setSetup(null)}>Abbrechen</Button>
            </div>
          </form>
        )}

        {s?.enabled && !codes && (
          <>
            <p className="text-sm text-muted-foreground">
              Eingerichtet am {formatDateTime(s.enabled_at)}. Noch {s.recovery_left} von 10 Wiederherstellungscodes übrig.
            </p>
            <form
              onSubmit={(e) => {
                e.preventDefault()
                renew.mutate()
              }}
              className="grid gap-2"
            >
              <div className="text-sm font-medium">Neue Wiederherstellungscodes</div>
              <div className="flex flex-wrap items-start gap-2">
                <FormField id="tfa-renew" label="" aria-label="Code aus der App" placeholder="Code aus der App"
                  inputMode="numeric" autoComplete="one-time-code" required value={code}
                  onChange={(e) => setCode(e.target.value)} className="max-w-48" />
                <Button type="submit" variant="outline" disabled={renew.isPending}>
                  {renew.isPending && <Loader2 className="animate-spin" />} Neu erzeugen
                </Button>
              </div>
              <FormError error={renew.error} />
            </form>
            {!s.required && (
              <form
                onSubmit={(e) => {
                  e.preventDefault()
                  disable.mutate()
                }}
                className="grid gap-2"
              >
                <div className="text-sm font-medium">Abschalten</div>
                <div className="flex flex-wrap items-start gap-2">
                  <FormField id="tfa-off" label="" aria-label="Passwort" placeholder="Passwort" type="password"
                    autoComplete="current-password" required value={password}
                    onChange={(e) => setPassword(e.target.value)} className="max-w-60" />
                  <Button type="submit" variant="outline" disabled={disable.isPending}>
                    {disable.isPending && <Loader2 className="animate-spin" />} Abschalten
                  </Button>
                </div>
                <FormError error={disable.error} />
              </form>
            )}
          </>
        )}
      </CardContent>
    </Card>
  )
}

function PasswordCard() {
  const navigate = useNavigate()
  const client = useQueryClient()
  const [current, setCurrent] = useState("")
  const [next, setNext] = useState("")
  const [repeat, setRepeat] = useState("")
  const change = useMutation({
    mutationFn: () =>
      api.post<void>("/auth/password", { current_password: current, new_password: next, new_password_repeat: repeat }),
    onSuccess: () => {
      client.clear()
      client.setQueryData(["me"], null)
      toast.success("Passwort geändert. Bitte neu anmelden.")
      navigate("/login")
    },
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    change.mutate()
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Passwort ändern</CardTitle>
        <CardDescription>Mindestens 12 Zeichen. Danach werden alle Sitzungen beendet, auch auf anderen Geräten.</CardDescription>
      </CardHeader>
      <CardContent>
        <form onSubmit={submit} className="grid gap-4">
          <FormField id="pw-current" label="Aktuelles Passwort" type="password" autoComplete="current-password" required
            value={current} onChange={(e) => setCurrent(e.target.value)} />
          <FormField id="pw-new" label="Neues Passwort" type="password" autoComplete="new-password" required minLength={12}
            value={next} onChange={(e) => setNext(e.target.value)} />
          <FormField id="pw-repeat" label="Neues Passwort wiederholen" type="password" autoComplete="new-password" required
            value={repeat} onChange={(e) => setRepeat(e.target.value)} />
          <FormError error={change.error} />
          <div>
            <Button type="submit" disabled={change.isPending}>
              {change.isPending && <Loader2 className="animate-spin" />}
              Passwort ändern
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  )
}
