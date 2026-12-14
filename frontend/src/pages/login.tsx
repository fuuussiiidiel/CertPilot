import { Loader2 } from "lucide-react"
import { type FormEvent, useState } from "react"
import { useNavigate, useSearchParams } from "react-router"

import { AuthShell } from "@/components/auth-shell"
import { FormError } from "@/components/form-error"
import { FormField } from "@/components/form-field"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { useLogin, useSecondFactor, useSetupStatus } from "@/hooks/use-auth"
import { copyrightLine } from "@/lib/about"

export function LoginPage() {
  const login = useLogin()
  const second = useSecondFactor()
  const navigate = useNavigate()
  const [params] = useSearchParams()
  const { data: status } = useSetupStatus()
  const [username, setUsername] = useState("")
  const [password, setPassword] = useState("")
  const [challenge, setChallenge] = useState<string | null>(null)
  const [code, setCode] = useState("")

  function done() {
    const next = params.get("next")
    navigate(next && next.startsWith("/") && !next.startsWith("//") ? next : "/", { replace: true })
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    login.mutate({ username, password }, { onSuccess: (r) => ("challenge" in r ? setChallenge(r.challenge) : done()) })
  }

  function submitCode(event: FormEvent) {
    event.preventDefault()
    second.mutate({ challenge: challenge!, code }, { onSuccess: done })
  }

  if (challenge) {
    return (
      <AuthShell footer={status && `CertPilot ${status.version} · ${copyrightLine()}`}>
        <Card className="shadow-lg">
          <CardHeader>
            <CardTitle className="text-xl">Bestätigungscode</CardTitle>
            <CardDescription>Den sechsstelligen Code aus der Authenticator-App eingeben.</CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={submitCode} className="grid gap-4">
              <FormField
                id="code"
                label="Code"
                inputMode="numeric"
                autoComplete="one-time-code"
                required
                autoFocus
                value={code}
                onChange={(e) => setCode(e.target.value)}
              />
              <FormError error={second.error} />
              <Button type="submit" disabled={second.isPending}>
                {second.isPending && <Loader2 className="animate-spin" />}
                Bestätigen
              </Button>
              <p className="text-center text-xs text-muted-foreground">
                Handy nicht zur Hand? Einen der Wiederherstellungscodes eingeben (z. B. ab3d-9xk2).
              </p>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => {
                  setChallenge(null)
                  setCode("")
                  second.reset()
                }}
              >
                Zurück zur Anmeldung
              </Button>
            </form>
          </CardContent>
        </Card>
      </AuthShell>
    )
  }

  return (
    <AuthShell footer={status && `CertPilot ${status.version} · ${copyrightLine()}`}>
      <Card className="shadow-lg">
        <CardHeader>
          <CardTitle className="text-xl">Anmelden</CardTitle>
          <CardDescription>Zentrale Verwaltung der TLS-Zertifikate.</CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={submit} className="grid gap-4">
            <FormField
              id="username"
              label="Benutzername"
              autoComplete="username"
              required
              autoFocus
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
            <FormField
              id="password"
              label="Passwort"
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
            <FormError error={login.error} />
            <Button type="submit" disabled={login.isPending}>
              {login.isPending && <Loader2 className="animate-spin" />}
              Anmelden
            </Button>
            {status && !status.has_users ? (
              <p className="text-center text-xs text-muted-foreground">
                Es gibt noch keinen Benutzer. Auf dem Docker-Host anlegen mit:
                <code className="mt-1 block rounded bg-muted px-2 py-1 font-mono text-[11px] break-all">
                  docker compose -f /home/certpilot/docker-compose.yml exec app certpilot benutzer-anlegen admin
                </code>
              </p>
            ) : (
              <p className="text-center text-xs text-muted-foreground">
                Passwort vergessen? Auf dem Docker-Host mit „certpilot passwort-setzen“ neu setzen.
              </p>
            )}
          </form>
        </CardContent>
      </Card>
    </AuthShell>
  )
}
