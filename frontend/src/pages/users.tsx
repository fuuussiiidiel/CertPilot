import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { KeyRound, Loader2, Lock, Pencil, Plus, ShieldCheck, ShieldOff, Trash2, UserRound } from "lucide-react"
import { type FormEvent, useState } from "react"
import { toast } from "sonner"

import { FormError } from "@/components/form-error"
import { FormField } from "@/components/form-field"
import { PageHeader } from "@/components/page-header"
import { Pill } from "@/components/status"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Skeleton } from "@/components/ui/skeleton"
import { Switch } from "@/components/ui/switch"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { useMe } from "@/hooks/use-auth"
import { api } from "@/lib/api"
import { formatDateTime } from "@/lib/format"
import type { Option, Role, UserRow, UsersResponse } from "@/lib/types"

const ROLE_HINTS: Record<Role, string> = {
  admin: "Alles, auch Benutzer und Einstellungen.",
  operator: "Zertifikate, Ziele, DNS-Zugänge und Zuweisungen anlegen, ändern und verteilen.",
  viewer: "Alles ansehen, nichts ändern. Kein Zugriff auf private Schlüssel.",
}

type Mode = { kind: "new" } | { kind: "edit"; user: UserRow } | { kind: "password"; user: UserRow } | null

export function UsersPage() {
  const users = useQuery({ queryKey: ["users"], queryFn: () => api.get<UsersResponse>("/users") })
  const [mode, setMode] = useState<Mode>(null)
  const roles = users.data?.roles ?? []

  return (
    <>
      <PageHeader
        title="Benutzer"
        description="Persönliche Konten für die Weboberfläche. Die Zwei-Faktor-Anmeldung richtet jeder unter „Mein Konto“ selbst ein; ob sie Pflicht ist, steht in den Einstellungen."
        actions={
          <Button onClick={() => setMode({ kind: "new" })}>
            <Plus /> Benutzer anlegen
          </Button>
        }
      />
      <Card className="py-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="pl-4">Benutzer</TableHead>
              <TableHead>Rolle</TableHead>
              <TableHead>Status</TableHead>
              <TableHead className="hidden md:table-cell">Letzte Anmeldung</TableHead>
              <TableHead className="pr-4 text-right">Aktionen</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {users.isPending && (
              <TableRow>
                <TableCell colSpan={5} className="pl-4">
                  <Skeleton className="h-8 w-full" />
                </TableCell>
              </TableRow>
            )}
            {users.error && (
              <TableRow>
                <TableCell colSpan={5} className="p-4">
                  <FormError error={users.error} />
                </TableCell>
              </TableRow>
            )}
            {users.data?.users.map((u) => (
              <UserLine key={u.id} user={u} onEdit={() => setMode({ kind: "edit", user: u })}
                onPassword={() => setMode({ kind: "password", user: u })} />
            ))}
          </TableBody>
        </Table>
      </Card>
      {(mode?.kind === "new" || mode?.kind === "edit") && (
        <UserDialog roles={roles} user={mode.kind === "edit" ? mode.user : null} onClose={() => setMode(null)} />
      )}
      {mode?.kind === "password" && <PasswordDialog user={mode.user} onClose={() => setMode(null)} />}
    </>
  )
}

function UserLine({ user, onEdit, onPassword }: { user: UserRow; onEdit: () => void; onPassword: () => void }) {
  const client = useQueryClient()
  const { data: me } = useMe()
  const self = me?.username === user.username
  const action = useMutation({
    mutationFn: (what: "reset-2fa" | "unlock" | "delete") =>
      what === "delete" ? api.delete<void>(`/users/${user.id}`) : api.post<void>(`/users/${user.id}/${what}`),
    onSuccess: (_, what) => {
      client.invalidateQueries({ queryKey: ["users"] })
      toast.success(
        what === "delete" ? `Benutzer „${user.username}“ gelöscht.`
          : what === "unlock" ? "Sperre aufgehoben." : "Zwei-Faktor-Anmeldung zurückgesetzt.",
      )
    },
    onError: (error) => toast.error(error.message),
  })

  function confirmThen(text: string, what: "reset-2fa" | "delete") {
    if (window.confirm(text)) action.mutate(what)
  }

  return (
    <TableRow className={user.active ? undefined : "opacity-60"}>
      <TableCell className="pl-4">
        <div className="flex items-center gap-2">
          <UserRound className="size-4 shrink-0 text-muted-foreground" />
          <div className="grid">
            <span className="font-medium">
              {user.display_name || user.username}
              {self && <span className="ml-1 text-xs font-normal text-muted-foreground">(du)</span>}
            </span>
            <span className="text-xs text-muted-foreground">
              {user.username}
              {user.email && ` · ${user.email}`}
            </span>
          </div>
        </div>
      </TableCell>
      <TableCell className="text-sm">{user.role_label}</TableCell>
      <TableCell>
        <div className="flex flex-wrap gap-1">
          {!user.active && <Pill tone="muted">deaktiviert</Pill>}
          {user.locked && <Pill tone="error"><Lock /> gesperrt</Pill>}
          {user.two_factor ? (
            <Pill tone="ok"><ShieldCheck /> 2FA</Pill>
          ) : user.two_factor_required ? (
            <Pill tone="warn">2FA fehlt</Pill>
          ) : (
            <Pill tone="muted">ohne 2FA</Pill>
          )}
        </div>
      </TableCell>
      <TableCell className="hidden text-sm text-muted-foreground md:table-cell">
        {formatDateTime(user.last_login_at)}
      </TableCell>
      <TableCell className="pr-4">
        <div className="flex justify-end gap-1">
          <Button size="icon" variant="ghost" title="Bearbeiten" onClick={onEdit}><Pencil /></Button>
          <Button size="icon" variant="ghost" title="Passwort setzen" onClick={onPassword}><KeyRound /></Button>
          {user.locked && (
            <Button size="icon" variant="ghost" title="Entsperren" onClick={() => action.mutate("unlock")}><Lock /></Button>
          )}
          {user.two_factor && (
            <Button size="icon" variant="ghost" title="Zwei-Faktor-Anmeldung zurücksetzen"
              onClick={() => confirmThen(`Zwei-Faktor-Anmeldung von „${user.username}“ zurücksetzen? Der Benutzer wird abgemeldet und richtet sie neu ein.`, "reset-2fa")}>
              <ShieldOff />
            </Button>
          )}
          {!self && (
            <Button size="icon" variant="ghost" title="Löschen"
              onClick={() => confirmThen(`Benutzer „${user.username}“ löschen?`, "delete")}>
              {action.isPending ? <Loader2 className="animate-spin" /> : <Trash2 />}
            </Button>
          )}
        </div>
      </TableCell>
    </TableRow>
  )
}

function UserDialog({ roles, user, onClose }: { roles: Option[]; user: UserRow | null; onClose: () => void }) {
  const client = useQueryClient()
  const [username, setUsername] = useState("")
  const [name, setName] = useState(user?.display_name ?? "")
  const [email, setEmail] = useState(user?.email ?? "")
  const [role, setRole] = useState<Role>(user?.role ?? "operator")
  const [active, setActive] = useState(user?.active ?? true)
  const [password, setPassword] = useState("")
  const save = useMutation({
    mutationFn: () =>
      user
        ? api.put<UserRow>(`/users/${user.id}`, { display_name: name, email, role, active })
        : api.post<UserRow>("/users", { username, display_name: name, email, role, password }),
    onSuccess: () => {
      client.invalidateQueries({ queryKey: ["users"] })
      toast.success(user ? "Benutzer gespeichert." : "Benutzer angelegt.")
      onClose()
    },
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    save.mutate()
  }

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{user ? `Benutzer „${user.username}“` : "Benutzer anlegen"}</DialogTitle>
          <DialogDescription>
            {user ? "Rolle und Profil ändern." : "Das Passwort kann der Benutzer danach unter „Mein Konto“ ändern."}
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="grid gap-4">
          {!user && (
            <FormField id="user-name" label="Benutzername" required autoComplete="off" value={username}
              onChange={(e) => setUsername(e.target.value)} hint="Ohne Leerzeichen, z. B. vorname oder v.nachname." />
          )}
          <FormField id="user-display" label="Anzeigename" value={name} onChange={(e) => setName(e.target.value)} />
          <FormField id="user-email" label="E-Mail-Adresse" type="email" value={email}
            onChange={(e) => setEmail(e.target.value)} />
          <div className="grid gap-2">
            <Label htmlFor="user-role">Rolle</Label>
            <Select value={role} onValueChange={(v) => setRole(v as Role)}>
              <SelectTrigger id="user-role" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {roles.map((r) => (
                  <SelectItem key={r.value} value={String(r.value)}>{r.label}</SelectItem>
                ))}
              </SelectContent>
            </Select>
            <p className="text-xs text-muted-foreground">{ROLE_HINTS[role]}</p>
          </div>
          {user ? (
            <div className="flex items-center gap-3">
              <Switch id="user-active" checked={active} onCheckedChange={setActive} />
              <Label htmlFor="user-active">Aktiv (darf sich anmelden)</Label>
            </div>
          ) : (
            <FormField id="user-password" label="Passwort" type="password" autoComplete="new-password" required
              minLength={12} value={password} onChange={(e) => setPassword(e.target.value)} hint="Mindestens 12 Zeichen." />
          )}
          <FormError error={save.error} />
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose}>Abbrechen</Button>
            <Button type="submit" disabled={save.isPending}>
              {save.isPending && <Loader2 className="animate-spin" />} {user ? "Speichern" : "Anlegen"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function PasswordDialog({ user, onClose }: { user: UserRow; onClose: () => void }) {
  const [password, setPassword] = useState("")
  const save = useMutation({
    mutationFn: () => api.post<void>(`/users/${user.id}/password`, { password }),
    onSuccess: () => {
      toast.success("Passwort gesetzt. Sperre aufgehoben, Sitzungen des Benutzers beendet.")
      onClose()
    },
  })

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Passwort für „{user.username}“ setzen</DialogTitle>
          <DialogDescription>Hebt eine Sperre auf und beendet alle Sitzungen des Benutzers.</DialogDescription>
        </DialogHeader>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            save.mutate()
          }}
          className="grid gap-4"
        >
          <FormField id="reset-password" label="Neues Passwort" type="password" autoComplete="new-password" required
            minLength={12} value={password} onChange={(e) => setPassword(e.target.value)} />
          <FormError error={save.error} />
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose}>Abbrechen</Button>
            <Button type="submit" disabled={save.isPending}>
              {save.isPending && <Loader2 className="animate-spin" />} Setzen
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
