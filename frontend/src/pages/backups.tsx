import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Archive, Download, Loader2, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { toast } from "sonner";

import { DocLink } from "@/components/doc-link";
import { FormError } from "@/components/form-error";
import { PageHeader } from "@/components/page-header";
import { Notice } from "@/components/result-box";
import { Pill } from "@/components/status";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { api } from "@/lib/api";
import { formatBytes, formatDateTime } from "@/lib/format";
import type { BackupFile, BackupsResponse } from "@/lib/types";

const COMPOSE = "docker compose -f /home/certpilot/docker-compose.yml";

export function BackupsPage() {
  const client = useQueryClient();
  const query = useQuery({
    queryKey: ["backups"],
    queryFn: () => api.get<BackupsResponse>("/backups"),
  });
  const [toDelete, setToDelete] = useState<BackupFile | null>(null);
  const refresh = () => client.invalidateQueries({ queryKey: ["backups"] });

  const create = useMutation({
    mutationFn: () => api.post<BackupFile>("/backups"),
    onSuccess: (f) => {
      refresh();
      toast.success(`Sicherung ${f.name} erstellt.`);
    },
  });
  const download = useMutation({
    mutationFn: (name: string) => api.download(`/backups/${name}/download`, {}),
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (name: string) => api.delete(`/backups/${name}`),
    onSuccess: () => {
      refresh();
      setToDelete(null);
      toast.success("Sicherung gelöscht.");
    },
    onError: (e) => toast.error(e.message),
  });

  const data = query.data;
  return (
    <>
      <PageHeader
        title="Sicherung"
        description="Sicherungen der Datenbank mit allen Zertifikaten, Zielen, Zuweisungen, Benutzern und Einstellungen."
        actions={
          <>
            <DocLink path="sicherung.md" />
            <Button
              onClick={() => create.mutate()}
              disabled={create.isPending || data?.folder.ok === false}
            >
              {create.isPending ? (
                <Loader2 className="animate-spin" />
              ) : (
                <Plus />
              )}{" "}
              Jetzt sichern
            </Button>
          </>
        }
      />
      <div className="grid gap-6 lg:grid-cols-3">
        <Card className="gap-0 py-0 lg:col-span-2">
          <CardHeader className="border-b py-4">
            <CardTitle className="text-base">Vorhandene Sicherungen</CardTitle>
            <CardDescription>
              Ordner /home/certpilot/backups auf dem Docker-Host.{" "}
              {data &&
                (data.daily
                  ? `Täglich automatisch, die neuesten ${data.keep} automatischen bleiben erhalten.`
                  : "Automatische Sicherung ist ausgeschaltet.")}{" "}
              <Link to="/einstellungen" className="underline">
                Einstellungen
              </Link>
            </CardDescription>
          </CardHeader>
          {query.isPending && <Skeleton className="m-4 h-32" />}
          <FormError error={query.error ?? create.error} />
          {data && data.folder.detail && (
            <div className="p-4">
              <Notice tone="warn">{data.folder.detail}</Notice>
            </div>
          )}
          {data && data.files.length === 0 && data.folder.ok && (
            <p className="px-4 py-6 text-center text-sm text-muted-foreground">
              Noch keine Sicherungen.
            </p>
          )}
          {data && data.files.length > 0 && (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="pl-4">Datei</TableHead>
                  <TableHead>Erstellt</TableHead>
                  <TableHead className="hidden md:table-cell">Größe</TableHead>
                  <TableHead className="w-24" />
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.files.map((f) => (
                  <TableRow key={f.name}>
                    <TableCell className="pl-4">
                      <div className="font-mono text-xs">{f.name}</div>
                      <Pill
                        tone={f.automatic ? "muted" : "info"}
                        className="mt-1"
                      >
                        {f.automatic ? "automatisch" : "von Hand"}
                      </Pill>
                    </TableCell>
                    <TableCell className="text-sm">
                      {formatDateTime(f.created_at)}
                    </TableCell>
                    <TableCell className="hidden text-sm md:table-cell">
                      {formatBytes(f.size)}
                    </TableCell>
                    <TableCell className="pr-4 text-right whitespace-nowrap">
                      <Button
                        variant="ghost"
                        size="icon"
                        aria-label="Herunterladen"
                        disabled={download.isPending}
                        onClick={() => download.mutate(f.name)}
                      >
                        <Download />
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon"
                        aria-label="Löschen"
                        onClick={() => setToDelete(f)}
                      >
                        <Trash2 />
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Archive className="size-4" /> Wiederherstellen
            </CardTitle>
            <CardDescription>
              Ersetzt alle Daten. Geht deshalb nur auf dem Docker-Host.
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-3 text-sm">
            <p>
              Als root auf dem Docker-Host, DATEI durch den Dateinamen ersetzen:
            </p>
            <pre className="overflow-x-auto rounded-md bg-muted p-3 font-mono text-xs whitespace-pre-wrap break-all">
              {`${COMPOSE} stop app && ${COMPOSE} run --rm app certpilot sicherung-einspielen DATEI; ${COMPOSE} start app`}
            </pre>
            <p className="text-muted-foreground">
              Zugangsdaten und private Schlüssel sind in der Sicherung
              verschlüsselt. Zum Einspielen muss in der .env derselbe
              Hauptschlüssel (CERTPILOT_SECRET_KEY) stehen wie bei der Sicherung
              – ihn daher getrennt aufbewahren, z. B. im Passwortmanager.
            </p>
            <p className="text-muted-foreground">
              Die Datei (.json.gz) ist gepackt und nicht zum Lesen gedacht. Was
              drinsteht und wie das Einspielen genau abläuft:{" "}
              <Link
                to="/hilfe/sicherung.md#was-in-der-sicherung-steckt"
                className="underline"
              >
                Anleitung
              </Link>
              .
            </p>
            <p className="text-muted-foreground">
              Sicherungen enthalten Passwort-Hashes und verschlüsselte
              Schlüssel: nur an einem geschützten Ort ablegen.
            </p>
          </CardContent>
        </Card>
      </div>

      <AlertDialog
        open={toDelete !== null}
        onOpenChange={(open) => !open && setToDelete(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Sicherung löschen?</AlertDialogTitle>
            <AlertDialogDescription>
              {toDelete?.name} wird endgültig gelöscht.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Abbrechen</AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                e.preventDefault();
                if (toDelete) remove.mutate(toDelete.name);
              }}
              disabled={remove.isPending}
            >
              Löschen
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
