import { Loader2, Trash2 } from "lucide-react"
import { useState, type ReactNode } from "react"
import { toast } from "sonner"

import { FormError } from "@/components/form-error"
import {
  AlertDialog,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog"
import { Button } from "@/components/ui/button"
import type { RemovalReport } from "@/lib/types"

/**
 * Löschen mit Rückfrage. Gibt es Zuweisungen, deren Dateien CertPilot vom Ziel
 * entfernen kann (cleanupCount > 0), fragt der Dialog, ob das mit passieren soll.
 */
export function DeleteDialog({
  title,
  description,
  cleanupCount = 0,
  pending,
  error,
  onConfirm,
}: {
  title: string
  description: ReactNode
  cleanupCount?: number
  pending: boolean
  error: Error | null
  onConfirm: (removeFiles: boolean) => void
}) {
  const [open, setOpen] = useState(false)
  const [choice, setChoice] = useState<boolean | null>(null)

  function confirm(removeFiles: boolean) {
    setChoice(removeFiles)
    onConfirm(removeFiles)
  }

  return (
    <AlertDialog open={open} onOpenChange={(next) => !pending && setOpen(next)}>
      <AlertDialogTrigger asChild>
        <Button variant="outline">
          <Trash2 /> Löschen
        </Button>
      </AlertDialogTrigger>
      <AlertDialogContent className="sm:max-w-lg">
        <AlertDialogHeader>
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription asChild>
            <div className="grid gap-3">
              <div>{description}</div>
              {cleanupCount > 0 && (
                <>
                  <p>
                    Sollen auch die Zertifikatsdateien auf {cleanupCount === 1 ? "dem Ziel" : `den Zielen (${cleanupCount} Zuweisungen)`}{" "}
                    gelöscht werden? CertPilot entfernt nur die eigenen Dateien und den Zielordner, wenn er danach leer ist.
                    Andere Dateien bleiben liegen.
                  </p>
                  <p className="rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-amber-900 dark:text-amber-200">
                    Verweist ein Dienst (z. B. Apache oder nginx) noch auf diese Dateien, vorher seine Konfiguration
                    anpassen. Sonst startet er beim nächsten Neuladen nicht.
                  </p>
                </>
              )}
            </div>
          </AlertDialogDescription>
        </AlertDialogHeader>
        <FormError error={error} />
        <AlertDialogFooter>
          <Button variant="outline" onClick={() => setOpen(false)} disabled={pending}>
            Abbrechen
          </Button>
          {cleanupCount > 0 ? (
            <>
              <Button variant="outline" onClick={() => confirm(false)} disabled={pending}>
                {pending && choice === false && <Loader2 className="animate-spin" />} Dateien behalten
              </Button>
              <Button variant="destructive" onClick={() => confirm(true)} disabled={pending}>
                {pending && choice === true && <Loader2 className="animate-spin" />} Auch Dateien löschen
              </Button>
            </>
          ) : (
            <Button variant="destructive" onClick={() => confirm(false)} disabled={pending}>
              {pending && <Loader2 className="animate-spin" />} Löschen
            </Button>
          )}
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}

/** Erfolgsmeldung nach dem Löschen, mit dem, was auf den Zielen entfernt wurde. */
export function removedToast(text: string, report: RemovalReport | undefined) {
  toast.success(text, report?.message ? { description: report.message, duration: 10_000 } : undefined)
}
