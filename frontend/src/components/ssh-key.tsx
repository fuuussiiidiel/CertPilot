import { Copy, KeyRound } from "lucide-react"
import { toast } from "sonner"

import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import type { SshKey } from "@/lib/types"

export function SshKeyCard({ sshKey, children }: { sshKey: SshKey; children?: React.ReactNode }) {
  async function copy() {
    try {
      await navigator.clipboard.writeText(sshKey.line)
      toast.success("Schlüssel kopiert.")
    } catch {
      toast.error("Kopieren nicht möglich – bitte von Hand markieren.")
    }
  }
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <KeyRound className="size-4 text-muted-foreground" /> SSH-Schlüssel von CertPilot
        </CardTitle>
        <CardDescription>
          {children ??
            "Diese Zeile auf dem Zielserver in ~certpilot/.ssh/authorized_keys eintragen. Damit meldet sich CertPilot an allen SSH-Zielen an."}
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        <div className="flex items-start gap-2">
          <code className="min-w-0 flex-1 rounded-md bg-muted px-3 py-2 font-mono text-xs break-all">{sshKey.line}</code>
          <Button variant="outline" size="icon" onClick={copy} aria-label="Kopieren" title="Kopieren">
            <Copy />
          </Button>
        </div>
        <p className="text-xs text-muted-foreground">
          Fingerabdruck: <span className="font-mono break-all">{sshKey.fingerprint}</span>
        </p>
      </CardContent>
    </Card>
  )
}
