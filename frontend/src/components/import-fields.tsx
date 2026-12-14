import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"

/** Datei-Felder für den Import: PFX oder Zertifikat + Schlüssel (+ Kette). Werte liest FormData aus. */
export function ImportFields() {
  return (
    <div className="grid gap-5">
      <div className="grid gap-5 rounded-lg border p-4">
        <p className="text-sm font-medium">Variante 1: PEM- oder DER-Dateien</p>
        <div className="grid gap-2">
          <Label htmlFor="i-cert">Zertifikat (ggf. mit Kette)</Label>
          <Input id="i-cert" type="file" name="cert_file" accept=".pem,.crt,.cer,.der" />
        </div>
        <div className="grid gap-2">
          <Label htmlFor="i-key">Privater Schlüssel</Label>
          <Input id="i-key" type="file" name="key_file" accept=".pem,.key,.der" />
        </div>
        <div className="grid gap-2">
          <Label htmlFor="i-chain">Zwischenzertifikate (optional)</Label>
          <Input id="i-chain" type="file" name="chain_file" accept=".pem,.crt,.cer" />
        </div>
      </div>
      <div className="grid gap-2 rounded-lg border p-4">
        <p className="text-sm font-medium">Variante 2: PKCS#12 / PFX</p>
        <Label htmlFor="i-pfx" className="sr-only">PFX-Datei</Label>
        <Input id="i-pfx" type="file" name="pfx_file" accept=".pfx,.p12" />
      </div>
      <div className="grid gap-2">
        <Label htmlFor="i-pw">Passwort</Label>
        <Input id="i-pw" type="password" name="password" autoComplete="new-password" />
        <p className="text-xs text-muted-foreground">Nur nötig für eine PFX-Datei oder einen verschlüsselten Schlüssel.</p>
      </div>
    </div>
  )
}
