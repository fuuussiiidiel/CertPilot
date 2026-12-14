import { useMutation, useQueryClient } from "@tanstack/react-query"
import { Loader2 } from "lucide-react"
import type { FormEvent } from "react"
import { useNavigate } from "react-router"
import { toast } from "sonner"

import { FormError } from "@/components/form-error"
import { ImportFields } from "@/components/import-fields"
import { PageHeader } from "@/components/page-header"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { api } from "@/lib/api"
import type { CertificateDetail } from "@/lib/types"

export function CertificateImportPage() {
  const navigate = useNavigate()
  const client = useQueryClient()
  const upload = useMutation({
    mutationFn: (form: FormData) => api.upload<CertificateDetail>("/certificates/import", form),
    onSuccess: (cert) => {
      client.invalidateQueries({ queryKey: ["certificates"] })
      client.invalidateQueries({ queryKey: ["overview"] })
      toast.success("Zertifikat importiert.")
      navigate(`/zertifikate/${cert.id}`)
    },
  })

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    upload.mutate(new FormData(event.currentTarget))
  }

  return (
    <>
      <PageHeader
        title="Zertifikat importieren"
        description="Ein vorhandenes Zertifikat (z. B. von einem anderen Anbieter) aufnehmen und verteilen. Es wird nicht automatisch erneuert."
      />
      <Card className="max-w-2xl">
        <CardContent>
          <form onSubmit={submit} className="grid gap-5">
            <div className="grid gap-2">
              <Label htmlFor="i-name">
                Name <span className="text-destructive">*</span>
              </Label>
              <Input id="i-name" name="name" required placeholder="z. B. Intern example.org" />
            </div>
            <ImportFields />
            <FormError error={upload.error} />
            <div>
              <Button type="submit" disabled={upload.isPending}>
                {upload.isPending && <Loader2 className="animate-spin" />}
                Importieren
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>
    </>
  )
}
