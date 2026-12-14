import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useNavigate } from "react-router"
import { toast } from "sonner"

import { type AcmeValues, CertificateForm } from "@/components/certificate-form"
import { PageHeader } from "@/components/page-header"
import { Card, CardContent } from "@/components/ui/card"
import { api } from "@/lib/api"
import type { CertificateDetail } from "@/lib/types"

export function CertificateNewPage() {
  const navigate = useNavigate()
  const client = useQueryClient()
  const create = useMutation({
    mutationFn: (values: AcmeValues) => api.post<CertificateDetail>("/certificates", values),
    onSuccess: (cert) => {
      client.invalidateQueries({ queryKey: ["certificates"] })
      client.invalidateQueries({ queryKey: ["overview"] })
      toast.success(cert.running ? "Angelegt – Ausstellung läuft." : "Zertifikat angelegt.")
      navigate(`/zertifikate/${cert.id}`)
    },
  })

  return (
    <>
      <PageHeader title="Zertifikat anlegen" description="CertPilot holt es über die DNS-Prüfung bei Let's Encrypt." />
      <Card className="max-w-2xl">
        <CardContent>
          <CertificateForm submitLabel="Anlegen" pending={create.isPending} error={create.error} onSubmit={(v) => create.mutate(v)} />
        </CardContent>
      </Card>
    </>
  )
}
