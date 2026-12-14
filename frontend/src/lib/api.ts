// Schlanker Wrapper um fetch: JSON, Fehlertexte vom Backend, CSRF-Header für ändernde Aufrufe.

export class ApiError extends Error {
  status: number
  /** Meldungen je Feld (HTTP 422 bei Formularen aus Modulfeldern). */
  fields: Record<string, string>
  constructor(status: number, message: string, fields: Record<string, string> = {}) {
    super(message)
    this.status = status
    this.fields = fields
  }
}

const CSRF_HEADER = "X-CertPilot-Request"

async function send(method: string, path: string, body?: BodyInit, contentType?: string): Promise<Response> {
  const headers: Record<string, string> = { Accept: "application/json" }
  if (method !== "GET") headers[CSRF_HEADER] = "1"
  if (contentType) headers["Content-Type"] = contentType
  const response = await fetch(`/api${path}`, { method, headers, credentials: "same-origin", body })
  if (!response.ok) {
    const data = await response.json().catch(() => null)
    throw new ApiError(response.status, errorMessage(data) ?? `Fehler ${response.status}`, fieldErrors(data))
  }
  return response
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const response = await send(
    method,
    path,
    body === undefined ? undefined : JSON.stringify(body),
    body === undefined ? undefined : "application/json",
  )
  if (response.status === 204) return undefined as T
  return (await response.json()) as T
}

function fieldErrors(data: unknown): Record<string, string> {
  if (data && typeof data === "object" && "fields" in data && typeof data.fields === "object" && data.fields)
    return data.fields as Record<string, string>
  return {}
}

function errorMessage(data: unknown): string | null {
  if (!data || typeof data !== "object" || !("detail" in data)) return null
  const detail = (data as { detail: unknown }).detail
  if (typeof detail === "string") return detail
  if (Array.isArray(detail)) {
    // Validierungsfehler von FastAPI/pydantic
    return detail.map((d) => translate(d?.msg)).join(" · ")
  }
  return null
}

function translate(msg: unknown): string {
  const text = String(msg ?? "")
  if (text.includes("Field required")) return "Pflichtfeld fehlt"
  if (text.includes("valid integer")) return "Bitte eine ganze Zahl eingeben"
  return text
}

/** Formular mit Dateien senden (multipart/form-data). */
async function upload<T>(path: string, form: FormData): Promise<T> {
  const response = await send("POST", path, form)
  return (await response.json()) as T
}

/** Datei per POST abrufen und im Browser speichern (Dateiname aus Content-Disposition). */
async function download(path: string, body: unknown): Promise<void> {
  const response = await send("POST", path, JSON.stringify(body), "application/json")
  const disposition = response.headers.get("Content-Disposition") ?? ""
  const filename = /filename="([^"]+)"/.exec(disposition)?.[1] ?? "download"
  const url = URL.createObjectURL(await response.blob())
  const link = document.createElement("a")
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export const api = {
  upload,
  download,
  get: <T>(path: string) => request<T>("GET", path),
  post: <T>(path: string, body?: unknown) => request<T>("POST", path, body ?? {}),
  put: <T>(path: string, body: unknown) => request<T>("PUT", path, body),
  delete: <T>(path: string) => request<T>("DELETE", path),
}
