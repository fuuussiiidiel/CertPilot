// Angaben für die Über-Seite und die Fußzeilen.
export const COPYRIGHT_HOLDER = "Sebastian Stangneth"
export const COPYRIGHT_SINCE = 2026
export const LICENSE_TEXT =
  "Freie Software unter der GNU Affero General Public License Version 3 (AGPL-3.0-only) " +
  "mit Zusatzbedingung nach § 7(b): Der Urhebervermerk muss in der Navigation und auf dieser Seite sichtbar bleiben. " +
  "Vollständiger Text in der Datei LICENSE."

export function copyrightLine(now = new Date()): string {
  const year = now.getFullYear()
  const years = year > COPYRIGHT_SINCE ? `${COPYRIGHT_SINCE}–${year}` : String(COPYRIGHT_SINCE)
  return `© ${years} ${COPYRIGHT_HOLDER}`
}

/**
 * Verwendete Open-Source-Bausteine mit Version und Lizenz. Muss zur Tabelle
 * „Fremdkomponenten“ in der README passen (pyproject.toml, package.json, Dockerfile).
 */
export const COMPONENTS: { name: string; version: string; license: string; part: "Server" | "Oberfläche" }[] = [
  { name: "lego (ACME-Client)", version: "4.35.2", license: "MIT", part: "Server" },
  { name: "PostgreSQL", version: "18", license: "PostgreSQL License", part: "Server" },
  { name: "Python", version: "3.13", license: "PSF License", part: "Server" },
  { name: "FastAPI", version: "0.168.0", license: "MIT", part: "Server" },
  { name: "Starlette", version: "1.10.0", license: "BSD-3-Clause", part: "Server" },
  { name: "Uvicorn", version: "0.56.0", license: "BSD-3-Clause", part: "Server" },
  { name: "Pydantic / pydantic-settings", version: "2.14.4 / 2.16.4", license: "MIT", part: "Server" },
  { name: "SQLAlchemy", version: "2.1.10", license: "MIT", part: "Server" },
  { name: "Alembic", version: "1.20.1", license: "MIT", part: "Server" },
  { name: "psycopg", version: "3.3.10", license: "LGPL-3.0", part: "Server" },
  { name: "argon2-cffi", version: "25.1.0", license: "MIT", part: "Server" },
  { name: "cryptography", version: "51.0.1", license: "Apache-2.0 / BSD", part: "Server" },
  { name: "Paramiko", version: "5.1.0", license: "LGPL-2.1", part: "Server" },
  { name: "bcrypt · PyNaCl · Invoke", version: "5.1.0 · 1.6.2 · 3.0.3", license: "Apache-2.0 / BSD", part: "Server" },
  { name: "python-multipart", version: "0.0.34", license: "Apache-2.0", part: "Server" },
  { name: "markdown-it-py", version: "4.3.0", license: "MIT", part: "Server" },
  { name: "segno", version: "1.6.6", license: "BSD-3-Clause", part: "Server" },
  { name: "pypsrp", version: "0.9.1", license: "MIT", part: "Server" },
  { name: "pyspnego", version: "0.13.0", license: "MIT", part: "Server" },
  { name: "python-gssapi · pykrb5", version: "1.12.0 · 0.10.0", license: "ISC / MIT", part: "Server" },
  { name: "Requests · urllib3 · idna · charset-normalizer · certifi", version: "2.34.2 · 2.8.0 · 3.22 · 3.5.3 · 2026.11.20", license: "Apache-2.0 / MIT / BSD / MPL-2.0", part: "Server" },
  { name: "MIT Kerberos (libkrb5)", version: "1.21", license: "MIT", part: "Server" },
  { name: "React", version: "19.3.1", license: "MIT", part: "Oberfläche" },
  { name: "React Router", version: "7.18.5", license: "MIT", part: "Oberfläche" },
  { name: "TanStack Query", version: "5.107.1", license: "MIT", part: "Oberfläche" },
  { name: "Tailwind CSS", version: "4.3.5", license: "MIT", part: "Oberfläche" },
  { name: "shadcn/ui · Radix UI", version: "1.8.1", license: "MIT", part: "Oberfläche" },
  { name: "Lucide Icons", version: "1.70.0", license: "ISC", part: "Oberfläche" },
  { name: "Sonner · next-themes", version: "2.0.8 · 0.4.6", license: "MIT", part: "Oberfläche" },
  { name: "class-variance-authority · clsx · tailwind-merge", version: "0.7.1 · 2.1.1 · 3.7.0", license: "Apache-2.0 / MIT", part: "Oberfläche" },
  { name: "Node.js (nur Image-Bau)", version: "22", license: "MIT", part: "Oberfläche" },
  { name: "Vite · TypeScript", version: "8.3.6 · 5.9.3", license: "MIT / Apache-2.0", part: "Oberfläche" },
]
