import { BookOpen } from "lucide-react"
import { Link } from "react-router"

import { Button } from "@/components/ui/button"

/** Verweis auf eine Seite der Dokumentation (docs/<pfad>). */
export function DocLink({ path, label = "Anleitung" }: { path: string; label?: string }) {
  if (!path) return null
  return (
    <Button asChild variant="outline">
      <Link to={`/hilfe/${path}`}>
        <BookOpen /> {label}
      </Link>
    </Button>
  )
}
