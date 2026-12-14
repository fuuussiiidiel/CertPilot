import { Link } from "react-router"

import { Button } from "@/components/ui/button"

export function NotFoundPage() {
  return (
    <div className="flex flex-col items-center gap-4 py-24 text-center">
      <p className="text-5xl font-semibold text-muted-foreground">404</p>
      <p className="text-muted-foreground">Diese Seite gibt es nicht.</p>
      <Button asChild variant="outline">
        <Link to="/">Zur Übersicht</Link>
      </Button>
    </div>
  )
}
