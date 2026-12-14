import { ChevronRight } from "lucide-react"
import { Link } from "react-router"

import { AssignmentState } from "@/components/status"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { formatDateTime } from "@/lib/format"
import type { AssignmentSummary } from "@/lib/types"

/** Zuweisungen eines Zertifikats (show="target") oder eines Ziels (show="certificate"). */
export function AssignmentsTable({ rows, show }: { rows: AssignmentSummary[]; show: "target" | "certificate" }) {
  if (rows.length === 0)
    return <p className="px-4 py-6 text-center text-sm text-muted-foreground">Noch keine Zuweisungen.</p>
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead className="pl-4">{show === "target" ? "Ziel" : "Zertifikat"}</TableHead>
          <TableHead>Stand</TableHead>
          <TableHead className="hidden md:table-cell">Zuletzt</TableHead>
          <TableHead className="hidden lg:table-cell">Automatisch</TableHead>
          <TableHead className="w-10" />
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map((a) => (
          <TableRow key={a.id} className="cursor-pointer">
            <TableCell className="pl-4">
              <Link to={`/zuweisungen/${a.id}`} className="font-medium hover:underline">
                {show === "target" ? a.display_name : a.certificate_name}
              </Link>
              {show === "certificate" && a.label && <div className="text-xs text-muted-foreground">{a.label}</div>}
              {a.last_success === false && a.last_message && (
                <div className="max-w-md truncate text-xs text-destructive" title={a.last_message}>
                  {a.last_message}
                </div>
              )}
              {a.last_success !== false && a.check_ok === false && a.check_message && (
                <div className="max-w-md truncate text-xs text-destructive" title={a.check_message}>
                  {a.check_message}
                </div>
              )}
            </TableCell>
            <TableCell>
              <AssignmentState a={a} />
            </TableCell>
            <TableCell className="hidden text-sm text-muted-foreground md:table-cell">
              {formatDateTime(a.last_attempt_at)}
            </TableCell>
            <TableCell className="hidden text-sm lg:table-cell">{a.auto_deploy ? "ja" : "nein"}</TableCell>
            <TableCell className="pr-4 text-right">
              <Link to={`/zuweisungen/${a.id}`} aria-label="Öffnen" className="text-muted-foreground hover:text-foreground">
                <ChevronRight className="size-4" />
              </Link>
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}
