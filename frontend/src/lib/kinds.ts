import type { ModuleKind } from "@/lib/types"

/** Ziele und DNS-Zugänge funktionieren gleich; hier stehen nur die Unterschiede. */
export const KINDS: Record<
  ModuleKind,
  { path: string; api: string; title: string; singular: string; add: string; intro: string; empty: string }
> = {
  target: {
    path: "/ziele",
    api: "/targets",
    title: "Ziele",
    singular: "Ziel",
    add: "Ziel hinzufügen",
    intro: "Systeme, die Zertifikate bekommen. Welches Zertifikat wohin geht, legen die Zuweisungen beim Zertifikat fest.",
    empty: "Noch keine Ziele.",
  },
  dns: {
    path: "/dns",
    api: "/dns",
    title: "DNS-Zugänge",
    singular: "DNS-Zugang",
    add: "DNS-Zugang hinzufügen",
    intro:
      "Zugänge zu DNS-Anbietern. CertPilot nutzt sie, um bei Let's Encrypt nachzuweisen, dass die Domain dir gehört (DNS-01).",
    empty: "Noch keine DNS-Zugänge.",
  },
}
