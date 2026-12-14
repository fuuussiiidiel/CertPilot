"""Modulsystem von CertPilot.

Arten von Modulen (je ein Unterordner):
    dns/      DNS-Anbieter für die ACME-Prüfung DNS-01 (z. B. IONOS, OVH)
    targets/  Ziele, an die Zertifikate verteilt werden (z. B. Apache, Securepoint)

Jedes Modul ist ein eigener Ordner. Ordner, deren Name mit "_" beginnt
(z. B. _vorlage), werden nicht geladen. Anleitung: docs/neues-modul.md
"""
