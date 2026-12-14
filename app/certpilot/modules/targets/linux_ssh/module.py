"""Zielmodul „Linux-Server (SSH)“: Zertifikatsdateien per SSH auf einen beliebigen Linux-Server.

Für alle Dienste, die ihre Zertifikate aus Dateien lesen (Postfix, Dovecot,
Proxmox, HAProxy, eigene Anwendungen …). Welche Befehle danach laufen,
legt jede Zuweisung selbst fest. Für Apache und nginx gibt es eigene Module
mit passenden Voreinstellungen.

Doku: docs/module/linux-ssh.md
"""

from certpilot.modules.common.ssh_target import SshAssignment, SshConfig, SshTargetBase, sudo
from certpilot.modules.fields import field


class Assignment(SshAssignment):
    check_command: str = field(
        "Prüfbefehl", "Optional. Läuft nach dem Schreiben und auch im Trockenlauf, darf also nichts "
        "verändern, z. B. „postfix check“. Schlägt er fehl, wird der alte Stand wiederhergestellt. "
        "„sudo -n“ setzt CertPilot selbst davor, wenn beim Ziel „Befehle mit sudo ausführen“ an ist.",
        default="", admin_only=True)
    reload_command: str = field(
        "Befehl nach dem Verteilen", "Optional, z. B. „systemctl reload postfix“. Läuft nach dem "
        "Prüfbefehl, nicht im Trockenlauf. sudo wie beim Prüfbefehl.", default="", admin_only=True)


class Module(SshTargetBase):
    name = "Linux-Server (SSH)"
    description = ("Kopiert Zertifikatsdateien per SSH auf einen Linux-Server und führt danach frei "
                   "wählbare Befehle aus (z. B. Dienst neu laden).")
    version = "1.0"
    docs = "module/linux-ssh.md"
    Config = SshConfig
    Assignment = Assignment

    def commands(self, assignment: Assignment) -> list[tuple[str, str, bool]]:
        result = []
        if assignment.check_command.strip():
            result.append(("Prüfbefehl", sudo(self.config.use_sudo, assignment.check_command), True))
        if assignment.reload_command.strip():
            result.append(("Befehl nach dem Verteilen", sudo(self.config.use_sudo, assignment.reload_command), False))
        return result
