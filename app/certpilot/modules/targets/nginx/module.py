"""Zielmodul „nginx (SSH)“: Zertifikat per SSH auf einen nginx-Server, Konfiguration testen, neu laden.

Vor dem Neuladen läuft immer „nginx -t“. Schlägt der Test fehl, werden die
alten Dateien wiederhergestellt.

In der nginx-Konfiguration einmalig auf die Dateien verweisen, z. B.
    ssl_certificate     /etc/ssl/certpilot/example.org/fullchain.pem;
    ssl_certificate_key /etc/ssl/certpilot/example.org/privkey.pem;

Doku: docs/module/nginx.md
"""

from certpilot.modules.common.ssh_target import SshAssignment, SshConfig, SshTargetBase, sudo
from certpilot.modules.fields import field


class Config(SshConfig):
    configtest_command: str = field("Befehl: Konfiguration testen", default="nginx -t", min_length=1,
                                    admin_only=True)
    reload_command: str = field("Befehl: nginx neu laden", default="systemctl reload nginx", min_length=1,
                                admin_only=True)


class Module(SshTargetBase):
    name = "nginx (SSH)"
    description = ("Kopiert das Zertifikat per SSH auf einen nginx-Server, testet die Konfiguration und "
                   "lädt nginx neu. Prüft danach per TLS.")
    version = "1.0"
    docs = "module/nginx.md"
    Config = Config
    Assignment = SshAssignment
    # Test und Neuladen brauchen root: ohne sudo nur als root anmelden.
    needs_root = True

    def commands(self, assignment: SshAssignment) -> list[tuple[str, str, bool]]:
        return [
            ("Konfigurationstest", sudo(self.config.use_sudo, self.config.configtest_command), True),
            ("nginx neu laden", sudo(self.config.use_sudo, self.config.reload_command), False),
        ]

    def connection_checks(self) -> list[tuple[str, str]]:
        return [("Konfigurationstest", sudo(self.config.use_sudo, self.config.configtest_command))]
