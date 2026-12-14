"""Zielmodul „Apache (SSH)“: Zertifikat per SSH auf einen Apache-Server, Konfiguration testen, neu laden.

Vor dem Neuladen läuft immer „apache2ctl configtest“. Schlägt der Test fehl,
werden die alten Dateien wiederhergestellt; ein Apache mit kaputter
Konfiguration wird also nie neu geladen.

In der Apache-Konfiguration einmalig auf die Dateien verweisen, z. B.
    SSLCertificateFile    /etc/ssl/certpilot/example.org/fullchain.pem
    SSLCertificateKeyFile /etc/ssl/certpilot/example.org/privkey.pem

Doku: docs/module/apache.md
"""

from certpilot.modules.common.ssh_target import SshAssignment, SshConfig, SshTargetBase, sudo
from certpilot.modules.fields import field


class Config(SshConfig):
    configtest_command: str = field("Befehl: Konfiguration testen", "Debian/Ubuntu: apache2ctl configtest; "
                                    "RHEL/Alma/Rocky: apachectl configtest", default="apache2ctl configtest",
                                    min_length=1, admin_only=True)
    reload_command: str = field("Befehl: Apache neu laden", "Debian/Ubuntu: systemctl reload apache2; "
                                "RHEL/Alma/Rocky: systemctl reload httpd", default="systemctl reload apache2",
                                min_length=1, admin_only=True)


class Module(SshTargetBase):
    name = "Apache (SSH)"
    description = ("Kopiert das Zertifikat per SSH auf einen Apache-Server, testet die Konfiguration und "
                   "lädt Apache neu. Prüft danach per TLS.")
    version = "1.0"
    docs = "module/apache.md"
    Config = Config
    Assignment = SshAssignment
    # Test und Neuladen brauchen root: ohne sudo nur als root anmelden.
    needs_root = True

    def commands(self, assignment: SshAssignment) -> list[tuple[str, str, bool]]:
        return [
            ("Konfigurationstest", sudo(self.config.use_sudo, self.config.configtest_command), True),
            ("Apache neu laden", sudo(self.config.use_sudo, self.config.reload_command), False),
        ]

    def connection_checks(self) -> list[tuple[str, str]]:
        return [("Konfigurationstest", sudo(self.config.use_sudo, self.config.configtest_command))]
