"""Einrichtungsskript für SSH-Ziele: einmal als root auf dem Zielserver einfügen.

Das Skript richtet alles ein, was CertPilot auf dem Server braucht:
  - Benutzer anlegen (falls nicht root)
  - Grundordner für Zertifikate (z. B. /etc/ssl/certpilot), Eigentümer der Benutzer
  - fehlende Zielordner der vorhandenen Zuweisungen
  - SSH-Schlüssel von CertPilot in authorized_keys
  - Mitgliedschaft in den Gruppen für Schlüsseldateien
  - sudo-Regel genau für die Befehle, die CertPilot mit „sudo -n“ aufruft
Am Ende gibt es die Fingerabdrücke der Server-Schlüssel aus (zum Vergleich
mit „Verbindung testen“) und „Eingerichtet“.

Das Skript läuft in einer Subshell mit „set -e“: Bei einem Fehler bricht nur
das Skript ab, nicht die SSH-Sitzung. Es lässt sich gefahrlos mehrfach
ausführen (z. B. nach neuen Zuweisungen mit eigenen sudo-Befehlen).
"""

import posixpath
import re
import shlex

BASE_DIR = "/etc/ssl/certpilot"
SUDOERS_DIR = "/etc/sudoers.d"
# Teile einer Befehlszeile, die nacheinander laufen („a && b“, „a; b“, „a || b“)
_SPLIT = re.compile(r"\s*(?:&&|\|\||;)\s*")
# Zeichen, die in einer sudo-Regel nicht sicher abbildbar sind
_UNSAFE = re.compile(r"[\"'`$*?<>|&;(){}\[\]\\!#~]")


def sudo_commands(command_lines: list[str]) -> tuple[list[str], list[str]]:
    """Befehle, die mit „sudo -n“ laufen, ohne das „sudo -n“.

    Rückgabe: (für die sudo-Regel geeignet, nicht automatisch abbildbar).
    """
    usable, manual = [], []
    for line in command_lines:
        for part in _SPLIT.split(line.strip()):
            if not part.startswith("sudo -n "):
                continue
            command = part[len("sudo -n "):].strip()
            if not command:
                continue
            target = manual if _UNSAFE.search(command) else usable
            if command not in target:
                target.append(command)
    return usable, manual


def _sudoers_args(args: list[str]) -> str:
    # In sudoers haben , : = und \ eine Bedeutung und werden maskiert.
    return " ".join(re.sub(r"([,:=\\])", r"\\\1", a) for a in args)


def build_script(*, username: str, public_key_line: str, directories: list[str], groups: list[str],
                 commands: list[str], manual_commands: list[str], name: str,
                 plain_commands: list[str] | None = None) -> str:
    """Erzeugt das Skript.

    commands: Befehle ohne „sudo -n“, z. B. „systemctl reload apache2“.
    plain_commands: Befehle, die ohne sudo laufen. Meldet sich CertPilot nicht als root an,
          weist das Skript darauf hin, dass der Benutzer sie selbst ausführen dürfen muss.
    name: Teil des Dateinamens der sudo-Regel (/etc/sudoers.d/certpilot-<name>), damit
          mehrere Ziele auf demselben Server sich nicht gegenseitig überschreiben.
    """
    sudoers_file = f"{SUDOERS_DIR}/certpilot-{re.sub(r'[^a-z0-9_-]', '_', name.lower())}"
    root = username == "root"
    q = shlex.quote
    lines = [
        "# CertPilot: Server einrichten. Als root in die Shell einfügen.",
        "(",
        "set -e",
        f"U={q(username)}",
    ]
    if not root:
        lines.append('id -u "$U" >/dev/null 2>&1 || useradd -m -s /bin/bash "$U"')
    lines += [
        'H=$(getent passwd "$U" | cut -d: -f6)',
        'install -d -o "$U" -g "$(id -gn "$U")" -m 700 "$H/.ssh"',
        f"K={q(public_key_line)}",
        'touch "$H/.ssh/authorized_keys"',
        'grep -qxF "$K" "$H/.ssh/authorized_keys" || echo "$K" >> "$H/.ssh/authorized_keys"',
        'chown "$U": "$H/.ssh/authorized_keys" && chmod 600 "$H/.ssh/authorized_keys"',
        f'install -d -o "$U" -g "$(id -gn "$U")" -m 750 {q(BASE_DIR)}',
    ]
    for directory in directories:
        if directory.rstrip("/") == BASE_DIR or directory.startswith(BASE_DIR + "/"):
            continue  # legt CertPilot unterhalb des Grundordners selbst an
        d = q(directory.rstrip("/"))
        lines.append(f'[ -d {d} ] || install -d -o "$U" -g "$(id -gn "$U")" -m 750 {d}')
    for group in groups:
        lines.append(f'getent group {q(group)} >/dev/null && usermod -aG {q(group)} "$U" '
                     f'|| echo "Hinweis: Gruppe {group} gibt es nicht."')
    if commands and not root:
        lines.append('command -v sudo >/dev/null || { echo "sudo ist nicht installiert (z. B. apt install sudo)."; exit 1; }')
        lines.append("R=")
        for command in commands:
            program, *args = shlex.split(command)
            if posixpath.isabs(program):
                lines.append(f"P={q(program)}")
            else:
                lines.append(f'P=$(command -v {q(program)}) || {{ echo "{program} nicht gefunden."; exit 1; }}')
            rest = (" " + _sudoers_args(args)) if args else ""
            lines.append(f'R="${{R:+$R, }}$P{rest}"')
        lines += [
            f'echo "$U ALL=(root) NOPASSWD: $R" > {sudoers_file}.neu',
            f"chmod 440 {sudoers_file}.neu",
            f'visudo -cqf {sudoers_file}.neu || {{ rm -f {sudoers_file}.neu; echo "sudo-Regel ungültig."; exit 1; }}',
            f"mv {sudoers_file}.neu {sudoers_file}",
            'echo "sudo erlaubt für $U: $R"',
        ]
    for command in manual_commands:
        lines.append(f"echo {q('Hinweis: sudo-Regel für diesen Befehl bitte von Hand anlegen: ' + command)}")
    if root:
        lines.append("sshd -T 2>/dev/null | grep -qix 'permitrootlogin no' && echo " + q(
            "Hinweis: Der SSH-Server verbietet die Anmeldung als root (PermitRootLogin no). In "
            "/etc/ssh/sshd_config „PermitRootLogin prohibit-password“ setzen (nur mit Schlüssel) und "
            "„systemctl reload ssh“.") + " || true")
    if plain_commands and not root:
        lines.append(f"echo {q('Hinweis: Ohne sudo laufen diese Befehle als ' + username + ' und brauchen dafür eigene Rechte '
                                 '(sonst als Benutzer root anmelden oder sudo verwenden): ' + ', '.join(plain_commands))}")
    lines += [
        'echo "Server-Schlüssel (mit „Verbindung testen“ in CertPilot vergleichen):"',
        'for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$f"; done',
        ') && echo "✔ CertPilot: Server eingerichtet." || echo "✘ CertPilot: Einrichtung fehlgeschlagen (siehe oben)."',
    ]
    return "\n".join(lines) + "\n"
