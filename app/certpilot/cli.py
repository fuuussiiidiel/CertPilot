"""Kommandozeile von CertPilot.

Im Container aufrufbar, z. B.:
    docker compose -f /home/certpilot/docker-compose.yml exec app certpilot benutzer-anlegen admin

Befehle:
    serve                     Datenbank migrieren und Weboberfläche starten (Standard im Container)
    migrate                   Nur das Datenbankschema auf den neuesten Stand bringen
    benutzer-anlegen NAME     Neuen Benutzer für die Weboberfläche anlegen
    benutzer-liste            Alle Benutzer mit Rolle und Zustand anzeigen
    passwort-setzen NAME      Passwort neu setzen (z. B. vergessen) und Sperre aufheben
    2fa-zuruecksetzen NAME    Zwei-Faktor-Anmeldung entfernen (z. B. Handy verloren)
    sicherung-erstellen       Sicherung der Datenbank nach /backups schreiben
    sicherung-einspielen DATEI  Sicherung einspielen (ersetzt alle Daten)
"""

import argparse
import getpass
import logging
import sys

from certpilot.core import auth


def _ask_new_password() -> str:
    password = getpass.getpass("Neues Passwort: ")
    if password != getpass.getpass("Neues Passwort wiederholen: "):
        sys.exit("Die Passwörter stimmen nicht überein.")
    return password


def cmd_migrate(_args) -> None:
    from certpilot.db.migrate import upgrade_to_head
    from certpilot.db.session import get_engine

    upgrade_to_head(get_engine())
    print("Datenbankschema ist aktuell.")


# Port im Container. Nach außen veröffentlicht docker-compose ihn als CERTPILOT_PORT.
HTTPS_PORT = 8443


def cmd_serve(_args) -> None:
    """Startet die Oberfläche ausschließlich per HTTPS. Einen HTTP-Port gibt es nicht."""
    import uvicorn

    from certpilot.core.jobs import start_scheduler
    from certpilot.core.ui_tls import ensure_ui_certificate, parse_names
    from certpilot.settings import get_settings

    cmd_migrate(_args)
    settings = get_settings()
    info, what = ensure_ui_certificate(settings.ui_tls_dir, parse_names(settings.ui_hostnames))
    print(f"HTTPS-Zertifikat: {what}")
    print(f"  Namen:       {', '.join(info.names)}")
    print(f"  Gültig bis:  {info.not_after:%d.%m.%Y}")
    print(f"  SHA-256:     {info.fingerprint_sha256}")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    # Planer für automatische Erneuerungen (Hintergrund-Thread, siehe core/jobs.py)
    start_scheduler()
    uvicorn.run(
        "certpilot.main:app",
        host="0.0.0.0",
        port=HTTPS_PORT,
        ssl_certfile=str(info.path),
        ssl_keyfile=str(info.path.with_name("ui.key")),
        proxy_headers=True,
    )


def cmd_create_user(args) -> None:
    from certpilot.db.session import get_sessionmaker

    password = _ask_new_password()
    with get_sessionmaker()() as db:
        try:
            auth.create_user(db, args.name, password)
        except auth.AuthError as exc:
            sys.exit(str(exc))
        db.commit()
    print(f"Benutzer „{args.name}“ angelegt.")


def cmd_list_users(_args) -> None:
    """Listet die Benutzer. Ohne Benutzer: Hinweis und Rückgabewert 3 (für das Einrichtungsskript)."""
    from sqlalchemy import select

    from certpilot.db.models import User
    from certpilot.db.session import get_sessionmaker

    with get_sessionmaker()() as db:
        users = db.scalars(select(User).order_by(User.username)).all()
        if not users:
            print("Noch kein Benutzer angelegt.")
            sys.exit(3)
        for user in users:
            state = "aktiv" if user.active else "deaktiviert"
            mfa = "2FA" if user.totp_enabled_at else "ohne 2FA"
            print(f"{user.username:<24} {user.role:<10} {state:<12} {mfa}")


def cmd_set_password(args) -> None:
    from certpilot.db.session import get_sessionmaker

    with get_sessionmaker()() as db:
        user = auth.get_user(db, args.name)
        if user is None:
            sys.exit(f"Benutzer „{args.name}“ gibt es nicht.")
        password = _ask_new_password()
        try:
            auth.set_password(db, user, password, "Passwort über die Kommandozeile gesetzt")
        except auth.AuthError as exc:
            sys.exit(str(exc))
        db.commit()
    print(f"Passwort für „{args.name}“ gesetzt, Sperre aufgehoben, alle Sitzungen beendet.")


def cmd_reset_two_factor(args) -> None:
    from certpilot.core import twofactor
    from certpilot.db.session import get_sessionmaker

    with get_sessionmaker()() as db:
        user = auth.get_user(db, args.name)
        if user is None:
            sys.exit(f"Benutzer „{args.name}“ gibt es nicht.")
        twofactor.disable(db, user, "Zwei-Faktor-Anmeldung über die Kommandozeile zurückgesetzt", args.name)
        auth.end_all_sessions(db, user)
        db.commit()
    print(f"Zwei-Faktor-Anmeldung für „{args.name}“ entfernt. Bei der nächsten Anmeldung neu einrichten.")


def cmd_backup_create(_args) -> None:
    from certpilot.core import backup
    from certpilot.core.events import record_event
    from certpilot.db.session import get_sessionmaker

    with get_sessionmaker()() as db:
        try:
            saved = backup.save(db)
        except backup.BackupError as exc:
            sys.exit(str(exc))
        record_event(db, "sicherung", "erstellt", True, f"Sicherung {saved.name} über die Kommandozeile erstellt",
                     None)
        db.commit()
    print(f"Sicherung erstellt: {backup.backups_dir() / saved.name} ({saved.size // 1024 + 1} KB)")


def cmd_backup_restore(args) -> None:
    from pathlib import Path

    from certpilot.core import backup
    from certpilot.core.events import record_event
    from certpilot.db.session import get_engine, get_sessionmaker

    path = Path(args.datei)
    if not path.is_absolute() and not path.exists():
        path = backup.backups_dir() / path
    if not path.is_file():
        sys.exit(f"Datei {path} nicht gefunden. Sicherungen liegen im Container unter {backup.backups_dir()}.")
    try:
        document = backup.read(path.read_bytes())
    except backup.BackupError as exc:
        sys.exit(str(exc))
    problems = backup.check(document)
    if problems:
        sys.exit("\n".join(problems))
    print(f"Sicherung vom {document['created_at'][:19].replace('T', ' ')} UTC, CertPilot {document['app_version']}:")
    print(f"  {backup.summary(document)}")
    for note in backup.notes(document):
        print(f"Hinweis: {note}")
    print("Alle Daten in der Datenbank werden durch die Sicherung ersetzt.")
    if not args.ja and input("Fortfahren? (ja/nein) ").strip().lower() != "ja":
        sys.exit("Abgebrochen, nichts verändert.")
    engine = get_engine()
    try:
        result = backup.restore(engine, document)
    except backup.BackupError as exc:
        sys.exit(str(exc))
    with get_sessionmaker()() as db:
        record_event(db, "sicherung", "eingespielt", True, f"Sicherung {path.name} eingespielt ({result})", None)
        db.commit()
    print(f"Eingespielt: {result}. Alle Benutzer müssen sich neu anmelden.")
    for note in backup.notes(document):
        print(f"Hinweis: {note}")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="certpilot", description="CertPilot – Zertifikatsverwaltung")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("serve", help="Datenbank migrieren und Weboberfläche starten").set_defaults(func=cmd_serve)
    sub.add_parser("migrate", help="Datenbankschema aktualisieren").set_defaults(func=cmd_migrate)

    p = sub.add_parser("benutzer-anlegen", help="Benutzer für die Weboberfläche anlegen")
    p.add_argument("name")
    p.set_defaults(func=cmd_create_user)

    sub.add_parser("benutzer-liste", help="Alle Benutzer mit Rolle und Zustand anzeigen") \
        .set_defaults(func=cmd_list_users)

    p = sub.add_parser("passwort-setzen", help="Passwort neu setzen und Sperre aufheben")
    p.add_argument("name")
    p.set_defaults(func=cmd_set_password)

    p = sub.add_parser("2fa-zuruecksetzen", help="Zwei-Faktor-Anmeldung eines Benutzers entfernen")
    p.add_argument("name")
    p.set_defaults(func=cmd_reset_two_factor)

    sub.add_parser("sicherung-erstellen", help="Sicherung der Datenbank nach /backups schreiben") \
        .set_defaults(func=cmd_backup_create)

    p = sub.add_parser("sicherung-einspielen", help="Sicherung einspielen (ersetzt alle Daten)")
    p.add_argument("datei", help="Pfad oder Dateiname in /backups")
    p.add_argument("--ja", action="store_true", help="ohne Rückfrage")
    p.set_defaults(func=cmd_backup_restore)

    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
