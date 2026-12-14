"""E-Mail-Versand über SMTP (Standardbibliothek) und die Einstellungen dazu.

Die Einstellungen stehen als ein Eintrag „mail“ in app_settings, das
SMTP-Passwort darin verschlüsselt wie Zugangsdaten (core/crypto.py).
"""

import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import Literal

from pydantic import field_validator
from sqlalchemy.orm import Session

from certpilot.core.app_settings import EMAIL_PATTERN
from certpilot.core.crypto import SecretBox
from certpilot.core.events import record_event
from certpilot.db.models import AppSetting
from certpilot.modules.fields import ModuleConfig, field

SETTING_KEY = "mail"
TIMEOUT = 30


class MailError(Exception):
    """Versand fehlgeschlagen, mit verständlicher Meldung."""


def parse_addresses(value: str) -> list[str]:
    """Kommagetrennte (oder zeilenweise) Adressen in eine Liste, ohne Doppelte."""
    result: list[str] = []
    for part in value.replace(";", ",").replace("\n", ",").split(","):
        address = part.strip()
        if address and address.lower() not in (a.lower() for a in result):
            result.append(address)
    return result


def check_addresses(value: str) -> str:
    wrong = [a for a in parse_addresses(value) if not EMAIL_PATTERN.match(a)]
    if wrong:
        raise ValueError(f"Keine gültige E-Mail-Adresse: {', '.join(wrong)}")
    return ", ".join(parse_addresses(value))


def parse_days(value: str) -> list[int]:
    """„14, 7, 1“ → [14, 7, 1] (absteigend, ohne Doppelte)."""
    days = set()
    for part in value.replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        if not part.isdigit() or not 0 < int(part) <= 90:
            raise ValueError("Nur ganze Zahlen von 1 bis 90, durch Komma getrennt, z. B. „14, 7, 1“.")
        days.add(int(part))
    return sorted(days, reverse=True)


class MailSettings(ModuleConfig):
    enabled: bool = field("E-Mail-Benachrichtigung einschalten", default=False)
    smtp_host: str = field("SMTP-Server", placeholder="mail.example.org", default="")
    smtp_port: int = field("Port", "587 mit STARTTLS, 465 mit TLS, 25 ohne Verschlüsselung.", default=587,
                           ge=1, le=65535)
    smtp_security: Literal["starttls", "tls", "none"] = field(
        "Verschlüsselung", default="starttls",
        choices={"starttls": "STARTTLS", "tls": "TLS (SMTPS)", "none": "keine (nur im internen Netz)"})
    smtp_verify: bool = field("Zertifikat des Mailservers prüfen", "Nur ausschalten, wenn der interne Mailserver "
                              "ein selbst signiertes Zertifikat hat.", default=True)
    smtp_username: str = field("Benutzer", "Leer, wenn der Server ohne Anmeldung annimmt.", default="")
    smtp_password: str = field("Passwort", default="", secret=True)
    sender: str = field("Absender", placeholder="certpilot@example.org", default="")
    recipients: str = field("Empfänger", "Kommagetrennt. Einzelne Zertifikate können eigene Empfänger haben.",
                            placeholder="admin@example.org, team@example.org", default="")
    notify_admins: bool = field("Auch an Administratoren", "Zusätzlich an alle aktiven Administratoren, die unter "
                                "„Mein Konto“ eine E-Mail-Adresse eingetragen haben.", default=False)
    on_failure: bool = field("Bei Fehlern", "Erneuerung oder automatische Verteilung fehlgeschlagen. Höchstens eine "
                             "Mail je Tag und Zertifikat bzw. Zuweisung, dazu eine Mail, sobald es wieder klappt.",
                             default=True)
    on_success: bool = field("Bei Erfolg", "Jede erfolgreiche automatische Erneuerung und Verteilung.", default=False)
    on_expiry: bool = field("Vor Ablauf warnen", "Wenn ein Zertifikat bald abläuft (z. B. weil die Erneuerung nicht "
                            "klappt oder es importiert ist).", default=True)
    expiry_days: str = field("Warnen … Tage vor Ablauf", "Je Schwelle eine Mail, z. B. „14, 7, 1“.", default="14, 7, 1")
    base_url: str = field("Adresse von CertPilot", "Für Links in den Mails, z. B. https://certpilot.example.org:8443. "
                          "Leer: ohne Links.", default="")

    @field_validator("sender")
    @classmethod
    def _sender(cls, value: str) -> str:
        value = value.strip()
        if value and not EMAIL_PATTERN.match(value):
            raise ValueError("Keine gültige E-Mail-Adresse")
        return value

    @field_validator("recipients")
    @classmethod
    def _recipients(cls, value: str) -> str:
        return check_addresses(value)

    @field_validator("expiry_days")
    @classmethod
    def _days(cls, value: str) -> str:
        return ", ".join(str(d) for d in parse_days(value))

    @field_validator("base_url")
    @classmethod
    def _url(cls, value: str) -> str:
        value = value.strip().rstrip("/")
        if value and not value.startswith(("https://", "http://")):
            raise ValueError("Mit https:// beginnen")
        return value

    def missing(self) -> str | None:
        """Was für den Versand noch fehlt (None = vollständig)."""
        if not self.smtp_host:
            return "SMTP-Server fehlt."
        if not self.sender:
            return "Absender fehlt."
        return None


def load(db: Session, box: SecretBox) -> MailSettings:
    row = db.get(AppSetting, SETTING_KEY)
    data = dict(row.value) if row and isinstance(row.value, dict) else {}
    if data.get("smtp_password"):
        data["smtp_password"] = box.decrypt(data["smtp_password"])
    known = {k: v for k, v in data.items() if k in MailSettings.model_fields}
    return MailSettings.model_validate(known)


def stored_secrets(db: Session) -> set[str]:
    row = db.get(AppSetting, SETTING_KEY)
    return {"smtp_password"} if row and isinstance(row.value, dict) and row.value.get("smtp_password") else set()


def save(db: Session, new: MailSettings, box: SecretBox, username: str) -> None:
    data = new.model_dump()
    data["smtp_password"] = box.encrypt(new.smtp_password) if new.smtp_password else ""
    row = db.get(AppSetting, SETTING_KEY)
    if row is None:
        db.add(AppSetting(key=SETTING_KEY, value=data))
    else:
        row.value = data
    record_event(db, "einstellungen", "geaendert", True, "E-Mail-Benachrichtigung geändert", username)


def send(settings: MailSettings, recipients: list[str], subject: str, body: str) -> None:
    """Schickt eine Textmail. Wirft MailError mit verständlicher Meldung."""
    problem = settings.missing()
    if problem:
        raise MailError(problem)
    if not recipients:
        raise MailError("Keine Empfänger eingetragen.")
    message = EmailMessage()
    message["From"] = settings.sender
    message["To"] = ", ".join(recipients)
    message["Subject"] = subject
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid(domain=settings.sender.split("@")[-1])
    message["Auto-Submitted"] = "auto-generated"
    message.set_content(body)

    context = ssl.create_default_context()
    if not settings.smtp_verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    host, port = settings.smtp_host, settings.smtp_port
    try:
        if settings.smtp_security == "tls":
            client = smtplib.SMTP_SSL(host, port, timeout=TIMEOUT, context=context)
        else:
            client = smtplib.SMTP(host, port, timeout=TIMEOUT)
        with client:
            if settings.smtp_security == "starttls":
                client.starttls(context=context)
            if settings.smtp_username:
                client.login(settings.smtp_username, settings.smtp_password)
            client.send_message(message)
    except smtplib.SMTPAuthenticationError:
        raise MailError("Der Mailserver hat Benutzer oder Passwort abgelehnt.") from None
    except smtplib.SMTPNotSupportedError as exc:
        raise MailError(f"Der Mailserver unterstützt das nicht: {exc}. Verschlüsselung oder Port prüfen.") from None
    except smtplib.SMTPRecipientsRefused as exc:
        raise MailError(f"Empfänger abgelehnt: {', '.join(exc.recipients)}") from None
    except smtplib.SMTPException as exc:
        raise MailError(f"Mailserver meldet: {exc}") from None
    except ssl.SSLCertVerificationError as exc:
        raise MailError(f"Das Zertifikat des Mailservers ist nicht vertrauenswürdig ({exc.verify_message}). "
                        f"Bei einem internen Server ggf. „Zertifikat des Mailservers prüfen“ ausschalten.") from None
    except (OSError, TimeoutError) as exc:
        raise MailError(f"Keine Verbindung zu {host}:{port}: {exc}") from None
