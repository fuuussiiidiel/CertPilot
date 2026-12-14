"""Datenbanktabellen von CertPilot.

Neue Tabellen oder Spalten brauchen immer eine Migration unter
db/migrations/versions/ (siehe docs/architektur.md, Abschnitt Datenbank).
"""

from datetime import datetime

from sqlalchemy import JSON, Boolean, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from certpilot.db.base import Base, UTCDateTime, utcnow


class User(Base):
    """Benutzer der Weboberfläche."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    # Argon2-Hash, niemals das Passwort selbst.
    password_hash: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    # Schutz gegen das Durchprobieren von Passwörtern.
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(UTCDateTime)
    display_name: Mapped[str] = mapped_column(String(100), default="")
    email: Mapped[str] = mapped_column(String(255), default="")
    # "admin", "operator" oder "viewer" (siehe core/auth.py, ROLES)
    role: Mapped[str] = mapped_column(String(16), default="admin")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    # Zwei-Faktor-Anmeldung (TOTP): Geheimnis verschlüsselt, siehe core/twofactor.py
    totp_secret_enc: Mapped[str | None] = mapped_column(Text)
    totp_pending_enc: Mapped[str | None] = mapped_column(Text)  # Einrichtung läuft
    totp_enabled_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    totp_last_step: Mapped[int | None] = mapped_column(Integer)  # gegen Wiederverwendung eines Codes
    # Wiederherstellungscodes, nur als Argon2-Hash
    recovery_codes: Mapped[list] = mapped_column(JSON, default=list)
    # Wird bei jeder Änderung der Codes erhöht (Einmalverwendung auch bei gleichzeitigen Anfragen)
    recovery_version: Mapped[int] = mapped_column(Integer, default=0)

    @property
    def two_factor(self) -> bool:
        return self.totp_enabled_at is not None

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    sessions: Mapped[list["LoginSession"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )


class LoginSession(Base):
    """Eine angemeldete Browsersitzung.

    Im Browser-Cookie steht nur ein zufälliges Token. In der Datenbank liegt
    dessen SHA-256-Hash, sodass ein Datenbankauszug keine gültigen Sitzungen
    verrät. Abmelden löscht den Eintrag sofort.
    """

    __tablename__ = "login_sessions"

    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    # Schutz gegen Cross-Site-Request-Forgery: jedes Formular muss dieses Token mitschicken.
    csrf_token: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    # True: mit bestandenem zweitem Faktor entstanden. Hat der Benutzer die
    # Zwei-Faktor-Anmeldung eingerichtet, gilt nur eine solche Sitzung.
    second_factor: Mapped[bool] = mapped_column(Boolean, default=False)

    user: Mapped[User] = relationship(back_populates="sessions")


class AuthChallenge(Base):
    """Zwischenschritt der Anmeldung: Passwort war richtig, der Code der Zwei-Faktor-Anmeldung fehlt noch.

    Wie bei Sitzungen steht nur der Hash des Tokens in der Datenbank.
    """

    __tablename__ = "auth_challenges"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    attempts: Mapped[int] = mapped_column(Integer, default=0)


class Event(Base):
    """Ereignisprotokoll: wer hat wann was getan, mit welchem Ergebnis.

    Grundlage für die Nachvollziehbarkeit (Anmeldungen, Änderungen, später
    Erneuerungen und Verteilungen).
    """

    __tablename__ = "events"

    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, index=True)
    # Grobe Einordnung, z. B. "anmeldung", "konto", "system".
    category: Mapped[str] = mapped_column(String(32), index=True)
    # Was genau passiert ist, z. B. "login", "logout", "passwort_geaendert".
    action: Mapped[str] = mapped_column(String(64))
    success: Mapped[bool] = mapped_column(Boolean)
    username: Mapped[str | None] = mapped_column(String(64))
    message: Mapped[str] = mapped_column(Text, default="")
    # Zusätzliche strukturierte Angaben (nie Geheimnisse!).
    details: Mapped[dict | None] = mapped_column(JSON)


class ModuleInstance(Base):
    """Eine konfigurierte Instanz eines Moduls, z. B. „IONOS-Konto“ oder „Apache Reverse Proxy“.

    config enthält die Felder des Moduls als JSON. Als geheim markierte Felder
    stehen dort nur verschlüsselt (Format "v1:…", siehe core/crypto.py).
    """

    __tablename__ = "module_instances"
    __table_args__ = (UniqueConstraint("kind", "name", name="uq_module_instances_kind_name"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(16), index=True)  # "dns" oder "target"
    module_id: Mapped[str] = mapped_column(String(64))  # Ordnername des Moduls
    name: Mapped[str] = mapped_column(String(100))  # frei wählbarer Anzeigename
    config: Mapped[dict] = mapped_column(JSON, default=dict)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)


class AppSetting(Base):
    """Einstellungen, die in der Weboberfläche geändert werden (Seite „Einstellungen“).

    Ein Eintrag je Einstellung. Welche es gibt und welche Standardwerte gelten,
    steht in core/app_settings.py.
    """

    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict | list | str | int | bool | None] = mapped_column(JSON)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)



class Certificate(Base):
    """Ein verwaltetes Zertifikat, z. B. „Wildcard example.com“.

    source = "acme":   CertPilot holt es über lego bei Let's Encrypt und erneuert es.
    source = "import": hochgeladen; neue Versionen werden ebenfalls hochgeladen.

    Die eigentlichen Zertifikatsdaten stehen in CertificateVersion: jede
    Ausstellung oder jeder Import ergibt eine neue Version, alte bleiben erhalten.
    """

    __tablename__ = "certificates"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    source: Mapped[str] = mapped_column(String(16))  # "acme" oder "import"
    # Domains in der gewünschten Reihenfolge, z. B. ["*.example.org", "example.org"]
    domains: Mapped[list] = mapped_column(JSON, default=list)
    # DNS-Zugang für die ACME-Prüfung (nur bei source="acme").
    dns_instance_id: Mapped[int | None] = mapped_column(
        ForeignKey("module_instances.id", ondelete="RESTRICT"))
    key_type: Mapped[str] = mapped_column(String(16), default="ec256")
    auto_renew: Mapped[bool] = mapped_column(Boolean, default=True)
    # Ordnername unter /certs; wird beim Anlegen festgelegt und nie geändert.
    folder: Mapped[str] = mapped_column(String(120), unique=True)
    # Letzter Ausstellungsversuch (für Anzeige und automatische Wiederholung).
    last_attempt_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_error: Mapped[str | None] = mapped_column(Text)
    # E-Mail-Benachrichtigung: "default" (wie in den Einstellungen), "on" oder "off" je Ereignis
    notify_failure: Mapped[str] = mapped_column(String(8), default="default")
    notify_success: Mapped[str] = mapped_column(String(8), default="default")
    notify_expiry: Mapped[str] = mapped_column(String(8), default="default")
    # Eigene Empfänger (kommagetrennt); leer = Empfänger aus den Einstellungen
    notify_recipients: Mapped[str] = mapped_column(Text, default="")
    # Was schon gemeldet wurde (gegen doppelte Mails), siehe core/notify.py
    notify_state: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)

    dns_instance: Mapped[ModuleInstance | None] = relationship()
    versions: Mapped[list["CertificateVersion"]] = relationship(
        back_populates="certificate", cascade="all, delete-orphan",
        order_by="CertificateVersion.id.desc()",
    )

    assignments: Mapped[list["Assignment"]] = relationship(
        back_populates="certificate", cascade="all, delete-orphan", order_by="Assignment.id")

    @property
    def current(self) -> "CertificateVersion | None":
        """Die neueste Version (die verteilt wird)."""
        return self.versions[0] if self.versions else None


class CertificateVersion(Base):
    """Eine konkrete Ausstellung bzw. ein Import eines Zertifikats.

    Der private Schlüssel steht nur verschlüsselt in der Datenbank (wie
    Zugangsdaten, siehe core/crypto.py).
    """

    __tablename__ = "certificate_versions"

    id: Mapped[int] = mapped_column(primary_key=True)
    certificate_id: Mapped[int] = mapped_column(
        ForeignKey("certificates.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    # Herkunft: "acme-staging", "acme-production" oder "import"
    origin: Mapped[str] = mapped_column(String(32))
    names: Mapped[list] = mapped_column(JSON, default=list)
    serial: Mapped[str] = mapped_column(String(64))
    issuer: Mapped[str] = mapped_column(String(255))
    not_before: Mapped[datetime] = mapped_column(UTCDateTime)
    not_after: Mapped[datetime] = mapped_column(UTCDateTime)
    fingerprint_sha256: Mapped[str] = mapped_column(String(64))
    cert_pem: Mapped[str] = mapped_column(Text)
    chain_pem: Mapped[str] = mapped_column(Text, default="")
    key_pem_encrypted: Mapped[str] = mapped_column(Text)

    certificate: Mapped[Certificate] = relationship(back_populates="versions")


class Assignment(Base):
    """Zuweisung: welches Zertifikat geht an welches Ziel, und wie.

    config enthält die Zuweisungsfelder des Zielmoduls (Format, Pfade …),
    geheime Felder verschlüsselt wie bei ModuleInstance.
    """

    __tablename__ = "assignments"

    id: Mapped[int] = mapped_column(primary_key=True)
    certificate_id: Mapped[int] = mapped_column(ForeignKey("certificates.id", ondelete="CASCADE"), index=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("module_instances.id", ondelete="RESTRICT"), index=True)
    # Optionale Bezeichnung, z. B. „Mail-Relay“, wenn ein Ziel mehrere Zuweisungen hat.
    label: Mapped[str] = mapped_column(String(100), default="")
    config: Mapped[dict] = mapped_column(JSON, default=dict)
    # Nach jeder neuen Zertifikatsversion automatisch verteilen.
    auto_deploy: Mapped[bool] = mapped_column(Boolean, default=True)
    # Zuletzt erfolgreich verteilte Version (zum Erkennen, ob noch verteilt werden muss).
    deployed_version_id: Mapped[int | None] = mapped_column(
        ForeignKey("certificate_versions.id", ondelete="SET NULL"))
    last_attempt_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_success: Mapped[bool | None] = mapped_column(Boolean)
    last_message: Mapped[str | None] = mapped_column(Text)
    # Letzte Mail zu einer fehlgeschlagenen Verteilung (höchstens eine je Tag)
    failure_notified_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    # Regelmäßige Prüfung (core/checks.py): liefert das Ziel noch die verteilte Version aus?
    check_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    check_ok: Mapped[bool | None] = mapped_column(Boolean)
    check_message: Mapped[str | None] = mapped_column(Text)
    check_steps: Mapped[list] = mapped_column(JSON, default=list)
    check_notified_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)

    certificate: Mapped[Certificate] = relationship(back_populates="assignments")
    target: Mapped[ModuleInstance] = relationship()
    deployments: Mapped[list["Deployment"]] = relationship(
        back_populates="assignment", cascade="all, delete-orphan", order_by="Deployment.id.desc()")

    @property
    def display_name(self) -> str:
        return f"{self.target.name} – {self.label}" if self.label else self.target.name


class Deployment(Base):
    """Verlauf: jede Verteilung (auch Trockenläufe) mit Ergebnis und Einzelschritten."""

    __tablename__ = "deployments"

    id: Mapped[int] = mapped_column(primary_key=True)
    assignment_id: Mapped[int] = mapped_column(ForeignKey("assignments.id", ondelete="CASCADE"), index=True)
    version_id: Mapped[int | None] = mapped_column(ForeignKey("certificate_versions.id", ondelete="SET NULL"))
    started_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    dry_run: Mapped[bool] = mapped_column(Boolean, default=False)
    success: Mapped[bool] = mapped_column(Boolean, default=False)
    rolled_back: Mapped[bool] = mapped_column(Boolean, default=False)
    username: Mapped[str | None] = mapped_column(String(64))
    reason: Mapped[str] = mapped_column(String(200), default="")
    message: Mapped[str] = mapped_column(Text, default="")
    steps: Mapped[list] = mapped_column(JSON, default=list)

    assignment: Mapped[Assignment] = relationship(back_populates="deployments")
