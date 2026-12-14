# CertPilot – Container-Image
#
# Enthält die Python-Anwendung und das ACME-Werkzeug "lego".
# Gebaut wird lokal auf dem Docker-Host über docker-compose (siehe
# docs/installation.md).

# ---- Stufe 1: Weboberfläche bauen (Node wird nur hier gebraucht) ----------
FROM node:22-slim AS frontend
WORKDIR /build
COPY frontend/package.json frontend/package-lock.json frontend/.npmrc ./
# genau die Versionen aus package-lock.json
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# ---- Stufe 2: Python-Pakete bauen (Compiler wird nur hier gebraucht) -------
# gssapi und krb5 (Kerberos für das Exchange-Modul) gibt es für Linux nur als
# Quelltext; sie werden hier gegen libkrb5 gebaut. Die fertige Umgebung
# (/opt/venv) übernimmt Stufe 3, der Compiler bleibt hier zurück.
FROM python:3.13-slim AS python
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libkrb5-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
# Erst nur die Abhängigkeiten installieren: Diese Schicht ändert sich nur, wenn
# pyproject.toml sich ändert, und Docker verwendet sie bei Updates des
# Programmcodes wieder. Der pip-Zwischenspeicher (BuildKit-Cache) hält zusätzlich
# die gebauten gssapi/krb5-Pakete, falls doch neu installiert werden muss.
COPY pyproject.toml ./
RUN --mount=type=cache,target=/root/.cache/pip \
    python -m venv /opt/venv \
    && python -c "import tomllib; print('\n'.join(tomllib.load(open('pyproject.toml', 'rb'))['project']['dependencies']))" \
       > /tmp/requirements.txt \
    && /opt/venv/bin/pip install -r /tmp/requirements.txt
# Dann CertPilot selbst, ohne Abhängigkeiten (schnell).
COPY LICENSE README.md ./
COPY app ./app
RUN /opt/venv/bin/pip install --no-cache-dir --no-deps .

# ---- Stufe 3: Anwendung ---------------------------------------------------
FROM python:3.13-slim

# Laufzeitbibliotheken für Kerberos (Exchange-Modul). Die Konfiguration
# (krb5.conf) erzeugt CertPilot je Verbindung selbst.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libgssapi-krb5-2 libkrb5-3 \
    && rm -rf /var/lib/apt/lists/*

# --- lego (ACME-Client) --------------------------------------------------
# Version und Prüfsummen stammen aus der offiziellen Release-Seite:
# https://github.com/go-acme/lego/releases  (Datei lego_<Version>_checksums.txt)
# Bei einem Update von lego: Version UND beide Prüfsummen anpassen und in der
# README (Fremdkomponenten) nachtragen.
ARG LEGO_VERSION=4.35.2
ARG LEGO_SHA256_AMD64=ee5be4bf457de8e3efa86a51651c75c87f0ee0e4e9f3ae14f6034d68365770f3
ARG LEGO_SHA256_ARM64=e1f153179098d27ce044aaaa168c0e323d50ae71b0f1a147aa8ae49ac6b14d89
# Wird von Docker BuildKit automatisch gesetzt (amd64, arm64, ...).
ARG TARGETARCH=amd64

COPY docker/install_lego.py /tmp/install_lego.py
RUN set -eu; \
    case "${TARGETARCH}" in \
        amd64) LEGO_SHA256="${LEGO_SHA256_AMD64}" ;; \
        arm64) LEGO_SHA256="${LEGO_SHA256_ARM64}" ;; \
        *) echo "Nicht unterstützte Architektur: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    python /tmp/install_lego.py "${LEGO_VERSION}" "${TARGETARCH}" "${LEGO_SHA256}" /usr/local/bin; \
    rm /tmp/install_lego.py; \
    lego --version

# --- Python-Anwendung ----------------------------------------------------
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    # Der Container läuft mit der Benutzer-ID von "certpilot" (PUID), für die
    # im Image kein Heimatverzeichnis existiert.
    HOME=/tmp \
    PATH=/opt/venv/bin:$PATH

WORKDIR /opt/certpilot
# Python-Umgebung mit CertPilot und allen Abhängigkeiten aus Stufe 2.
COPY --from=python /opt/venv /opt/venv
# Dokumentation, wird in der Oberfläche unter „Hilfe“ angezeigt.
COPY docs ./docs
# Gebaute Weboberfläche (statische Dateien, ausgeliefert von FastAPI).
COPY --from=frontend /build/dist ./frontend

# Nur HTTPS, kein HTTP-Port.
EXPOSE 8443

# Docker meldet den Container als "unhealthy", wenn /health einen Fehler liefert.
# Das Zertifikat wird hier bewusst nicht geprüft (lokaler Aufruf, ggf. selbstsigniert).
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import ssl,sys,urllib.request; ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE; sys.exit(0 if urllib.request.urlopen('https://127.0.0.1:8443/health', timeout=4, context=ctx).status == 200 else 1)"

# Bringt beim Start das Datenbankschema auf den neuesten Stand und startet dann die Weboberfläche.
CMD ["certpilot", "serve"]
