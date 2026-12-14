#!/usr/bin/env bash
# CertPilot – Einrichtung und Prüfung des Docker-Hosts
#
# Richtet einen Docker-Host für CertPilot ein oder prüft eine bestehende
# Installation und behebt kleine Fehler selbst (Eigentümer und Rechte der
# Datenordner, PUID/PGID, fehlende Einträge in der .env, Compose-Link).
# Das Skript kann beliebig oft laufen. Geheimnisse in einer bestehenden
# .env werden nie überschrieben, solange die Datenbank schon Daten enthält.
#
# Aufruf als root (nach dem git clone nach /home/certpilot/app):
#   bash /home/certpilot/app/docker/einrichten.sh
#
# Optionen:
#   --pruefen     nur prüfen, nichts ändern, nichts fragen
#   --ja          keine Rückfragen, überall die Vorgabe verwenden
#   --ohne-start  Container nicht bauen und starten
#   --hilfe       diese Hilfe
#
# Umgebungsvariablen (nur für Sonderfälle):
#   CERTPILOT_HOME  Basisordner (Standard /home/certpilot)
#   CERTPILOT_USER  Benutzer, unter dem die Container laufen (Standard certpilot)
#
# Rückgabewert: 0 = alles in Ordnung, 1 = es sind Fehler übrig, 2 = falscher Aufruf.

set -u
umask 077

# --- Optionen --------------------------------------------------------------
MODE=einrichten
ASSUME_YES=0
START=1
for arg in "$@"; do
  case "$arg" in
    --pruefen|--prüfen) MODE=pruefen ;;
    --ja|-y) ASSUME_YES=1 ;;
    --ohne-start) START=0 ;;
    --hilfe|-h|--help) sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unbekannte Option: $arg (siehe --hilfe)" >&2; exit 2 ;;
  esac
done

HOME_DIR="${CERTPILOT_HOME:-/home/certpilot}"
HOME_DIR="${HOME_DIR%/}"
USER_NAME="${CERTPILOT_USER:-certpilot}"
ENV_FILE="$HOME_DIR/.env"
COMPOSE_LINK="$HOME_DIR/docker-compose.yml"
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
APP_DIR="$HOME_DIR/app"
PLACEHOLDER="BITTE_AENDERN"
MIN_SECRET_KEY_LENGTH=32   # wie in app/certpilot/core/status.py

# --- Ausgabe ---------------------------------------------------------------
if [ -t 1 ]; then
  C_OK=$'\e[32m'; C_FIX=$'\e[36m'; C_WARN=$'\e[33m'; C_ERR=$'\e[31m'; C_B=$'\e[1m'; C_0=$'\e[0m'
else
  C_OK=""; C_FIX=""; C_WARN=""; C_ERR=""; C_B=""; C_0=""
fi
N_OK=0; N_FIX=0; N_WARN=0; N_ERR=0
NEW_SECRET_KEY=""

section() { printf '\n%s== %s ==%s\n' "$C_B" "$1" "$C_0"; }
ok()      { N_OK=$((N_OK + 1));     printf '  %s[OK]%s      %s\n' "$C_OK" "$C_0" "$1"; }
fixed()   { N_FIX=$((N_FIX + 1));   printf '  %s[BEHOBEN]%s %s\n' "$C_FIX" "$C_0" "$1"; }
warn()    { N_WARN=$((N_WARN + 1)); printf '  %s[HINWEIS]%s %s\n' "$C_WARN" "$C_0" "$1"; }
fail()    { N_ERR=$((N_ERR + 1));   printf '  %s[FEHLER]%s  %s\n' "$C_ERR" "$C_0" "$1"
            [ $# -gt 1 ] && printf '            → %s\n' "${@:2}"; return 0; }

# Fragt mit Vorgabe. Bei --ja oder ohne Eingabe gilt die Vorgabe.
ask() {
  local prompt=$1 default=$2 answer=""
  if [ "$ASSUME_YES" = 1 ]; then printf '%s' "$default"; return; fi
  { read -r -p "  $prompt [$default]: " answer </dev/tty 2>/dev/tty; } 2>/dev/null || answer=""
  printf '%s' "${answer:-$default}"
}

# Ja/Nein-Frage, Vorgabe ja. Im Prüfmodus immer nein.
confirm() {
  local answer=""
  [ "$MODE" = pruefen ] && return 1
  [ "$ASSUME_YES" = 1 ] && return 0
  { read -r -p "  $1 [J/n]: " answer </dev/tty 2>/dev/tty; } 2>/dev/null || answer=""
  case "${answer,,}" in ""|j|ja|y|yes) return 0 ;; *) return 1 ;; esac
}

can_fix() { [ "$MODE" = einrichten ]; }

rand_hex() {
  if command -v openssl >/dev/null 2>&1; then openssl rand -hex "$1"
  else head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; fi
}

# --- .env lesen und schreiben ------------------------------------------------
has_env() { grep -q "^$1=" "$ENV_FILE" 2>/dev/null; }

get_env() {
  local value
  value=$(grep "^$1=" "$ENV_FILE" 2>/dev/null | tail -n 1 | cut -d= -f2-)
  value="${value%$'\r'}"
  case "$value" in \"*\") value="${value:1:${#value}-2}" ;; \'*\') value="${value:1:${#value}-2}" ;; esac
  printf '%s' "$value"
}

# Ersetzt KEY=… (oder hängt es an). Eigentümer und Rechte der Datei bleiben.
set_env() {
  local key=$1 value=$2 tmp
  if has_env "$key"; then
    tmp=$(mktemp "$HOME_DIR/.env.XXXXXX") || return 1
    K="$key" V="$value" awk 'index($0, ENVIRON["K"] "=") == 1 { print ENVIRON["K"] "=" ENVIRON["V"]; next } { print }' \
      "$ENV_FILE" > "$tmp" && cat "$tmp" > "$ENV_FILE"
    rm -f "$tmp"
  else
    [ -s "$ENV_FILE" ] && [ -n "$(tail -c 1 "$ENV_FILE")" ] && echo >> "$ENV_FILE"
    printf '%s=%s\n' "$key" "$value" >> "$ENV_FILE"
  fi
}

# --- Hilfsfunktionen ---------------------------------------------------------
host_ips() {
  { hostname -I 2>/dev/null || true; ip -o addr show 2>/dev/null | awk '{sub(/\/.*/, "", $4); print $4}'; } \
    | tr ' ' '\n' | grep -v '^$' | sort -u
}

lan_ip() {
  local ip
  ip=$(hostname -I 2>/dev/null | awk '{print $1}')
  [ -z "$ip" ] && ip=$(ip -4 route get 192.0.2.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')
  printf '%s' "${ip:-127.0.0.1}"
}

detect_tz() {
  local tz=""
  command -v timedatectl >/dev/null 2>&1 && tz=$(timedatectl show -p Timezone --value 2>/dev/null)
  [ -z "$tz" ] && [ -r /etc/timezone ] && tz=$(head -n 1 /etc/timezone)
  [ -z "$tz" ] && tz=$(readlink /etc/localtime 2>/dev/null | sed -n 's|.*/zoneinfo/||p')
  printf '%s' "${tz:-Europe/Berlin}"
}

# Liegen schon Daten im Datenbankordner? Dann dürfen Passwort und Schlüssel nicht neu erzeugt werden.
db_initialized() { [ -n "$(find "$HOME_DIR/postgres" -mindepth 1 -print -quit 2>/dev/null)" ]; }

dc() { docker compose -f "$COMPOSE_LINK" "$@"; }

# Hat eine Datei oder ein Ordner mehr Rechte als erlaubt (z. B. 755 statt 700)?
too_open() {
  local mode
  mode=$(stat -c %a "$1")
  (( (8#$mode & ~8#$2 & 8#777) != 0 ))
}

# --- Start -------------------------------------------------------------------
printf '%sCertPilot – %s%s\n' "$C_B" "$([ "$MODE" = pruefen ] && echo "Prüfung der Installation" || echo "Einrichtung")" "$C_0"
echo "Basisordner: $HOME_DIR   Benutzer: $USER_NAME"

IS_ROOT=0; [ "$(id -u)" = 0 ] && IS_ROOT=1
if [ "$IS_ROOT" = 0 ] && [ "$(id -un)" != "$USER_NAME" ]; then
  echo "Bitte als root oder als Benutzer $USER_NAME ausführen." >&2
  exit 2
fi
if [ "$MODE" = einrichten ] && [ "$IS_ROOT" = 0 ]; then
  echo "Hinweis: Ohne root lassen sich Benutzer und Eigentümer nicht korrigieren. Empfohlen: als root ausführen."
fi

# --- 1. Voraussetzungen ------------------------------------------------------
section "Voraussetzungen"
DOCKER_OK=0
if ! command -v docker >/dev/null 2>&1; then
  fail "Docker ist nicht installiert." "Docker Engine mit Compose-Plugin installieren: https://docs.docker.com/engine/install/"
elif ! docker compose version >/dev/null 2>&1; then
  fail "Das Compose-Plugin fehlt (docker compose version schlägt fehl)." "Paket docker-compose-plugin installieren."
elif ! docker info >/dev/null 2>&1; then
  fail "Der Docker-Dienst ist nicht erreichbar." "systemctl enable --now docker   (oder: Benutzer nicht in der Gruppe docker)"
else
  ok "Docker $(docker version --format '{{.Server.Version}}' 2>/dev/null), $(docker compose version --short 2>/dev/null | sed 's/^/Compose /')"
  DOCKER_OK=1
fi

USER_OK=0
if id -u "$USER_NAME" >/dev/null 2>&1; then
  ok "Benutzer $USER_NAME vorhanden ($(id "$USER_NAME"))"
  USER_OK=1
elif can_fix && [ "$IS_ROOT" = 1 ] && confirm "Benutzer $USER_NAME fehlt. Jetzt anlegen?"; then
  groups_opt=(); getent group docker >/dev/null && groups_opt=(--groups docker)
  if useradd --create-home --home-dir "$HOME_DIR" --shell /bin/bash "${groups_opt[@]}" "$USER_NAME" 2>/dev/null \
     || id -u "$USER_NAME" >/dev/null 2>&1; then
    fixed "Benutzer $USER_NAME angelegt ($(id "$USER_NAME"))"
    USER_OK=1
  else
    fail "Benutzer $USER_NAME konnte nicht angelegt werden."
  fi
else
  fail "Benutzer $USER_NAME fehlt." "useradd --create-home --home-dir $HOME_DIR --shell /bin/bash --groups docker $USER_NAME"
fi

if [ "$USER_OK" = 1 ]; then
  PUID=$(id -u "$USER_NAME"); PGID=$(id -g "$USER_NAME")
  if [ "$PUID" = 0 ]; then
    fail "$USER_NAME hat die Benutzer-ID 0 (root). Die Container sollen nicht als root laufen." "Eigenen Benutzer certpilot anlegen."
  fi
  if ! getent group docker >/dev/null; then
    warn "Gruppe docker gibt es nicht. Docker-Befehle dann als root ausführen."
  elif id -nG "$USER_NAME" | tr ' ' '\n' | grep -qx docker; then
    ok "$USER_NAME ist Mitglied der Gruppe docker"
  elif can_fix && [ "$IS_ROOT" = 1 ] && confirm "$USER_NAME ist nicht in der Gruppe docker. Hinzufügen (nötig, damit $USER_NAME Updates einspielen kann)?"; then
    usermod -aG docker "$USER_NAME" && fixed "$USER_NAME zur Gruppe docker hinzugefügt"
  else
    warn "$USER_NAME ist nicht in der Gruppe docker; Docker-Befehle dann als root ausführen (hinzufügen: usermod -aG docker $USER_NAME)."
  fi
else
  PUID=""; PGID=""
fi

APP_OK=0
if [ -f "$APP_DIR/docker-compose.yml" ] && [ -f "$APP_DIR/.env.example" ]; then
  ok "Programmcode in $APP_DIR (Version $(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$APP_DIR/app/certpilot/__init__.py" 2>/dev/null))"
  APP_OK=1
else
  fail "Kein Programmcode in $APP_DIR." "git clone https://github.com/fuuussiiidiel/CertPilot.git $APP_DIR"
fi
if [ "$(cd "$SCRIPT_DIR/.." && pwd -P)" != "$(cd "$APP_DIR" 2>/dev/null && pwd -P)" ]; then
  warn "Das Skript liegt nicht unter $APP_DIR. Geprüft wird trotzdem $APP_DIR."
fi

# --- 2. Ordner ---------------------------------------------------------------
section "Ordner"
if [ ! -d "$HOME_DIR" ]; then
  if can_fix && mkdir -p "$HOME_DIR"; then
    chmod 750 "$HOME_DIR"; fixed "$HOME_DIR angelegt"
  else
    fail "$HOME_DIR fehlt."
  fi
fi

if [ -d "$HOME_DIR" ] && [ -n "$PUID" ] && [ "$(stat -c %u "$HOME_DIR")" != "$PUID" ]; then
  if can_fix && chown "$PUID:$PGID" "$HOME_DIR" 2>/dev/null; then
    fixed "$HOME_DIR: Eigentümer auf $USER_NAME gesetzt (nur der Ordner selbst)"
  else
    warn "$HOME_DIR gehört nicht $USER_NAME (chown $USER_NAME:$USER_NAME $HOME_DIR)."
  fi
fi
if [ -d "$HOME_DIR" ]; then
  if too_open "$HOME_DIR" 750; then
    if can_fix && chmod o-rwx,g-w "$HOME_DIR"; then
      fixed "$HOME_DIR: Rechte auf $(stat -c %a "$HOME_DIR") eingeschränkt"
    else
      fail "$HOME_DIR ist für alle lesbar (Rechte $(stat -c %a "$HOME_DIR"))." "chmod 750 $HOME_DIR"
    fi
  else
    ok "$HOME_DIR (Rechte $(stat -c %a "$HOME_DIR"))"
  fi
fi

for entry in postgres:700 data:700 certs:700 backups:700 logs:750; do
  name=${entry%%:*}; mode=${entry##*:}; dir="$HOME_DIR/$name"
  [ -d "$HOME_DIR" ] || break
  if [ ! -d "$dir" ]; then
    if can_fix && [ -n "$PUID" ] && install -d -o "$PUID" -g "$PGID" -m "$mode" "$dir" 2>/dev/null; then
      fixed "$name/ angelegt (Rechte $mode)"
    else
      fail "$name/ fehlt." "install -d -o $USER_NAME -g $USER_NAME -m $mode $dir"
    fi
    continue
  fi
  problems=(); changed=0
  if [ -n "$PUID" ]; then
    foreign=$(find "$dir" \( ! -uid "$PUID" -o ! -gid "$PGID" \) -print -quit 2>/dev/null)
    if [ -n "$foreign" ]; then
      before=$(stat -c %U:%G "$foreign" 2>/dev/null)
      if can_fix && chown -R "$PUID:$PGID" "$dir" 2>/dev/null; then
        changed=1; fixed "$name/: Eigentümer auf $USER_NAME korrigiert (vorher z. B. $before)"
      else
        problems+=("gehört nicht $USER_NAME → chown -R $USER_NAME:$USER_NAME $dir")
      fi
    fi
  fi
  if too_open "$dir" "$mode"; then
    if can_fix && chmod "$mode" "$dir"; then
      changed=1; fixed "$name/: Rechte auf $mode gesetzt"
    else
      problems+=("Rechte $(stat -c %a "$dir") zu offen → chmod $mode $dir")
    fi
  fi
  if [ ${#problems[@]} -gt 0 ]; then
    fail "$name/: ${problems[*]}"
  elif [ "$changed" = 0 ]; then
    ok "$name/ (Eigentümer $(stat -c %U "$dir"), Rechte $(stat -c %a "$dir"))"
  fi
done

# --- 3. Konfiguration (.env) -------------------------------------------------
section "Konfiguration ($ENV_FILE)"
if [ ! -f "$ENV_FILE" ] && [ -d "$HOME_DIR" ]; then
  if ! can_fix || [ "$APP_OK" = 0 ]; then
    fail ".env fehlt." "Dieses Skript ohne --pruefen ausführen."
  else
    echo "  Die .env fehlt und wird jetzt angelegt. Enter übernimmt die Vorgabe in Klammern."
    ip=$(lan_ip)
    echo "  Von wo soll die Weboberfläche erreichbar sein?"
    echo "    1) aus dem LAN über $ip (empfohlen)"
    echo "    2) über alle Adressen des Hosts (0.0.0.0)"
    echo "    3) nur auf diesem Host (127.0.0.1, z. B. hinter einem Reverse Proxy auf demselben Host)"
    case "$(ask "Auswahl" 1)" in
      2) bind=0.0.0.0 ;;
      3) bind=127.0.0.1 ;;
      *) bind=$ip ;;
    esac
    port=$(ask "Port der Weboberfläche" 8443)
    case "$port" in ''|*[!0-9]*) port=8443 ;; esac
    { [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; } && port=8443
    names=$(hostname -f 2>/dev/null || hostname)
    [ "$bind" != 127.0.0.1 ] && names="$names,$ip"
    names=$(ask "Namen/IPs für das HTTPS-Zertifikat der Oberfläche (kommagetrennt)" "$names")
    tz=$(ask "Zeitzone" "$(detect_tz)")

    install -m 600 "$APP_DIR/.env.example" "$ENV_FILE"
    set_env CERTPILOT_HOME "$HOME_DIR"
    [ -n "$PUID" ] && set_env PUID "$PUID" && set_env PGID "$PGID"
    set_env TZ "$tz"
    set_env CERTPILOT_BIND "$bind"
    set_env CERTPILOT_PORT "$port"
    set_env CERTPILOT_UI_HOSTNAMES "${names// /}"
    if db_initialized; then
      fail "Der Ordner postgres/ enthält schon eine Datenbank. Neu erzeugtes Passwort und Schlüssel passen nicht dazu." \
           "Alte Werte für POSTGRES_PASSWORD und CERTPILOT_SECRET_KEY in $ENV_FILE eintragen."
    else
      set_env POSTGRES_PASSWORD "$(rand_hex 24)"
      NEW_SECRET_KEY=$(rand_hex 32)
      set_env CERTPILOT_SECRET_KEY "$NEW_SECRET_KEY"
    fi
    [ -n "$PUID" ] && [ "$IS_ROOT" = 1 ] && chown "$PUID:$PGID" "$ENV_FILE"
    fixed ".env angelegt (Passwort der Datenbank und Hauptschlüssel zufällig erzeugt)"
  fi
fi

if [ -f "$ENV_FILE" ]; then
  # Eigentümer und Rechte
  if [ -n "$PUID" ] && [ "$(stat -c %u "$ENV_FILE")" != "$PUID" ]; then
    if can_fix && chown "$PUID:$PGID" "$ENV_FILE" 2>/dev/null; then fixed ".env: Eigentümer auf $USER_NAME gesetzt"
    else fail ".env gehört nicht $USER_NAME." "chown $USER_NAME:$USER_NAME $ENV_FILE"; fi
  fi
  if [ "$(stat -c %a "$ENV_FILE")" != 600 ]; then
    if can_fix && chmod 600 "$ENV_FILE"; then fixed ".env: Rechte auf 600 gesetzt"
    else fail ".env hat Rechte $(stat -c %a "$ENV_FILE") statt 600." "chmod 600 $ENV_FILE"; fi
  fi

  # Basisordner und Benutzer-ID
  if [ "$(get_env CERTPILOT_HOME)" != "$HOME_DIR" ]; then
    if can_fix; then set_env CERTPILOT_HOME "$HOME_DIR"; fixed "CERTPILOT_HOME=$HOME_DIR gesetzt"
    else fail "CERTPILOT_HOME ist „$(get_env CERTPILOT_HOME)“ statt $HOME_DIR."; fi
  fi
  if [ -n "$PUID" ]; then
    for pair in "PUID:$PUID" "PGID:$PGID"; do
      key=${pair%%:*}; want=${pair##*:}
      old=$(get_env "$key")
      if [ "$old" != "$want" ]; then
        if can_fix; then set_env "$key" "$want"; fixed "$key von „${old:-leer}“ auf $want gesetzt (passend zu id $USER_NAME)"
        else fail "$key ist „$(get_env "$key")“, passt nicht zu id $USER_NAME ($want)." "Skript ohne --pruefen ausführen."; fi
      fi
    done
  fi

  # Fehlende Einträge aus der Vorlage ergänzen (ohne Geheimnisse)
  if [ "$APP_OK" = 1 ]; then
    missing=()
    while IFS= read -r key; do
      case "$key" in POSTGRES_PASSWORD|CERTPILOT_SECRET_KEY) continue ;; esac
      has_env "$key" || missing+=("$key")
    done < <(grep -oE '^[A-Z_][A-Z0-9_]*=' "$APP_DIR/.env.example" | tr -d '=')
    for key in "${missing[@]}"; do
      default=$(grep "^$key=" "$APP_DIR/.env.example" | head -n 1 | cut -d= -f2-)
      if can_fix; then set_env "$key" "$default"; fixed "$key=$default ergänzt (Vorgabe aus .env.example)"
      else fail "$key fehlt in der .env."; fi
    done
  fi

  # Geheimnisse
  for key in POSTGRES_PASSWORD CERTPILOT_SECRET_KEY; do
    value=$(get_env "$key")
    short=0
    [ "$key" = CERTPILOT_SECRET_KEY ] && [ -n "$value" ] && [ "$value" != "$PLACEHOLDER" ] \
      && [ ${#value} -lt $MIN_SECRET_KEY_LENGTH ] && short=1
    if [ -n "$value" ] && [ "$value" != "$PLACEHOLDER" ] && [ "$short" = 0 ]; then
      ok "$key gesetzt (${#value} Zeichen)"
      continue
    fi
    what=$([ "$short" = 1 ] && echo "zu kurz (${#value} Zeichen, mindestens $MIN_SECRET_KEY_LENGTH)" || echo "nicht gesetzt")
    if db_initialized; then
      if [ "$key" = POSTGRES_PASSWORD ]; then
        fail "$key $what, die Datenbank existiert aber schon." "Das Passwort von der ersten Einrichtung in $ENV_FILE eintragen."
      else
        fail "$key $what, die Datenbank existiert aber schon." \
             "Den bisherigen Schlüssel (Passwortmanager) eintragen. Ein neuer Schlüssel macht gespeicherte Zugangsdaten unlesbar."
      fi
    elif can_fix && confirm "$key $what. Zufällig erzeugen (die Datenbank ist noch leer)?"; then
      if [ "$key" = POSTGRES_PASSWORD ]; then set_env "$key" "$(rand_hex 24)"
      else NEW_SECRET_KEY=$(rand_hex 32); set_env "$key" "$NEW_SECRET_KEY"; fi
      fixed "$key zufällig erzeugt"
    else
      fail "$key $what." "Wert in $ENV_FILE eintragen (erzeugen mit: openssl rand -hex 32)."
    fi
  done

  # Adresse und Port
  bind=$(get_env CERTPILOT_BIND); port=$(get_env CERTPILOT_PORT)
  case "$port" in
    ''|*[!0-9]*) fail "CERTPILOT_PORT „$port“ ist keine Zahl." "z. B. CERTPILOT_PORT=8443" ;;
    *) ok "Weboberfläche auf ${bind:-127.0.0.1}:$port" ;;
  esac
  if [ -n "$bind" ] && [ "$bind" != 0.0.0.0 ] && [ "$bind" != 127.0.0.1 ] && ! host_ips | grep -qx "$bind"; then
    ip=$(lan_ip)
    if can_fix && confirm "CERTPILOT_BIND=$bind ist keine Adresse dieses Hosts. Auf $ip ändern?"; then
      set_env CERTPILOT_BIND "$ip"; fixed "CERTPILOT_BIND von $bind auf $ip geändert"
      names=$(get_env CERTPILOT_UI_HOSTNAMES)
      if [ -n "$names" ] && ! printf ',%s,' "$names" | grep -q ",$ip,"; then
        set_env CERTPILOT_UI_HOSTNAMES "$names,$ip"; fixed "$ip zu CERTPILOT_UI_HOSTNAMES hinzugefügt"
      fi
    else
      fail "CERTPILOT_BIND=$bind ist keine Adresse dieses Hosts; der Container startet so nicht." \
           "In $ENV_FILE eine dieser Adressen eintragen: $(host_ips | tr '\n' ' ')"
    fi
  fi
  [ -z "$(get_env CERTPILOT_UI_HOSTNAMES)" ] && [ "${bind:-127.0.0.1}" != 127.0.0.1 ] && \
    warn "CERTPILOT_UI_HOSTNAMES ist leer: Das HTTPS-Zertifikat der Oberfläche enthält nur localhost/127.0.0.1."
fi

# --- 4. Compose-Datei --------------------------------------------------------
section "Compose-Datei"
if [ -L "$COMPOSE_LINK" ] && [ "$(readlink "$COMPOSE_LINK")" = "app/docker-compose.yml" ] || \
   { [ -L "$COMPOSE_LINK" ] && [ "$(readlink -f "$COMPOSE_LINK")" = "$(readlink -f "$APP_DIR/docker-compose.yml")" ]; }; then
  ok "docker-compose.yml → app/docker-compose.yml"
elif [ ! -e "$COMPOSE_LINK" ] && [ ! -L "$COMPOSE_LINK" ]; then
  if can_fix && [ -d "$HOME_DIR" ] && ln -s app/docker-compose.yml "$COMPOSE_LINK"; then
    fixed "Link docker-compose.yml → app/docker-compose.yml angelegt"
  else
    fail "docker-compose.yml fehlt." "ln -s app/docker-compose.yml $COMPOSE_LINK"
  fi
else
  if can_fix && confirm "docker-compose.yml ist kein Link auf app/docker-compose.yml (Updates kämen nicht an). Ersetzen (alte Datei wird umbenannt)?"; then
    [ -L "$COMPOSE_LINK" ] || mv "$COMPOSE_LINK" "$COMPOSE_LINK.alt-$(date +%Y%m%d-%H%M%S)"
    ln -sfn app/docker-compose.yml "$COMPOSE_LINK"
    fixed "docker-compose.yml durch Link auf app/docker-compose.yml ersetzt"
  else
    fail "docker-compose.yml ist kein Link auf app/docker-compose.yml." "ln -sfn app/docker-compose.yml $COMPOSE_LINK"
  fi
fi

# --- 5. Container --------------------------------------------------------------
section "Container"
CONTAINERS_UP=0
app_running() { [ -n "$(dc ps -q --status running app 2>/dev/null)" ]; }

if [ "$DOCKER_OK" = 0 ] || [ ! -e "$COMPOSE_LINK" ] || [ ! -f "$ENV_FILE" ]; then
  warn "Container werden nicht geprüft, solange die Punkte oben fehlen."
elif [ "$MODE" = einrichten ] && [ "$START" = 1 ]; then
  if [ "$N_ERR" -gt 0 ]; then
    warn "Nicht gestartet: Erst die Fehler oben beheben, dann das Skript erneut ausführen."
  elif confirm "Image bauen und CertPilot (neu) starten? Das dauert beim ersten Mal einige Minuten."; then
    recreate=(); [ "$N_FIX" -gt 0 ] && recreate=(--force-recreate)
    if dc up -d --build "${recreate[@]}"; then
      CONTAINERS_UP=1
    else
      fail "docker compose up ist fehlgeschlagen (Ausgabe oben)." "Log: docker compose -f $COMPOSE_LINK logs --tail 50"
    fi
  else
    warn "Container nicht gestartet. Später: docker compose -f $COMPOSE_LINK up -d --build"
  fi
elif app_running; then
  CONTAINERS_UP=1
else
  warn "CertPilot läuft nicht. Starten: docker compose -f $COMPOSE_LINK up -d --build"
fi

if [ "$CONTAINERS_UP" = 1 ]; then
  printf '  Warte auf CertPilot '
  health=""
  for _ in $(seq 1 60); do
    # Erst muss die Oberfläche antworten (/health zeigt ohne Anmeldung nur ok/fehler),
    # dann liefern die Prüfungen im Container die Einzelheiten.
    health=$(dc exec -T app python -c "
import ssl, urllib.request, urllib.error
from certpilot import __version__
from certpilot.core import status
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
try:
    urllib.request.urlopen('https://127.0.0.1:8443/health', timeout=4, context=ctx).read()
except urllib.error.HTTPError:
    pass
checks = status.run_default_checks()
print('ok' if all(c.ok for c in checks) else 'fehler', __version__)
for c in checks:
    print('OK' if c.ok else 'FEHLER', c.name + ': ' + c.detail, sep='|')
" 2>/dev/null) && break
    health=""
    printf '.'
    sleep 3
  done
  echo
  if [ -z "$health" ]; then
    fail "CertPilot antwortet nicht (3 Minuten gewartet)." "Log: docker compose -f $COMPOSE_LINK logs --tail 50 db app"
    dc ps 2>/dev/null | sed 's/^/    /'
  else
    ok "CertPilot $(echo "$health" | head -n 1 | cut -d' ' -f2) läuft"
    while IFS='|' read -r state text; do
      [ -z "$text" ] && continue
      if [ "$state" = OK ]; then ok "Status: $text"; else fail "Status: $text" "Siehe Fehlerbehebung in docs/installation.md"; fi
    done < <(echo "$health" | tail -n +2)

    # Erreichbarkeit von außen (über die veröffentlichte Adresse)
    bind=$(get_env CERTPILOT_BIND); port=$(get_env CERTPILOT_PORT)
    probe=${bind:-127.0.0.1}; [ "$probe" = 0.0.0.0 ] && probe=127.0.0.1
    if command -v curl >/dev/null 2>&1; then
      if curl -sk --max-time 5 "https://$probe:${port:-8443}/health" >/dev/null; then
        ok "Erreichbar unter https://$probe:${port:-8443}/"
      else
        fail "Nicht erreichbar unter https://$probe:${port:-8443}/" "Port belegt? docker compose -f $COMPOSE_LINK ps; ss -ltnp | grep ${port:-8443}"
      fi
    fi

    # Erster Benutzer
    users=$(dc exec -T app certpilot benutzer-liste 2>/dev/null); rc=$?
    if [ "$rc" = 0 ]; then
      ok "Benutzer: $(echo "$users" | awk '{print $1}' | paste -sd ', ')"
    elif [ "$rc" = 3 ]; then
      if [ "$MODE" = einrichten ] && [ "$ASSUME_YES" = 0 ] && [ -t 0 ] && confirm "Noch kein Benutzer. Jetzt den ersten Administrator anlegen?"; then
        name=$(ask "Benutzername" admin)
        echo "  Passwort mit mindestens 12 Zeichen, zweimal eingeben:"
        if dc exec app certpilot benutzer-anlegen "$name"; then fixed "Administrator $name angelegt"
        else fail "Benutzer konnte nicht angelegt werden." "docker compose -f $COMPOSE_LINK exec app certpilot benutzer-anlegen $name"; fi
      else
        warn "Noch kein Benutzer. Anlegen: docker compose -f $COMPOSE_LINK exec app certpilot benutzer-anlegen admin"
      fi
    fi
  fi
fi

# --- Ergebnis ----------------------------------------------------------------
section "Ergebnis"
printf '  %d in Ordnung, %d behoben, %d Hinweise, %d Fehler\n' "$N_OK" "$N_FIX" "$N_WARN" "$N_ERR"

if [ -n "$NEW_SECRET_KEY" ]; then
  echo
  printf '  %sNeuer Hauptschlüssel (CERTPILOT_SECRET_KEY):%s\n    %s\n' "$C_B" "$C_0" "$NEW_SECRET_KEY"
  echo "  Jetzt getrennt aufbewahren (z. B. im Passwortmanager). Ohne ihn sind"
  echo "  gespeicherte Zugangsdaten und Sicherungen nicht mehr lesbar."
fi

if [ "$N_ERR" -gt 0 ]; then
  echo
  echo "  Fehler beheben (Hinweise mit → oben) und das Skript erneut ausführen."
  exit 1
fi
if [ "$CONTAINERS_UP" = 1 ]; then
  name=$(get_env CERTPILOT_UI_HOSTNAMES | cut -d, -f1)
  [ -z "$name" ] && name=$probe
  echo
  echo "  Anmelden: https://$name:$(get_env CERTPILOT_PORT)/"
  echo "  Der Browser warnt beim ersten Mal vor dem selbstsignierten Zertifikat (siehe Hilfe → Bedienung)."
fi
exit 0
