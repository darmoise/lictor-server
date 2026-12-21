#!/bin/sh
# Lictor quick deploy: installs or updates a Lictor server with Docker Compose.
#
# Usage: sh bootstrap.sh [--dir PATH] [--version TAG] [--env-file PATH|https-URL] [--yes] [-h]
#
# Requires: curl, docker with the compose plugin, head, base64, /dev/urandom.
# Read this script before running it: it asks for secrets and starts a container.
set -eu

REPO="darmoise/lictor-server"
IMAGE="ghcr.io/darmoise/lictor-server"
TTY=/dev/tty

REQUIRED="LICTOR_PUBLIC_URL YOOKASSA_SHOP_ID YOOKASSA_SECRET_KEY LICTOR_PRODUCTS LICTOR_APPS SMTP_HOST SMTP_PORT SMTP_FROM"
SECRET_KEYS="YOOKASSA_SECRET_KEY SMTP_PASS"

DIR="./lictor"
VERSION=""
ENV_SRC=""
YES=0

WORK_ENV=.env
STTY_SAVED=""
IN_DIR=0
cleanup() {
  if [ -n "$STTY_SAVED" ]; then
    stty "$STTY_SAVED" < "$TTY" 2> /dev/null || true
    STTY_SAVED=""
  fi
  if [ "$IN_DIR" -eq 1 ]; then
    rm -f .env.tmp .env.new compose.yaml.tmp SHA256SUMS.tmp 2> /dev/null || true
  fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT TERM

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat << 'USAGE'
Usage: bootstrap.sh [options]

  --dir PATH             working directory (default: ./lictor)
  --version TAG          release tag to install (default: latest release)
  --env-file PATH|URL    prepared .env file (local path or https URL)
  --yes                  do not ask for confirmation
  -h                     show this help
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --dir)
      [ $# -ge 2 ] || die "--dir needs a value"
      DIR="$2"
      shift 2
      ;;
    --version)
      [ $# -ge 2 ] || die "--version needs a value"
      VERSION="$2"
      shift 2
      ;;
    --env-file)
      [ $# -ge 2 ] || die "--env-file needs a value"
      ENV_SRC="$2"
      shift 2
      ;;
    --yes)
      YES=1
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      die "unknown option: $1"
      ;;
  esac
done

# --- prerequisites ---------------------------------------------------------
command -v curl > /dev/null 2>&1 || die "curl is required"
command -v docker > /dev/null 2>&1 || die "docker is required (https://docs.docker.com/engine/install/)"
docker compose version > /dev/null 2>&1 || die "the docker compose plugin is required (https://docs.docker.com/compose/install/)"

sha256_of() {
  if command -v sha256sum > /dev/null 2>&1; then
    sha256sum "$1" | cut -d ' ' -f 1
  elif command -v shasum > /dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d ' ' -f 1
  else
    die "sha256sum or shasum is required"
  fi
}

# get_val KEY FILE: value of KEY (last occurrence) with surrounding quotes removed.
get_val() {
  sed -n "s/^$1=//p" "$2" | tail -n 1 | sed "s/^'\\(.*\\)'\$/\\1/; s/^\"\\(.*\\)\"\$/\\1/"
}

# set_key KEY VALUE: replace or add KEY='VALUE' in $WORK_ENV without exposing VALUE in argv.
set_key() {
  grep -v "^$1=" "$WORK_ENV" > .env.tmp || true
  printf "%s='%s'\n" "$1" "$2" >> .env.tmp
  mv .env.tmp "$WORK_ENV"
}

# --- release tag -----------------------------------------------------------
if [ -z "$VERSION" ]; then
  redirect=$(curl -fsS --proto =https -o /dev/null -w '%{redirect_url}' "https://github.com/$REPO/releases/latest") || die "could not query the latest release"
  VERSION=${redirect##*/}
fi
case "$VERSION" in
  v[0-9]*) ;;
  *) die "could not determine a release tag (got '$VERSION'); use --version vX.Y.Z" ;;
esac
case "$VERSION" in
  *[!A-Za-z0-9._-]*) die "invalid release tag" ;;
esac

# --- decide how .env will be created before touching the network -----------
HAVE_TTY=0
if [ -r "$TTY" ] && (: < "$TTY") 2> /dev/null; then
  HAVE_TTY=1
fi
if [ ! -e "$DIR/.env" ]; then
  case "$ENV_SRC" in
    http://*) die "--env-file over plain http is not allowed; use https or a local path" ;;
    https://*) ;;
    "")
      if [ "$HAVE_TTY" -ne 1 ]; then
        die "no terminal available for questions; prepare a .env file and pass it with --env-file (see .env.example)"
      fi
      ;;
    *)
      if [ ! -f "$ENV_SRC" ]; then
        die "env file not found: $ENV_SRC"
      fi
      # The script changes into --dir later: make the path absolute now.
      ENV_SRC="$(cd "$(dirname "$ENV_SRC")" && pwd)/$(basename "$ENV_SRC")"
      ;;
  esac
fi
if [ "$YES" -ne 1 ] && [ "$HAVE_TTY" -ne 1 ]; then
  die "no terminal available for confirmation; re-run with --yes"
fi

# --- working directory and compose.yaml ------------------------------------
umask 077
mkdir -p "$DIR"
cd "$DIR"
IN_DIR=1
BASE="https://github.com/$REPO/releases/download/$VERSION"
printf 'Installing Lictor %s into %s\n' "$VERSION" "$(pwd)"

curl -fsSL --proto =https --proto-redir =https -o compose.yaml.tmp "$BASE/compose.yaml" || die "could not download compose.yaml for $VERSION"
curl -fsSL --proto =https --proto-redir =https -o SHA256SUMS.tmp "$BASE/SHA256SUMS" || die "could not download SHA256SUMS for $VERSION"
expected=$(awk '$2 == "compose.yaml" || $2 == "*compose.yaml" { print $1; exit }' SHA256SUMS.tmp)
actual=$(sha256_of compose.yaml.tmp)
if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
  die "checksum mismatch for compose.yaml; nothing was installed"
fi
chmod 644 compose.yaml.tmp
mv compose.yaml.tmp compose.yaml
rm -f SHA256SUMS.tmp

# --- .env ------------------------------------------------------------------
check_required() {
  missing=""
  for k in $REQUIRED; do
    v=$(get_val "$k" "$WORK_ENV")
    if [ -z "$v" ] || [ "$v" = "CHANGE_ME" ]; then
      missing="$missing $k"
    fi
  done
  if [ -n "$missing" ]; then
    rm -f "$WORK_ENV"
    printf 'error: required keys are empty or still CHANGE_ME:%s\n' "$missing" >&2
    exit 1
  fi
}

# read_answer LABEL [DEFAULT] [FORBIDDEN-CHARS]: reads one answer from the terminal into ANSWER.
read_answer() {
  label=$1
  default=${2:-}
  forbidden=${3:-}
  secret=0
  for s in $SECRET_KEYS; do
    if [ "$s" = "$label" ]; then
      secret=1
    fi
  done
  if [ -n "$default" ]; then
    printf '%s [%s]: ' "$label" "$default" >&2
  else
    printf '%s: ' "$label" >&2
  fi
  if [ "$secret" -eq 1 ]; then
    STTY_SAVED=$(stty -g < "$TTY" 2> /dev/null) || STTY_SAVED=""
    if [ -n "$STTY_SAVED" ]; then
      stty -echo < "$TTY"
    fi
  fi
  ANSWER=""
  if ! IFS= read -r ANSWER <&3; then
    ANSWER=""
  fi
  if [ -n "$STTY_SAVED" ]; then
    stty "$STTY_SAVED" < "$TTY" 2> /dev/null || true
    STTY_SAVED=""
    printf '\n' >&2
  fi
  if [ -z "$ANSWER" ]; then
    ANSWER=$default
  fi
  case "$ANSWER" in
    *"'"*) rm -f "$WORK_ENV"; die "$label: single quotes are not allowed in values" ;;
  esac
  case "$ANSWER" in
    *"$(printf '\r')"*) rm -f "$WORK_ENV"; die "$label: carriage returns are not allowed in values" ;;
  esac
  case "$forbidden" in
    *b*)
      case "$ANSWER" in
        *\"* | *\\*) rm -f "$WORK_ENV"; die "$label: double quotes and backslashes are not allowed in this value" ;;
      esac
      ;;
  esac
}

# ask KEY [DEFAULT]: ask for an environment value and append KEY='value' to .env.
ask() {
  key=$1
  read_answer "$key" "${2:-}"
  if [ -z "$ANSWER" ]; then
    for r in $REQUIRED; do
      if [ "$r" = "$key" ]; then
        rm -f "$WORK_ENV"
        die "$key is required"
      fi
    done
    return 0
  fi
  printf "%s='%s'\n" "$key" "$ANSWER" >> "$WORK_ENV"
}

# ask_app: asks four facts about one app and writes LICTOR_APPS (one app; edit .env for more).
ask_app() {
  products=$1
  app_ids=""
  for f in "App id (lowercase letters, digits, - or _)" "App name shown to users" "Android package name" "SHA-256 signing certificate fingerprint (AA:BB:...)"; do
    read_answer "$f" "" b
    if [ -z "$ANSWER" ]; then
      rm -f "$WORK_ENV"
      die "$f is required"
    fi
    app_ids="$app_ids$ANSWER
"
  done
  app_id=$(printf '%s' "$app_ids" | sed -n 1p)
  app_name=$(printf '%s' "$app_ids" | sed -n 2p)
  app_pkg=$(printf '%s' "$app_ids" | sed -n 3p)
  app_fp=$(printf '%s' "$app_ids" | sed -n 4p)
  printf "LICTOR_APPS='[{\"id\":\"%s\",\"name\":\"%s\",\"package\":\"%s\",\"product\":\"%s\",\"sha256\":[\"%s\"]}]'\n" \
    "$app_id" "$app_name" "$app_pkg" "${products%%:*}" "$app_fp" >> "$WORK_ENV"
}

if [ -e .env ]; then
  if [ -n "$ENV_SRC" ]; then
    printf 'note: .env already exists; --env-file is ignored\n'
  fi
  printf 'Keeping existing .env (only LICTOR_VERSION is updated).\n'
  chmod 600 .env
  set_key LICTOR_VERSION "$VERSION"
else
  # The new .env is assembled in .env.new and moved into place only when complete.
  WORK_ENV=.env.new
  rm -f "$WORK_ENV"
  : > "$WORK_ENV"
  chmod 600 "$WORK_ENV"
  case "$ENV_SRC" in
    https://*)
      curl -fsSL --proto =https --proto-redir =https -o "$WORK_ENV" "$ENV_SRC" || {
        rm -f "$WORK_ENV"
        die "could not download the env file"
      }
      chmod 600 "$WORK_ENV"
      ;;
    "")
      exec 3< "$TTY"
      printf 'Answer the questions below. Values are stored in %s/.env (mode 600).\n' "$(pwd)" >&2
      ask LICTOR_PUBLIC_URL
      ask YOOKASSA_SHOP_ID
      ask YOOKASSA_SECRET_KEY
      ask LICTOR_PRODUCTS
      ask_app "$(get_val LICTOR_PRODUCTS "$WORK_ENV")"
      ask SMTP_HOST
      ask SMTP_PORT 587
      ask SMTP_FROM
      ask SMTP_USER
      ask SMTP_PASS
      ask SMTP_TLS starttls
      exec 3<&-
      ;;
    *) cat "$ENV_SRC" > "$WORK_ENV" ;;
  esac
  if [ -n "$ENV_SRC" ]; then
    check_required
  fi
  if grep -q '\$' "$WORK_ENV"; then
    printf 'warning: .env contains a dollar sign; Compose interpolates it unless the value is in single quotes\n' >&2
  fi
  if [ -n "$(tail -c 1 "$WORK_ENV")" ]; then
    printf '\n' >> "$WORK_ENV"
  fi
  for k in LICTOR_SIGNING_KEY LICTOR_CODE_HMAC_KEY; do
    v=$(get_val "$k" "$WORK_ENV")
    if [ -z "$v" ] || [ "$v" = "CHANGE_ME" ]; then
      set_key "$k" "$(head -c 32 /dev/urandom | base64)"
    fi
  done
  set_key LICTOR_VERSION "$VERSION"
  mv .env.new .env
  WORK_ENV=.env
fi

# --- start -----------------------------------------------------------------
docker compose pull
if [ "$YES" -ne 1 ]; then
  printf 'Start the service now? [y/N]: ' >&2
  answer=""
  IFS= read -r answer < "$TTY" || answer=""
  case "$answer" in
    y | Y | yes | YES) ;;
    *)
      printf 'Not started. Run "docker compose up -d" in %s when ready.\n' "$(pwd)"
      exit 0
      ;;
  esac
fi
docker compose up -d

printf 'Waiting for the service to become healthy (up to 60 s)...\n'
healthy=0
i=0
while [ "$i" -lt 30 ]; do
  cid=$(docker compose ps -q lictor 2> /dev/null || true)
  if [ -n "$cid" ]; then
    state=$(docker inspect --format '{{.State.Health.Status}}' "$cid" 2> /dev/null || true)
    if [ "$state" = "healthy" ]; then
      healthy=1
      break
    fi
  fi
  i=$((i + 1))
  sleep 2
done
if [ "$healthy" -ne 1 ]; then
  die "the service did not become healthy in 60 s; check: docker compose logs lictor (in $(pwd))"
fi

# --- summary ---------------------------------------------------------------
PORT=$(get_val LICTOR_PORT .env)
PORT=${PORT:-8080}
PUBLIC_URL=$(get_val LICTOR_PUBLIC_URL .env)
printf '\nLictor %s is running.\n\n' "$VERSION"
printf 'Public key (embed it in your app):\n'
if ! curl -fsS "http://127.0.0.1:$PORT/v1/pubkey"; then
  printf '(port %s is not reachable from this host; this is normal when a reverse proxy network replaces the published port)\n' "$PORT"
  printf 'Read it with: curl -fsS %s/v1/pubkey\n' "${PUBLIC_URL%/}"
  printf 'Check the service with: docker compose exec lictor /lictor healthcheck'
fi
printf '\n\nYooKassa webhook URL (set it in the YooKassa dashboard):\n  %s/v1/webhooks/yookassa\n\n' "${PUBLIC_URL%/}"
cat << EOF2
App Links:     curl -i ${PUBLIC_URL%/}/.well-known/assetlinks.json   (must answer 200 without redirects)
Health check:  curl -fsS http://127.0.0.1:$PORT/v1/health   or   docker compose exec lictor /lictor healthcheck
Logs:          cd $(pwd) && docker compose logs -f lictor
Update:        sh bootstrap.sh --dir $(pwd)            (latest release)
Roll back:     sh bootstrap.sh --dir $(pwd) --version <old tag>
               (the database schema only moves forward: restore a backup taken before the update)
EOF2
