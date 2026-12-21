#!/bin/sh
# Tests for bootstrap.sh using stub docker and curl programs: no network, no Docker.
# Run: sh test/bootstrap_test.sh
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

SECRET="sekrit-VALUE-123"
FAILS=0
ALL_OUT="$WORK/all-output.txt"
: > "$ALL_OUT"

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  FAILS=$((FAILS + 1))
}
pass() { printf 'ok: %s\n' "$*"; }

check() { # check DESCRIPTION CONDITION-EXIT-CODE
  if [ "$2" -eq 0 ]; then pass "$1"; else fail "$1"; fi
}

# --- stubs -------------------------------------------------------------------
STUBS="$WORK/stubs"
mkdir -p "$STUBS"
FIXTURES="$WORK/fixtures"
mkdir -p "$FIXTURES"
printf 'name: lictor\nservices: {}\n' > "$FIXTURES/compose.yaml"
if command -v sha256sum > /dev/null 2>&1; then
  GOOD_SUM=$(sha256sum "$FIXTURES/compose.yaml" | cut -d ' ' -f 1)
else
  GOOD_SUM=$(shasum -a 256 "$FIXTURES/compose.yaml" | cut -d ' ' -f 1)
fi
printf '%s  compose.yaml\n%s  bootstrap.sh\n' "$GOOD_SUM" "0000" > "$FIXTURES/SHA256SUMS.good"
printf '%s  compose.yaml\n' "0000000000000000000000000000000000000000000000000000000000000000" > "$FIXTURES/SHA256SUMS.bad"
cat > "$FIXTURES/remote.env" << EOF2
LICTOR_PUBLIC_URL=https://api.example.com
YOOKASSA_SHOP_ID=12345
YOOKASSA_SECRET_KEY=$SECRET
LICTOR_PRODUCTS=premium:100.00:RUB:Premium license
LICTOR_APPS='[{"id":"app1","name":"Example App","package":"com.example.app","product":"premium","sha256":["AA:AA"]}]'
SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_FROM=noreply@example.com
EOF2

cat > "$STUBS/docker" << 'EOF2'
#!/bin/sh
echo "$*" >> "$STUB_LOG"
case "$1 $2" in
  "compose version")
    [ -z "${STUB_NO_COMPOSE:-}" ] || exit 1
    echo "Docker Compose version v2.0.0"
    ;;
  "compose ps") echo "container123" ;;
esac
if [ "$1" = "inspect" ]; then echo healthy; fi
exit 0
EOF2

cat > "$STUBS/curl" << 'EOF2'
#!/bin/sh
out=""
url=""
all="$*"
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift ;;
    -w) shift ;;
    http://* | https://*) url="$1" ;;
  esac
  shift
done
echo "curl $all" >> "$STUB_LOG"
emit() { if [ -n "$out" ] && [ "$out" != /dev/null ]; then cat > "$out"; else cat; fi; }
case "$url" in
  */releases/latest) printf '%s' "${STUB_REDIRECT:-https://github.com/darmoise/lictor-server/releases/tag/v1.2.3}" ;;
  */compose.yaml) emit < "$STUB_FIXTURES/compose.yaml" ;;
  */SHA256SUMS)
    if [ -n "${STUB_BAD_SUM:-}" ]; then emit < "$STUB_FIXTURES/SHA256SUMS.bad"; else emit < "$STUB_FIXTURES/SHA256SUMS.good"; fi
    ;;
  https://example.com/remote.env) emit < "$STUB_FIXTURES/remote.env" ;;
  */v1/pubkey) printf '{"kid":"abcd","alg":"Ed25519","public_key":"AAAA"}' ;;
  *) exit 22 ;;
esac
exit 0
EOF2
chmod +x "$STUBS/docker" "$STUBS/curl"

# The stubs must be executable (a noexec TMPDIR would make every check meaningless).
if ! PATH="$STUBS:$PATH" STUB_LOG=/dev/null docker compose version > /dev/null 2>&1; then
  printf 'cannot execute stub programs in %s; set TMPDIR to an executable location\n' "$WORK" >&2
  exit 1
fi

# Copy of the script whose terminal device is replaced by a scripted answers file.
make_variant() { # make_variant NAME TTY-PATH
  sed "s#^TTY=/dev/tty#TTY=$2#" "$ROOT/bootstrap.sh" > "$WORK/$1.sh"
}
make_variant plain "/nonexistent/tty"

STUB_LOG="$WORK/docker.log"
export STUB_LOG STUB_FIXTURES="$FIXTURES"
PATH="$STUBS:$PATH"
export PATH

# run_bs SCRIPT ARGS...: runs bootstrap, stores output in $WORK/out and status in $RC.
run_bs() {
  script=$1
  shift
  RC=0
  : > "$STUB_LOG"
  sh "$WORK/$script.sh" "$@" > "$WORK/out" 2>&1 < /dev/null || RC=$?
  cat "$WORK/out" >> "$ALL_OUT"
}

perm_of() { stat -c '%a' "$1" 2> /dev/null || stat -f '%Lp' "$1"; }

# --- 1. missing compose plugin -> exit 1 ---------------------------------------
STUB_NO_COMPOSE=1
export STUB_NO_COMPOSE
run_bs plain --dir "$WORK/d0" --env-file "$FIXTURES/remote.env" --yes
unset STUB_NO_COMPOSE
check "missing compose plugin exits 1" "$([ "$RC" -eq 1 ] && echo 0 || echo 1)"

# --- 2. --env-file with CHANGE_ME -> exit 1, key names only ---------------------
sed 's/^YOOKASSA_SECRET_KEY=.*/YOOKASSA_SECRET_KEY=CHANGE_ME/; s/^SMTP_HOST=.*/SMTP_HOST=CHANGE_ME/' "$FIXTURES/remote.env" > "$WORK/bad.env"
sed -i.bak '/^LICTOR_APPS=/d' "$WORK/bad.env"
run_bs plain --dir "$WORK/d1" --env-file "$WORK/bad.env" --yes
check "CHANGE_ME in --env-file exits 1" "$([ "$RC" -eq 1 ] && echo 0 || echo 1)"
check "error names the missing keys" "$(grep -q 'YOOKASSA_SECRET_KEY' "$WORK/out" && grep -q 'SMTP_HOST' "$WORK/out" && echo 0 || echo 1)"
check "missing LICTOR_APPS is reported too" "$(grep -q 'LICTOR_APPS' "$WORK/out" && echo 0 || echo 1)"
check "no .env is left behind after a failed check" "$([ ! -e "$WORK/d1/.env" ] && echo 0 || echo 1)"

# --- 3. no tty and no --env-file -> exit 1 ---------------------------------------
run_bs plain --dir "$WORK/d2" --yes
check "no tty and no --env-file exits 1" "$([ "$RC" -eq 1 ] && echo 0 || echo 1)"
check "hint mentions --env-file" "$(grep -q -e '--env-file' "$WORK/out" && echo 0 || echo 1)"

# --- 4. http env file is rejected -------------------------------------------------
run_bs plain --dir "$WORK/d3" --env-file http://example.com/remote.env --yes
check "http --env-file is rejected" "$([ "$RC" -eq 1 ] && echo 0 || echo 1)"

# --- 5. wrong checksum aborts -----------------------------------------------------
STUB_BAD_SUM=1
export STUB_BAD_SUM
run_bs plain --dir "$WORK/d4" --env-file "$FIXTURES/remote.env" --yes
unset STUB_BAD_SUM
check "bad compose.yaml checksum exits 1" "$([ "$RC" -eq 1 ] && echo 0 || echo 1)"
check "nothing installed after a bad checksum" "$([ ! -e "$WORK/d4/compose.yaml" ] && [ ! -e "$WORK/d4/.env" ] && echo 0 || echo 1)"

# --- 6. first run with --env-file (https URL) --------------------------------------
D="$WORK/d5"
run_bs plain --dir "$D" --env-file https://example.com/remote.env --yes
check "first run with https env file succeeds" "$([ "$RC" -eq 0 ] && echo 0 || echo 1)"
check ".env has mode 600" "$([ "$(perm_of "$D/.env")" = 600 ] && echo 0 || echo 1)"
check "tag comes from the redirect and is concrete" "$(grep -q "^LICTOR_VERSION='v1.2.3'\$" "$D/.env" && ! grep -q 'latest' "$D/.env" && echo 0 || echo 1)"
SIGN=$(sed -n "s/^LICTOR_SIGNING_KEY='\\(.*\\)'\$/\\1/p" "$D/.env")
HMAC=$(sed -n "s/^LICTOR_CODE_HMAC_KEY='\\(.*\\)'\$/\\1/p" "$D/.env")
check "generated keys are 44 characters" "$([ "${#SIGN}" -eq 44 ] && [ "${#HMAC}" -eq 44 ] && echo 0 || echo 1)"
check "docker was asked to pull and start" "$(grep -q '^compose pull' "$STUB_LOG" && grep -q '^compose up -d' "$STUB_LOG" && echo 0 || echo 1)"
check "docker run is never used" "$(grep -q '^run ' "$STUB_LOG" && echo 1 || echo 0)"
check "summary prints the webhook URL" "$(grep -q 'https://api.example.com/v1/webhooks/yookassa' "$WORK/out" && echo 0 || echo 1)"

check "https env file is downloaded with https-only protocols" "$(grep -q 'curl .*--proto =https --proto-redir =https .*example.com/remote.env' "$STUB_LOG" && echo 0 || echo 1)"

# --- 6b. relative --env-file, and failures never leave a .env -----------------------
cp "$FIXTURES/remote.env" "$WORK/my.env"
RC=0
(cd "$WORK" && sh "$WORK/plain.sh" --dir rel-out --env-file my.env --yes > "$WORK/out" 2>&1 < /dev/null) || RC=$?
cat "$WORK/out" >> "$ALL_OUT"
check "relative --env-file works" "$([ "$RC" -eq 0 ] && [ -s "$WORK/rel-out/.env" ] && grep -q '^YOOKASSA_SHOP_ID=12345' "$WORK/rel-out/.env" && echo 0 || echo 1)"
check "no work files are left after a successful install" "$([ ! -e "$WORK/rel-out/.env.new" ] && [ ! -e "$WORK/rel-out/.env.tmp" ] && echo 0 || echo 1)"

# A broken run (missing required key) leaves neither .env nor .env.new, and the next run behaves like the first.
sed '/^SMTP_FROM=/d' "$FIXTURES/remote.env" > "$WORK/partial.env"
run_bs plain --dir "$WORK/d9" --env-file "$WORK/partial.env" --yes
check "missing required key exits 1" "$([ "$RC" -eq 1 ] && echo 0 || echo 1)"
check "failed run leaves no .env or work files" "$([ ! -e "$WORK/d9/.env" ] && [ ! -e "$WORK/d9/.env.new" ] && [ ! -e "$WORK/d9/.env.tmp" ] && echo 0 || echo 1)"
run_bs plain --dir "$WORK/d9" --env-file "$FIXTURES/remote.env" --yes
check "retry after a failure behaves like a first install" "$([ "$RC" -eq 0 ] && ! grep -q 'Keeping existing' "$WORK/out" && grep -q "^LICTOR_SIGNING_KEY='" "$WORK/d9/.env" && echo 0 || echo 1)"
# A missing file is rejected before anything is created.
run_bs plain --dir "$WORK/d9b" --env-file "$WORK/does-not-exist.env" --yes
check "missing env file leaves no directory content" "$([ "$RC" -eq 1 ] && [ ! -e "$WORK/d9b/.env" ] && echo 0 || echo 1)"
# An interactive run cut short (end of input) leaves nothing behind.
printf '%s\n' "https://license.example.com" "12345" > "$WORK/short-answers"
make_variant short "$WORK/short-answers"
run_bs short --dir "$WORK/d9c" --yes
check "interrupted interactive run leaves no .env" "$([ "$RC" -eq 1 ] && [ ! -e "$WORK/d9c/.env" ] && [ ! -e "$WORK/d9c/.env.new" ] && echo 0 || echo 1)"

# --- 7. second run changes only LICTOR_VERSION --------------------------------------
cp "$D/.env" "$WORK/env.before"
run_bs plain --dir "$D" --version v1.3.0 --yes
check "second run succeeds" "$([ "$RC" -eq 0 ] && echo 0 || echo 1)"
grep -v '^LICTOR_VERSION=' "$WORK/env.before" > "$WORK/b.txt"
grep -v '^LICTOR_VERSION=' "$D/.env" > "$WORK/a.txt"
check "only LICTOR_VERSION changed" "$(cmp -s "$WORK/a.txt" "$WORK/b.txt" && grep -q "^LICTOR_VERSION='v1.3.0'\$" "$D/.env" && echo 0 || echo 1)"
check "keys were not regenerated" "$(grep -q "^LICTOR_SIGNING_KEY='$SIGN'\$" "$D/.env" && grep -q "^LICTOR_CODE_HMAC_KEY='$HMAC'\$" "$D/.env" && echo 0 || echo 1)"
check ".env still has mode 600" "$([ "$(perm_of "$D/.env")" = 600 ] && echo 0 || echo 1)"

# --- 8. interactive run through a scripted terminal ---------------------------------
ANSWERS="$WORK/answers"
printf '%s\n' "https://license.example.com" "12345" "$SECRET" "premium:100.00:RUB:Premium license" \
  "app1" "Example App" "com.example.app" "AA:BB:CC" \
  "smtp.example.com" "" "noreply@example.com" "mailer" "$SECRET-smtp" "" > "$ANSWERS"
make_variant interactive "$ANSWERS"
D="$WORK/d6"
run_bs interactive --dir "$D" --yes
check "interactive run succeeds" "$([ "$RC" -eq 0 ] && echo 0 || echo 1)"
check "interactive values are single-quoted" "$(grep -q "^YOOKASSA_SHOP_ID='12345'\$" "$D/.env" && grep -q "^SMTP_PORT='587'\$" "$D/.env" && grep -q "^SMTP_TLS='starttls'\$" "$D/.env" && echo 0 || echo 1)"
check "interactive LICTOR_APPS is built from four answers" "$(grep -q '^LICTOR_APPS=.\[{"id":"app1","name":"Example App","package":"com.example.app","product":"premium","sha256":\["AA:BB:CC"\]}\].$' "$D/.env" && echo 0 || echo 1)"
check "YOOKASSA_RETURN_URL is not asked for" "$(grep -q 'YOOKASSA_RETURN_URL' "$D/.env" && echo 1 || echo 0)"
check "interactive .env has mode 600" "$([ "$(perm_of "$D/.env")" = 600 ] && echo 0 || echo 1)"

# --- 9. a value with a single quote is rejected --------------------------------------
printf '%s\n' "https://api.example.com" "12'345" > "$ANSWERS"
run_bs interactive --dir "$WORK/d7" --yes
check "single quote in a value exits 1" "$([ "$RC" -eq 1 ] && echo 0 || echo 1)"
check "no .env after a rejected value" "$([ ! -e "$WORK/d7/.env" ] && echo 0 || echo 1)"

# --- 9b. quotes and backslashes in app fields are rejected -----------------------------
printf '%s\n' "https://license.example.com" "12345" "$SECRET" "premium:100.00:RUB:Premium license" 'app"1' > "$ANSWERS"
run_bs interactive --dir "$WORK/d7b" --yes
check "double quote in an app field exits 1" "$([ "$RC" -eq 1 ] && echo 0 || echo 1)"
printf '%s\n' "https://license.example.com" "12345" "$SECRET" "premium:100.00:RUB:Premium license" "app1" 'Ex\ample' > "$ANSWERS"
run_bs interactive --dir "$WORK/d7c" --yes
check "backslash in an app field exits 1" "$([ "$RC" -eq 1 ] && echo 0 || echo 1)"

# --- 10. unusable redirect (no releases yet) ------------------------------------------
STUB_REDIRECT="https://github.com/darmoise/lictor-server/releases"
export STUB_REDIRECT
run_bs plain --dir "$WORK/d8" --env-file "$FIXTURES/remote.env" --yes
unset STUB_REDIRECT
check "missing release tag exits 1" "$([ "$RC" -eq 1 ] && echo 0 || echo 1)"

# --- 11. secrets never reach stdout/stderr --------------------------------------------
check "secret values are not printed" "$(grep -q "$SECRET" "$ALL_OUT" && echo 1 || echo 0)"
check "generated keys are not printed" "$(grep -q "$SIGN" "$ALL_OUT" && echo 1 || echo 0)"

if [ "$FAILS" -ne 0 ]; then
  printf '%s check(s) failed\n' "$FAILS" >&2
  exit 1
fi
printf 'all bootstrap checks passed\n'
