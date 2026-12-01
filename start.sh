#!/bin/sh
# Resilience/brute-force test harness for java-api, golang-api, csharp-api,
# python-api and rust-api.
#
# The rate-limit, account-lockout and IP-ban defenses live in memory in each
# API, and they recover only over time. So running one scenario and then
# another against the SAME running processes contaminates the second run: the
# IP may still be banned and the token buckets still drained from the first.
#
# To measure every technique from a clean state, the default flow runs the
# FULL scenario suite and RESTARTS all APIs between each scenario, so each one
# starts against freshly-booted servers with zeroed limiter/ban state. One
# report per scenario is written to restest/out/<scenario>.json.
#
# Usage:
#   ./start.sh                 run the full suite, restarting APIs per scenario
#   ./start.sh --no-prompt     same, but don't ask for confirmation
#   ./start.sh --scenario NAME run a single scenario against freshly-booted APIs
#   ./start.sh --serve         just start all APIs once and keep them up
#                              (manual poking; state is NOT zeroed between runs)
#
# Ctrl-C (or finishing) stops every API this script started.

ROOT=$(cd "$(dirname "$0")" && pwd)
RUN_DIR="$ROOT/.run"
PIDS_FILE="$RUN_DIR/pids"
OUT_DIR="$ROOT/restest/out"
mkdir -p "$RUN_DIR" "$OUT_DIR"
: > "$PIDS_FILE"

JAVA_PORT=${JAVA_PORT:-8881}
GO_PORT=${GO_PORT:-8882}
CSHARP_PORT=${CSHARP_PORT:-8883}
PYTHON_PORT=${PYTHON_PORT:-8884}
RUST_PORT=${RUST_PORT:-8885}

# ---------------------------------------------------------------------------
# Colored logging
# ---------------------------------------------------------------------------

# Each line starts with a level badge on a colored background. Logs go to
# stderr: start_targets runs inside $(...), so anything printed to stdout
# there would be captured instead of shown. Color is used only when stderr is
# a terminal and NO_COLOR is unset.
if [ -t 2 ] && [ -z "${NO_COLOR+x}" ]; then
  ESC=$(printf '\033')
  C_RESET="$ESC[0m"; C_BOLD="$ESC[1m"
  B_INFO="$ESC[44;97m"; B_LOAD="$ESC[46;30m"; B_OK="$ESC[42;30m"
  B_WARN="$ESC[43;30m"; B_ERROR="$ESC[41;97m"; B_HEAD="$ESC[1;104;97m"
else
  C_RESET=""; C_BOLD=""
  B_INFO=""; B_LOAD=""; B_OK=""; B_WARN=""; B_ERROR=""; B_HEAD=""
fi

# badge <style> <label>: the padded label, colored or in [brackets].
badge() {
  if [ -n "$1" ]; then printf '%s %-5s %s' "$1" "$2" "$C_RESET"
  else printf '[%s]' "$2"; fi
}
info()  { printf '%s %s\n' "$(badge "$B_INFO" INFO)" "$*" >&2; }
load()  { printf '%s %s\n' "$(badge "$B_LOAD" LOAD)" "$*" >&2; }
ok()    { printf '%s %s\n' "$(badge "$B_OK" OK)" "$*" >&2; }
warn()  { printf '%s %s\n' "$(badge "$B_WARN" WARN)" "$*" >&2; }
error() { printf '%s %s\n' "$(badge "$B_ERROR" ERROR)" "$*" >&2; }

# header <text>: a full-width band separating the big phases of a run.
header() {
  echo >&2
  if [ -n "$B_HEAD" ]; then
    printf '%s %-70s %s\n' "$B_HEAD" "$*" "$C_RESET" >&2
  else
    echo "============================================================" >&2
    echo "$*" >&2
    echo "============================================================" >&2
  fi
}

# .NET is often installed in $HOME/.dotnet without being on PATH.
if ! command -v dotnet >/dev/null 2>&1 && [ -x "$HOME/.dotnet/dotnet" ]; then
  PATH="$HOME/.dotnet:$PATH"
  DOTNET_ROOT="$HOME/.dotnet"
  export PATH DOTNET_ROOT
fi

# ---------------------------------------------------------------------------
# Process lifecycle
# ---------------------------------------------------------------------------

# stop_apis kills every process this script started (tracked in PIDS_FILE) and
# clears the file. Each API runs in its own session/process group, so we kill
# the whole group.
stop_apis() {
  [ -s "$PIDS_FILE" ] || return 0
  while read -r pid; do
    [ -n "$pid" ] || continue
    kill -s TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null
  done < "$PIDS_FILE"
  sleep 1
  while read -r pid; do
    [ -n "$pid" ] || continue
    kill -s KILL -- "-$pid" 2>/dev/null
  done < "$PIDS_FILE"
  : > "$PIDS_FILE"
}

cleanup() {
  trap '' INT TERM
  echo >&2
  load "Stopping APIs..."
  stop_apis
  ok "Done."
}
trap 'cleanup; exit 130' INT TERM
trap cleanup EXIT

need() {
  command -v "$1" >/dev/null 2>&1 || { warn "Missing '$1' ($2) - skipping."; return 1; }
}

api_port() {
  case "$1" in
    java) echo "$JAVA_PORT" ;;
    go) echo "$GO_PORT" ;;
    csharp) echo "$CSHARP_PORT" ;;
    python) echo "$PYTHON_PORT" ;;
    rust) echo "$RUST_PORT" ;;
  esac
}

api_dir() {
  case "$1" in
    java) echo java-api ;;
    go) echo golang-api ;;
    csharp) echo csharp-api ;;
    python) echo python-api ;;
    rust) echo rust-api ;;
  esac
}

# start_one <name> boots a single API by name, backgrounded in its own
# session, and records its pid in PIDS_FILE.
start_one() {
  name=$1
  port=$(api_port "$name")
  dir=$(api_dir "$name")
  log="$RUN_DIR/$name.log"
  case "$name" in
    java) set -- ./mvnw -q spring-boot:run ;;
    go) set -- go run ./cmd/api ;;
    csharp) set -- dotnet run --urls "http://localhost:$port" ;;
    python) set -- .venv/bin/uvicorn app.main:app --port "$port" ;;
    rust) set -- cargo run --release --quiet ;;
    *) error "unknown api '$name'"; return 1 ;;
  esac
  load "Starting ${C_BOLD}$name${C_RESET} on :$port (log: .run/$name.log)"
  if command -v setsid >/dev/null 2>&1; then
    (cd "$ROOT/$dir" && PORT=$port exec setsid "$@" >"$log" 2>&1) &
  else
    (cd "$ROOT/$dir" && PORT=$port exec "$@" >"$log" 2>&1) &
  fi
  echo $! >> "$PIDS_FILE"
}

# wait_healthy <name> <port>: poll /health until up (or give up).
wait_healthy() {
  name=$1; port=$2; tries=0
  printf '%s Waiting for %s' "$(badge "$B_LOAD" LOAD)" "$name" >&2
  while [ $tries -lt 120 ]; do
    if curl -fs "http://localhost:$port/health" >/dev/null 2>&1; then
      printf ' %s\n' "$(badge "$B_OK" UP)" >&2
      return 0
    fi
    printf "." >&2
    tries=$((tries + 1))
    sleep 1
  done
  printf ' %s check .run/%s.log\n' "$(badge "$B_ERROR" DOWN)" "$name" >&2
  return 1
}

# wait_down <port>: wait until nothing answers /health, so a restart doesn't
# race the dying process for the port.
wait_down() {
  port=$1; tries=0
  while [ $tries -lt 60 ]; do
    curl -fs "http://localhost:$port/health" >/dev/null 2>&1 || return 0
    tries=$((tries + 1))
    sleep 1
  done
  return 1
}

# pids_on_port <port>: PIDs listening on a TCP port. Unions every available
# tool (fuser/lsof/ss) so a transient empty read from one doesn't hide a live
# listener, and dedupes the result. One PID per line.
pids_on_port() {
  port=$1
  {
    command -v fuser >/dev/null 2>&1 && fuser "$port/tcp" 2>/dev/null | tr ' \t' '\n'
    command -v lsof >/dev/null 2>&1 && lsof -ti "tcp:$port" -sTCP:LISTEN 2>/dev/null
    command -v ss >/dev/null 2>&1 && ss -ltnpH "sport = :$port" 2>/dev/null | grep -o 'pid=[0-9]*' | cut -d= -f2
  } | grep -E '^[0-9]+$' | sort -u
}

# reclaim_port <port>: kill whatever is listening on the port and wait for it
# to free up. Used to take over a leftover API from a previous run so we can
# restart it with clean limiter/ban state.
reclaim_port() {
  port=$1
  pids=$(pids_on_port "$port" | tr '\n' ' ')
  if [ -z "$pids" ]; then
    error ":$port occupied but no PID found (lacking fuser/lsof/ss?) - cannot reclaim"
    return 1
  fi
  load "reclaiming :$port (stopping PID(s):$pids )"
  # shellcheck disable=SC2086
  kill -TERM $pids 2>/dev/null
  wait_down "$port" && return 0
  # shellcheck disable=SC2086
  kill -KILL $pids 2>/dev/null
  wait_down "$port"
}

# start_targets starts every managed API, waits for health, and echoes the
# space-separated list that actually came up.
start_targets() {
  up=""
  for name in $TARGETS; do
    start_one "$name"
  done
  for name in $TARGETS; do
    if wait_healthy "$name" "$(api_port "$name")"; then
      up="$up $name"
    fi
  done
  echo "$up"
}

# skip_flags <up-list>: emit --no-<name> for every managed API not in the list,
# so restest only targets the ones that are actually healthy.
skip_flags() {
  up=" $1 "
  flags=""
  for n in java go csharp python rust; do
    case "$up" in
      *" $n "*) ;;
      *) flags="$flags --no-$n" ;;
    esac
  done
  echo "$flags"
}

# ---------------------------------------------------------------------------
# Setup: figure out which APIs we can manage
# ---------------------------------------------------------------------------

need curl "needed for health checks" || exit 1
need go "Go 1.26 (needed to build/run restest)" || exit 1

TARGETS=""
need java "JDK 17" && TARGETS="$TARGETS java"
# go is required above, so the go API is always buildable
TARGETS="$TARGETS go"
need dotnet ".NET 8 SDK" && TARGETS="$TARGETS csharp"
if need python3 "Python 3"; then
  if [ ! -x "$ROOT/python-api/.venv/bin/uvicorn" ]; then
    load "Creating python-api virtualenv..."
    (cd "$ROOT/python-api" && python3 -m venv .venv && .venv/bin/pip install -q -r requirements.txt) \
      || error "python-api setup failed"
  fi
  [ -x "$ROOT/python-api/.venv/bin/uvicorn" ] && TARGETS="$TARGETS python"
fi
if need cargo "Rust toolchain"; then
  # Compile up front so the first scenario's health wait doesn't time out on
  # a cold build.
  load "Building rust-api..."
  (cd "$ROOT/rust-api" && cargo build --release --quiet) \
    && TARGETS="$TARGETS rust" || error "rust-api build failed"
fi

# Trim leading space.
TARGETS=$(echo "$TARGETS" | sed 's/^ *//')
[ -n "$TARGETS" ] || { error "No API can be managed."; exit 1; }

# A port may already be occupied by a leftover API from a previous run. Since
# these are our own services on loopback (they answer /health), we must take
# them over to restart them with clean limiter/ban state — otherwise the old
# state would leak between scenarios and contaminate the comparison. Pass
# --no-reclaim to skip occupied ports instead of reclaiming them.
RECLAIM=1
case " $* " in *" --no-reclaim "*) RECLAIM=0 ;; esac

MANAGED=""
for name in $TARGETS; do
  port=$(api_port "$name")
  if curl -fs "http://localhost:$port/health" >/dev/null 2>&1; then
    if [ "$RECLAIM" = 1 ]; then
      warn "Port :$port ($name) already in use by a previous run"
      if reclaim_port "$port"; then
        MANAGED="$MANAGED $name"
      else
        error "could not free :$port - skipping '$name'"
      fi
    else
      warn ":$port ($name) already in use and --no-reclaim set - skipping '$name'."
    fi
  else
    MANAGED="$MANAGED $name"
  fi
done
TARGETS=$(echo "$MANAGED" | sed 's/^ *//')
[ -n "$TARGETS" ] || { error "No API left to manage (ports occupied and could not be reclaimed)."; exit 1; }

info "Managed APIs: ${C_BOLD}$TARGETS${C_RESET}"

# ---------------------------------------------------------------------------
# --serve: just bring everything up once and wait (no clean-room guarantees)
# ---------------------------------------------------------------------------

if [ "$1" = "--serve" ]; then
  up=$(start_targets)
  [ -n "$up" ] || { error "No API became healthy."; exit 1; }
  header "APIs running"
  for name in $up; do
    ok "$name  http://localhost:$(api_port "$name")"
  done
  echo >&2
  warn "rate-limit/ban state is NOT reset between manual runs here."
  info "Press Ctrl-C to stop."
  while :; do sleep 3600; done
fi

# ---------------------------------------------------------------------------
# Build restest once and discover the scenario list
# ---------------------------------------------------------------------------

RESTEST="$RUN_DIR/restest"
load "Building restest..."
(cd "$ROOT/restest" && go build -o "$RESTEST" ./cmd/restest) || { error "restest build failed"; exit 1; }

ALL_SCENARIOS=$("$RESTEST" --help 2>&1 | sed -n 's/.*scenario to run (\[\(.*\)\]).*/\1/p')
[ -n "$ALL_SCENARIOS" ] && info "Scenarios: $ALL_SCENARIOS"

# Single-scenario mode: ./start.sh --scenario NAME
if [ "$1" = "--scenario" ] && [ -n "$2" ]; then
  SCENARIOS=$2
else
  SCENARIOS=$ALL_SCENARIOS
  if [ "$1" != "--no-prompt" ]; then
    echo >&2
    warn "This runs EVERY scenario above, restarting all APIs between each one so"
    warn "every technique is measured against clean rate-limit/ban state."
    printf "Run the full suite now? [y/N] " >&2
    read -r answer
    case "$answer" in
      y|Y|yes|YES|s|S|sim) ;;
      *) info "Aborted."; exit 0 ;;
    esac
  fi
fi

[ -n "$SCENARIOS" ] || { error "No scenarios to run."; exit 1; }

# ---------------------------------------------------------------------------
# Run each scenario against freshly-booted APIs
# ---------------------------------------------------------------------------

RESULTS=""
for scenario in $SCENARIOS; do
  header "Scenario: $scenario  (restarting APIs for a clean state)"

  # Tear down whatever is running and wait for the ports to free up.
  stop_apis
  for name in $TARGETS; do
    wait_down "$(api_port "$name")" || warn ":$(api_port "$name") still busy, continuing"
  done

  up=$(start_targets)
  if [ -z "$up" ]; then
    error "No API became healthy for '$scenario' - skipping."
    RESULTS="$RESULTS
skip $scenario: SKIPPED (no healthy API)"
    continue
  fi

  skip=$(skip_flags "$up")
  # Run from the repo root with a relative report path, so the logs show
  # restest/out/<scenario>.json instead of an absolute path.
  # shellcheck disable=SC2086
  (cd "$ROOT" && "$RESTEST" --scenario "$scenario" --report "restest/out/$scenario.json" \
    --java "http://localhost:$JAVA_PORT" \
    --go "http://localhost:$GO_PORT" \
    --csharp "http://localhost:$CSHARP_PORT" \
    --python "http://localhost:$PYTHON_PORT" \
    --rust "http://localhost:$RUST_PORT" \
    $skip)
  # restest exits non-zero on failed contract checks or a tool error.
  if [ $? -eq 0 ]; then status=ok; else status=fail; fi
  RESULTS="$RESULTS
$status $scenario -> restest/out/$scenario.json (targets:$up)"
done

header "Suite finished. Reports:"
echo "$RESULTS" | while read -r status line; do
  case "$status" in
    ok) ok "$line" ;;
    fail) error "$line" ;;
    skip) warn "$line" ;;
  esac
done
