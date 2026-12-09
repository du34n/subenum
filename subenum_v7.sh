#!/usr/bin/env bash
#
# subenum v7 - subdomain enumeration + live-host/DNS probing wrapper
#
#   Stage 1  enumerate : every registered tool -> merged, deduped host list
#   Stage 2  probe     : dnsx resolve -> httpx live-host detail -> report
#
# Add a tool by editing the TOOL REGISTRY block only; everything else is
# data-driven and picks it up automatically.
#
# Usage:
#   ./subenum_v7.sh -u <domain> [-y <year>] [-pn <project>] [-o <output.txt>]
#   ./subenum_v7.sh --selftest       # run internal normalization tests
#
# Works on Linux/macOS and on Windows Git Bash (MSYS/MINGW).

set -euo pipefail

# Bash 4.3+ needed for associative arrays, mapfile and namerefs (local -n).
if [[ -z "${BASH_VERSINFO[0]:-}" ]] \
   || (( BASH_VERSINFO[0] < 4 )) \
   || (( BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] < 3 )); then
  printf '[-] bash 4.3 or newer is required (found: %s)\n' "${BASH_VERSION:-unknown}" >&2
  exit 1
fi

# Windows (Git Bash / MSYS) notes, because both stages depend on them:
#
#  * Git Bash rewrites /foo and //foo style arguments on the way to a child
#    process, which is what turns https://host/ into https:/host/. The target
#    is normalized in-script instead (see normalize_domain), so we must NOT set
#    MSYS_NO_PATHCONV / MSYS2_ARG_CONV_EXCL here: amass, subfinder, dnsx and
#    httpx are native Windows binaries, and disabling the rewrite would hand
#    them unusable MSYS paths like /tmp/xx when we pass -l <file>.
#  * Even with the rewrite on, a path under /tmp is fragile for a native
#    binary, so the scratch dir is created next to the output files on Windows
#    and every file path handed to a tool goes through tool_path().
IS_WINDOWS=0
case "${OSTYPE:-}" in msys*|cygwin*|win*) IS_WINDOWS=1 ;; esac

# ===========================================================================
# TOOL REGISTRY  (the only block you edit to add/remove a tool)
# ===========================================================================
# `go install` source per binary, used only when a binary is missing.
declare -A TOOL_SOURCES=(
  [amass]="github.com/owasp-amass/amass/v4/...@master"
  [subfinder]="github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
  [assetfinder]="github.com/tomnomnom/assetfinder@latest"
  [httpx]="github.com/projectdiscovery/httpx/cmd/httpx@latest"
  [dnsx]="github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
)

# Enumeration tools in run order.  "<binary>|<arg template>", {DOMAIN} filled in.
# Each must print hostnames on stdout. Any surrounding text is tolerated: stage 1
# tokenizes the output and keeps only in-scope hostnames, so formats like
# amass v4's "host (FQDN) --> a_record --> 1.2.3.4 (IPAddress)" work too.
# Missing tools are skipped.
ENUM_TOOLS=(
  "amass|enum -passive -d {DOMAIN}"
  "subfinder|-silent -d {DOMAIN}"
  "assetfinder|--subs-only {DOMAIN}"
)

# Probe-stage args. -nc keeps ANSI colour out of the report file.
# -timeout/-retries matter for CDN-fronted targets: when many hosts share a few
# CDN IPs (e.g. all-Cloudflare), the default 0 retries silently drops requests
# that the edge rate-limits, and httpx returns nothing. These keep it reliable.
DNSX_ARGS=(-silent -nc -a -resp)
HTTPX_ARGS=(-silent -nc -sc -title -td -ip -cl -location -fr -timeout 15 -retries 2)
# Fallback set, used automatically when the full set returns nothing. Older
# httpx builds reject flags like -td/-fr/-location, and a rejected flag makes
# httpx exit with no output at all -- which looks exactly like "no live hosts".
HTTPX_MIN_ARGS=(-silent -nc -sc -title -ip)

# ===========================================================================
# Globals / defaults
# ===========================================================================
VERSION="7.0"
URL="" ; URL_RAW="" ; YEAR="" ; PROJECT="" ; OUTPUT=""
HTTPX_BIN=""            # resolved to the real ProjectDiscovery httpx
WORKDIR=""              # created after validation, wiped on exit
AUTO_INSTALL=1          # --no-install turns this off
KEEP_TEMP=0             # --keep-temp leaves the scratch dir behind
SKIP_PROBE=0            # --skip-probe stops after stage 1
FORMATS="txt"           # --format txt,md,html (comma-separated)
DEBUG=0                 # --debug echoes each command and shows all stderr
DOCTOR=0                # --doctor runs environment/tool diagnostics and exits
LIVE_COUNT=0            # set by httpx_attempt
HTTPX_RC=0              # set by httpx_attempt
declare -a REPORT_MADE=()  # report files written, for the final summary
SUB_COUNT=0; RESOLVED_COUNT=0; LIVE=0; BREAKDOWN=""; REPORT_DATE=""
ENUM_TIMEOUT=600        # per enumeration tool, seconds (0 = no limit)
PROBE_TIMEOUT=1800      # per probe tool, seconds (0 = no limit)
HTTPX_THREADS=""        # --httpx-threads; defaults to 25 on Windows (see below)
TIMEOUT_BIN=""          # timeout/gtimeout if available

declare -A TOOL_LINES=()   # binary -> in-scope hosts contributed
declare -a TOOL_SKIPPED=() # binaries that were not available

# ===========================================================================
# Output helpers
# ===========================================================================
if [[ -t 1 ]]; then
  _B=$'\033[1;34m'; _G=$'\033[1;32m'; _Y=$'\033[1;33m'; _R=$'\033[1;31m'; _0=$'\033[0m'
else
  _B="" ; _G="" ; _Y="" ; _R="" ; _0=""
fi
log()  { printf '%s[*]%s %s\n' "$_B" "$_0" "$*"; }
ok()   { printf '%s[+]%s %s\n' "$_G" "$_0" "$*"; }
warn() { printf '%s[!]%s %s\n' "$_Y" "$_0" "$*"; }
err()  { printf '%s[-]%s %s\n' "$_R" "$_0" "$*" >&2; }
die()  { err "$*"; exit 1; }

cleanup() {
  if [[ -n "${WORKDIR:-}" && -d "$WORKDIR" ]]; then
    if (( KEEP_TEMP )); then
      printf '%s[*]%s scratch dir kept: %s\n' "$_B" "$_0" "$WORKDIR"
    else
      rm -rf "$WORKDIR"
    fi
  fi
  return 0
}
# INT/TERM re-raise so the exit status still reflects the signal and the
# handler does not let the script continue where it was interrupted.
trap cleanup EXIT
trap 'cleanup; trap - INT ; kill -INT $$' INT
trap 'cleanup; exit 143' TERM

new_temp() {
  local path="$WORKDIR/${1:-tmp}.$$.$RANDOM"
  : > "$path"; printf '%s' "$path"
}

# Strip any residual ANSI escapes and CRs (belt-and-suspenders for tools that
# ignore -nc, and for Windows builds that emit CRLF).
# Strip EVERY terminal escape, not just colour, and every CR -- so the report
# file is clean UTF-8 text in an editor, on GitHub, and in a browser, not only
# in a terminal. The previous version matched colour (ESC[..m) alone; dnsx/httpx
# on Windows also emit other CSI/OSC sequences that leaked into the file as the
# "[[35mA[0m]" junk. This covers CSI (ESC[...), OSC (ESC]...BEL) and lone escapes.
clean_stream() {
  sed -e $'s/\033\\][^\a]*\a//g' \
      -e $'s/\033\\[[0-9;?]*[ -/]*[@-~]//g' \
      -e $'s/\033[@-_]//g' \
      -e 's/\r//g'
}

# Surface a tool's stderr. Tools are run with stderr to a file instead of
# /dev/null: a swallowed "flag provided but not defined" or a Windows socket
# error is the usual reason a stage silently returns nothing.
show_stderr() { # show_stderr <file> <label> [lines]
  local f="$1" label="$2" n="${3:-8}"
  [[ -s "$f" ]] || return 0
  (( DEBUG )) && n=100000                      # --debug: show all of it
  warn "$label stderr:"
  { grep -v '^[[:space:]]*$' "$f" || true; } | clean_stream | tail -n "$n" | sed 's/^/      /'
  return 0
}

# Convert a path into the form a native Windows tool can open. No-op elsewhere.
# This is why httpx worked on a single host from stdin but returned nothing with
# -l: it could not open the MSYS path it was given.
tool_path() {
  local p="${1:-}"
  if (( IS_WINDOWS )) && command -v cygpath >/dev/null 2>&1; then
    cygpath -w "$p" 2>/dev/null || printf '%s' "$p"
  else
    printf '%s' "$p"
  fi
}

# Convert a Windows path (C:\Users\x\go\bin) to a Unix one Git Bash can test.
to_unix_path() {
  local p="${1:-}"
  [[ -z "$p" ]] && return 0
  if command -v cygpath >/dev/null 2>&1; then cygpath -u "$p" 2>/dev/null || printf '%s' "$p"
  else printf '%s' "$p"; fi
}

usage() {
  cat <<EOF
subenum v$VERSION - subdomain enumeration + live-host probing

Usage: $0 -u <domain> [-y <year>] [-pn <project>] [-o <output.txt>] [options]

Required:
  -u,  --url, --domain   Target root domain. A full URL is accepted and
                         normalized (https://example.com/path -> example.com)

Optional:
  -y,  --year            Year tag for filenames          (default: current year)
  -pn, --project         Project name for filenames      (default: first label of domain)
  -o,  --output          Final report filename            (default: report.txt)
       --skip-probe      Stage 1 only (no dnsx/httpx)
       --format LIST     Report formats: txt,md,html (default: txt). Comma-sep.
                         e.g. --format txt,html  writes both a .txt and a .html
       --no-install      Never run 'go install'; fail if a tool is missing
       --enum-timeout N  Seconds per enumeration tool     (default: $ENUM_TIMEOUT, 0 = none)
       --probe-timeout N Seconds per probe tool           (default: $PROBE_TIMEOUT, 0 = none)
       --httpx-threads N httpx concurrency (lower it if Windows drops sockets)
       --keep-temp       Keep the scratch directory
       --debug           Echo every command and show full tool stderr
       --doctor          Diagnose tools + single-host dnsx/httpx test, then exit
       --selftest        Run internal domain-normalization tests and exit
  -V,  --version         Print version
  -h,  --help            Show this help

Output (prefixed with <project>_<year>_):
  <project>_<year>_subdomains.txt   Stage 1: merged, deduped subdomains
  <project>_<year>_<output>         Stage 2: combined report
EOF
}

# ===========================================================================
# Domain handling
# ===========================================================================
# A single DNS name, already lowercased. Requires at least one dot, rejects
# empty/over-long labels. Underscores are allowed (valid in service labels).
is_domain() {
  local d="${1:-}"
  (( ${#d} >= 4 && ${#d} <= 253 )) || return 1
  [[ "$d" =~ ^[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?)+$ ]]
}

# Turn whatever the user typed into a bare hostname, or print nothing.
# Handles: full URLs, scheme with one slash (Git Bash collapses https:// to
# https:/), bare "scheme:host", userinfo, ports, paths, query/fragment,
# wildcards, trailing dots, backslashes, CR/LF, mixed case, surrounding
# whitespace, and Windows paths MSYS may have expanded the argument into.
normalize_domain() {
  local d="${1:-}"
  d="${d//$'\r'/}"; d="${d//$'\n'/}"; d="${d//$'\t'/ }"
  d="${d//\\//}"                                  # backslash -> slash
  d="$(printf '%s' "$d" | tr '[:upper:]' '[:lower:]')"
  d="${d#"${d%%[![:space:]]*}"}"                  # trim leading whitespace
  d="${d%"${d##*[![:space:]]}"}"                  # trim trailing whitespace
  d="${d//\"/}"; d="${d//\'/}"                    # stray quotes
  [[ -z "$d" ]] && return 0

  # scheme:// , scheme:/ , scheme:  (no dot in the scheme, so "example.com:443"
  # is read as host:port rather than as a scheme)
  if [[ "$d" =~ ^[a-z][a-z0-9+-]*:/*(.*)$ ]]; then d="${BASH_REMATCH[1]}"; fi
  d="${d%%[?#]*}"                                 # drop query/fragment
  d="${d#/}"                                      # leading slash from //host

  local authority="${d%%/*}"
  authority="${authority##*@}"                    # user:pass@
  authority="${authority%%:*}"                    # :port
  authority="${authority#\*.}"                    # wildcard
  authority="${authority%%.}"                     # trailing root dot
  if is_domain "$authority"; then printf '%s' "$authority"; return 0; fi

  # Fallback: the argument arrived as a path (MSYS sometimes prefixes the
  # install root). Keep the last path segment that still looks like a domain.
  local -a segs=(); local seg best=""
  IFS='/' read -r -a segs <<< "$d"
  for seg in "${segs[@]}"; do
    seg="${seg##*@}"; seg="${seg%%:*}"; seg="${seg#\*.}"; seg="${seg%%.}"
    is_domain "$seg" && best="$seg"
  done
  printf '%s' "$best"
}

selftest() {
  local -a cases=(
    "https://sub.example.org/|sub.example.org"
    "https:/sub.example.org/|sub.example.org"
    "https:sub.example.org|sub.example.org"
    "http://sub.example.org|sub.example.org"
    "sub.example.org|sub.example.org"
    "HTTPS://WWW.Example.COM:8443/a/b?x=1#frag|www.example.com"
    "*.example.com|example.com"
    "user:pass@example.com/admin|example.com"
    "example.com.|example.com"
    "  example.com  |example.com"
    "C:/Program Files/Git/sub.example.org/|sub.example.org"
    "//example.com/x|example.com"
    "example.com:443|example.com"
    "localhost|"
    "not a domain|"
    "|"
  )
  local c input want got fails=0
  for c in "${cases[@]}"; do
    input="${c%%|*}"; want="${c#*|}"
    got="$(normalize_domain "$input")"
    if [[ "$got" == "$want" ]]; then
      ok "normalize('$input') = '$got'"
    else
      err "normalize('$input') = '$got' (expected '$want')"; fails=$((fails+1))
    fi
  done
  # CR-terminated input, as produced by CRLF files/pasted args
  got="$(normalize_domain $'https://sub.example.org/\r')"
  if [[ "$got" == "sub.example.org" ]]; then ok "normalize(CR-terminated URL) = '$got'"
  else err "normalize(CR-terminated URL) = '$got'"; fails=$((fails+1)); fi

  (( fails == 0 )) && { ok "selftest passed"; exit 0; }
  err "$fails selftest failure(s)"; exit 1
}

# Keep filenames to characters that are safe on every filesystem.
sanitize_token() {
  local s="${1:-}"
  s="$(basename -- "$s")"
  s="${s//[^A-Za-z0-9._-]/_}"
  s="${s#.}"
  printf '%s' "$s"
}

# ===========================================================================
# Argument parsing / validation
# ===========================================================================
need_val() { # need_val <flag> <count-remaining>
  (( $2 >= 2 )) || die "Option '$1' requires a value."
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -u|--url|--domain)  need_val "$1" $#; URL_RAW="$2";  shift 2 ;;
    -y|--year)          need_val "$1" $#; YEAR="$2";     shift 2 ;;
    -pn|--project)      need_val "$1" $#; PROJECT="$2";  shift 2 ;;
    -o|--output)        need_val "$1" $#; OUTPUT="$2";   shift 2 ;;
    --enum-timeout)     need_val "$1" $#; ENUM_TIMEOUT="$2";  shift 2 ;;
    --probe-timeout)    need_val "$1" $#; PROBE_TIMEOUT="$2"; shift 2 ;;
    --httpx-threads)    need_val "$1" $#; HTTPX_THREADS="$2"; shift 2 ;;
    --no-install)       AUTO_INSTALL=0; shift ;;
    --keep-temp)        KEEP_TEMP=1;    shift ;;
    --skip-probe)       SKIP_PROBE=1;   shift ;;
    --format)           need_val "$1" $#; FORMATS="$2"; shift 2 ;;
    --debug)            DEBUG=1;        shift ;;
    --doctor)           DOCTOR=1;       shift ;;
    --selftest)         selftest ;;
    -V|--version)       printf 'subenum %s\n' "$VERSION"; exit 0 ;;
    -h|--help)          usage; exit 0 ;;
    -p)  err "Unknown argument: -p (did you mean -pn?)"; usage; exit 1 ;;
    --)  shift; break ;;
    *)   err "Unknown argument: $1"; usage; exit 1 ;;
  esac
done

[[ -n "$URL_RAW" ]] || { err "Missing required argument: -u <domain>"; usage; exit 1; }

URL="$(normalize_domain "$URL_RAW")"
if [[ -z "$URL" ]] || ! is_domain "$URL"; then
  err "Could not read a domain from -u '$URL_RAW'."
  err "Pass a bare domain (example.com) or a full URL (https://example.com/)."
  printf '%s' "$URL_RAW" | LC_ALL=C grep -q '[^[:print:][:space:]]' &&
    err "Non-ASCII input: use the punycode form (e.g. xn--... ) for IDN domains."
  exit 1
fi
if [[ "${URL_RAW}" != "${URL}" ]]; then
  log "Target normalized: '$URL_RAW' -> '$URL'"
fi

YEAR="${YEAR:-$(date -u '+%Y')}"
YEAR="${YEAR//$'\r'/}"
[[ "$YEAR" =~ ^[0-9]{4}$ ]] || die "Year must be 4 digits (got: '$YEAR')."

PROJECT="$(sanitize_token "${PROJECT:-${URL%%.*}}")"
[[ -n "$PROJECT" ]] || die "Project name is empty after sanitizing."

OUTPUT="$(sanitize_token "${OUTPUT:-report.txt}")"
[[ -n "$OUTPUT" ]] || OUTPUT="report.txt"
[[ "$OUTPUT" == *.* ]] || OUTPUT="${OUTPUT}.txt"   # -o myproject -> myproject.txt

[[ "$ENUM_TIMEOUT"  =~ ^[0-9]+$ ]] || die "--enum-timeout must be a whole number of seconds (got: '$ENUM_TIMEOUT')."
[[ "$PROBE_TIMEOUT" =~ ^[0-9]+$ ]] || die "--probe-timeout must be a whole number of seconds (got: '$PROBE_TIMEOUT')."
ENUM_TIMEOUT=$((10#$ENUM_TIMEOUT)); PROBE_TIMEOUT=$((10#$PROBE_TIMEOUT))

PREFIX="${PROJECT}_${YEAR}_"
SUBS_FILE="${PREFIX}subdomains.txt"
REPORT_FILE="${PREFIX}${OUTPUT}"
REPORT_BASE="${REPORT_FILE%.*}"            # drop extension for md/html siblings

# Validate requested formats and build the "want" flags.
FORMATS="$(printf '%s' "$FORMATS" | tr 'A-Z,' 'a-z ' )"
WANT_TXT=0; WANT_MD=0; WANT_HTML=0
for fmt in $FORMATS; do
  case "$fmt" in
    txt)  WANT_TXT=1 ;;
    md|markdown) WANT_MD=1 ;;
    html|htm)    WANT_HTML=1 ;;
    "") ;;
    *) die "Unknown --format '$fmt' (allowed: txt, md, html)." ;;
  esac
done
(( WANT_TXT || WANT_MD || WANT_HTML )) || WANT_TXT=1
# The txt report must never share a name with the md/html siblings.
case "$REPORT_FILE" in *.md|*.html|*.htm) REPORT_FILE="$REPORT_BASE.txt" ;; esac
[[ "$SUBS_FILE" != "$REPORT_FILE" ]] || die "Report name collides with the subdomain list; pick another -o."

# Windows has a much smaller ephemeral-port/socket budget than Linux, and httpx
# at its default concurrency can exhaust it -- every request then fails and the
# run looks like "no live hosts". Cap it unless the user picked a value.
case "${OSTYPE:-}" in
  msys*|cygwin*|win*) HTTPX_THREADS="${HTTPX_THREADS:-25}" ;;
esac
if [[ -n "$HTTPX_THREADS" ]]; then
  [[ "$HTTPX_THREADS" =~ ^[0-9]+$ ]] && (( 10#$HTTPX_THREADS > 0 )) \
    || die "--httpx-threads must be a positive whole number (got: '$HTTPX_THREADS')."
  HTTPX_ARGS+=(-threads "$HTTPX_THREADS")
  HTTPX_MIN_ARGS+=(-threads "$HTTPX_THREADS")
fi

# On Windows keep the scratch dir beside the output files: a relative path works
# for native binaries even when cygpath is unavailable.
if (( IS_WINDOWS )); then
  WORKDIR="$(mktemp -d "./.subenum_tmp.XXXXXX" 2>/dev/null)" \
    || WORKDIR="$(mktemp -d 2>/dev/null)" \
    || die "Could not create a temp directory."
else
  WORKDIR="$(mktemp -d 2>/dev/null)" || die "Could not create a temp directory."
fi

command -v timeout  >/dev/null 2>&1 && TIMEOUT_BIN="timeout"
[[ -z "$TIMEOUT_BIN" ]] && command -v gtimeout >/dev/null 2>&1 && TIMEOUT_BIN="gtimeout"
[[ -z "$TIMEOUT_BIN" ]] && warn "No 'timeout' binary; tool timeouts disabled."

# ===========================================================================
# Tool availability (auto-install missing via `go install`)
# ===========================================================================
# httpx is resolved separately: the name `httpx` clashes with the python-httpx
# CLI (common on Kali), which silently ignores our flags and returns nothing.
required_tools() {
  local t
  for t in "${ENUM_TOOLS[@]}"; do printf '%s\n' "${t%%|*}"; done
  (( SKIP_PROBE )) || printf '%s\n' dnsx
}

go_bin_dir() {
  command -v go >/dev/null 2>&1 || return 0
  local gobin
  gobin="$(go env GOBIN 2>/dev/null || true)"
  [[ -z "$gobin" ]] && gobin="$(go env GOPATH 2>/dev/null || true)/bin"
  to_unix_path "$gobin"
}

# True only for ProjectDiscovery httpx -- its -version banner says projectdiscovery.io.
is_pd_httpx() { "$1" -version 2>&1 | grep -qi projectdiscovery; }

# Point HTTPX_BIN at the real ProjectDiscovery httpx, or return 1 if not found.
# Prefers httpx-toolkit (Kali's PD binary name), then a PD `httpx` on PATH, then
# the go-bin copy directly (in case python-httpx is shadowing the name on PATH).
resolve_httpx() {
  local cand gobin
  for cand in httpx-toolkit httpx; do
    command -v "$cand" >/dev/null 2>&1 && is_pd_httpx "$cand" && { HTTPX_BIN="$cand"; return 0; }
  done
  gobin="$(go_bin_dir)"
  for cand in "$gobin/httpx" "$gobin/httpx.exe"; do
    [[ -n "$gobin" && -x "$cand" ]] && is_pd_httpx "$cand" && { HTTPX_BIN="$cand"; return 0; }
  done
  return 1
}

go_install() { # go_install <binary>
  local tool="$1" src="${TOOL_SOURCES[$1]:-}"
  [[ -n "$src" ]] || die "No install source for '$tool' (add it to TOOL_SOURCES)."
  (( AUTO_INSTALL )) || die "$tool is missing and --no-install was given."
  command -v go >/dev/null 2>&1 || die "Go not installed; cannot install $tool: https://go.dev/dl/"
  log "Installing $tool ..."
  go install "$src" || die "Failed to install $tool."
  local gobin; gobin="$(go_bin_dir)"
  [[ -n "$gobin" && ":$PATH:" != *":$gobin:"* ]] && export PATH="$PATH:$gobin"
  hash -r 2>/dev/null || true
  ok "Installed $tool"
}

ensure_httpx() {
  (( SKIP_PROBE )) && return 0
  if resolve_httpx; then ok "httpx (ProjectDiscovery): $HTTPX_BIN"; return 0; fi
  warn "ProjectDiscovery httpx not found -- a python-httpx CLI may be shadowing the name."
  go_install httpx
  resolve_httpx && { ok "httpx (ProjectDiscovery): $HTTPX_BIN"; return 0; }
  err "Installed httpx but can't locate the ProjectDiscovery binary."
  die "Try 'apt install httpx-toolkit' (Kali) or add Go's bin dir to PATH."
}

ensure_tools() {
  local wanted missing=() tool gobin
  mapfile -t wanted < <(required_tools | sort -u)

  # Go's bin dir is often not on PATH in a fresh shell; add it before looking.
  if command -v go >/dev/null 2>&1; then
    gobin="$(go_bin_dir)"
    [[ -n "$gobin" && -d "$gobin" && ":$PATH:" != *":$gobin:"* ]] && export PATH="$PATH:$gobin"
    hash -r 2>/dev/null || true
  fi

  for tool in "${wanted[@]}"; do
    command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
  done

  if (( ${#missing[@]} > 0 )); then
    warn "Missing tools: ${missing[*]}"
    for tool in "${missing[@]}"; do
      # An enumeration tool is optional: skip it and keep the others.
      if [[ "$tool" != "dnsx" ]] && (( ! AUTO_INSTALL )); then
        warn "$tool missing (--no-install); it will be skipped."
        continue
      fi
      if [[ "$tool" == "dnsx" ]]; then
        go_install "$tool"
      else
        # Subshell: go_install's die() must not end the whole run.
        ( go_install "$tool" ) || { warn "$tool could not be installed; it will be skipped."; continue; }
        hash -r 2>/dev/null || true
      fi
      command -v "$tool" >/dev/null 2>&1 || warn "$tool still not on PATH after install."
    done
  else
    ok "All required tools present."
  fi

  if (( ! SKIP_PROBE )); then
    command -v dnsx >/dev/null 2>&1 || die "dnsx is required for stage 2 (or use --skip-probe)."
  fi
  ensure_httpx
}

# ===========================================================================
# Stage 1: enumeration
# ===========================================================================
# Tokenize arbitrary tool output and keep only in-scope hostnames. Any
# surrounding text, table formatting or ANSI colour is discarded, so tools that
# do not print one bare host per line still contribute.
normalize_hosts() { # normalize_hosts <raw-file>
  local esc="${URL//./\\.}"
  # ANSI first: the "m" that ends an escape sequence would otherwise stay glued
  # to the hostname and produce junk like "31mwww.example.com".
  clean_stream < "$1" \
    | tr -c 'a-zA-Z0-9_.*-' '\n' \
    | tr '[:upper:]' '[:lower:]' \
    | sed -e 's/^[.*]*//' -e 's/[.]*$//' \
    | grep -E "^([a-z0-9_-]+\.)*${esc}$" \
    | sort -u
}

run_with_timeout() { # run_with_timeout <seconds> <cmd...>
  local secs="$1"; shift
  if [[ -n "$TIMEOUT_BIN" ]] && (( secs > 0 )); then
    "$TIMEOUT_BIN" "$secs" "$@"
  else
    "$@"
  fi
}

# Run one tool into its own raw file. Missing/failing tools are skipped.
run_enum_tool() {
  local spec="$1"
  local bin="${spec%%|*}" arg_tmpl="${spec#*|}"

  if ! command -v "$bin" >/dev/null 2>&1; then
    warn "$bin not available; skipping."
    TOOL_SKIPPED+=("$bin"); return 0
  fi

  arg_tmpl="${arg_tmpl//\{DOMAIN\}/$URL}"
  local args=(); read -r -a args <<< "$arg_tmpl"

  local raw clean errf rc=0
  raw="$WORKDIR/raw.$bin"; clean="$WORKDIR/hosts.$bin"; errf="$WORKDIR/err.$bin"
  : > "$raw"; : > "$clean"; : > "$errf"

  log "Running $bin ..."
  (( DEBUG )) && log "cmd: $bin ${args[*]}"
  run_with_timeout "$ENUM_TIMEOUT" "$bin" "${args[@]}" 2>"$errf" > "$raw" || rc=$?
  (( rc == 124 )) && warn "$bin hit the ${ENUM_TIMEOUT}s timeout (partial output kept)."
  (( rc != 0 && rc != 124 )) && warn "$bin returned non-zero rc=$rc (continuing)."

  normalize_hosts "$raw" > "$clean" || true
  local got; got="$(grep -c . "$clean" || true)"
  TOOL_LINES["$bin"]="$got"
  if (( got > 0 )); then
    ok "$bin contributed $got in-scope host(s)."
    (( DEBUG )) && show_stderr "$errf" "$bin"
  else
    warn "$bin produced no in-scope hosts."
    # Raw output but nothing in scope means the filter, not the tool, is the issue.
    (( $(grep -c . "$raw" || true) > 0 )) \
      && warn "$bin printed $(grep -c . "$raw") raw line(s) but none matched '$URL'."
    show_stderr "$errf" "$bin"
  fi
  return 0
}

stage1_enumerate() {
  log "Stage 1: enumerating subdomains for '$URL'"

  local spec
  for spec in "${ENUM_TOOLS[@]}"; do run_enum_tool "$spec"; done

  # Merge every tool's cleaned output plus the apex domain itself.
  local merged; merged="$(new_temp merged)"
  printf '%s\n' "$URL" > "$merged"
  local f
  for f in "$WORKDIR"/hosts.*; do [[ -f "$f" ]] && cat "$f" >> "$merged"; done
  LC_ALL=C sort -u "$merged" | grep -E '.' > "$SUBS_FILE" || true

  local count; count="$(grep -c . "$SUBS_FILE" || true)"
  ok "Stage 1 complete: $count unique subdomains -> $SUBS_FILE"
  # Note: keep this as `if`, not `(( )) &&` -- a false (( )) returns 1 and, as the
  # function's last command under `set -e`, would abort the script before stage 2.
  if (( count == 0 )); then
    warn "No subdomains found; nothing to probe."; exit 0
  fi
}

# ===========================================================================
# Stage 2: probing + high-level report
# ===========================================================================
# Final status-code breakdown from httpx output. With -sc the status field is
# the one right after the URL, so read $2 rather than the first bracket on the
# line (content-length and ip are bracketed too). -fr makes it the final code;
# a redirect chain like [301,200] counts as its last entry.
status_breakdown() {
  awk '{
         f = ($2 ~ /^\[[0-9,]+\]$/) ? $2 : ""
         if (f == "" && match($0, /\[[0-9,]+\]/)) f = substr($0, RSTART, RLENGTH)
         if (f == "") next
         gsub(/[][]/, "", f); n = split(f, a, ","); b = int((a[n]+0)/100)
         if (b >= 1 && b <= 5) c[b]++; else other++
       }
       END{ printf "1xx=%d  2xx=%d  3xx=%d  4xx=%d  5xx=%d", c[1]+0,c[2]+0,c[3]+0,c[4]+0,c[5]+0 }' "$1"
}

# Probe with the full flag set; if that yields nothing, retry once with a
# minimal set so an unsupported flag cannot be mistaken for "no live hosts".
# Result lands in $2, count in $LIVE_COUNT.
# One httpx attempt. $1 = "file" or "stdin", $2 = name of the flag array,
# $3 = host list file, $4 = output file. Count lands in LIVE_COUNT.
httpx_attempt() {
  local mode="$1" flags_name="$2" resolved="$3" out="$4"
  local errf="$WORKDIR/err.httpx" rc=0
  local -n flags="$flags_name"
  : > "$out"; : > "$errf"

  if [[ "$mode" == "file" ]]; then
    local list; list="$(tool_path "$resolved")"
    (( DEBUG )) && log "cmd: $HTTPX_BIN ${flags[*]} -l $list"
    run_with_timeout "$PROBE_TIMEOUT" "$HTTPX_BIN" "${flags[@]}" -l "$list" 2>"$errf" \
      | clean_stream | LC_ALL=C sort > "$out" || rc=$?
  else
    (( DEBUG )) && log "cmd: cat <list> | $HTTPX_BIN ${flags[*]}"
    run_with_timeout "$PROBE_TIMEOUT" "$HTTPX_BIN" "${flags[@]}" < "$resolved" 2>"$errf" \
      | clean_stream | LC_ALL=C sort > "$out" || rc=$?
  fi

  LIVE_COUNT="$(grep -c . "$out" || true)"
  (( rc == 124 )) && warn "httpx hit the ${PROBE_TIMEOUT}s timeout (partial output kept)."
  HTTPX_RC="$rc"
  return 0
}

# Probe in up to three steps, each ruling out one cause of a silent httpx:
#   1. full flags, -l <file>      the normal path
#   2. full flags, list on stdin  rules out an unreadable path (Windows/MSYS)
#   3. minimal flags, stdin       rules out a flag this build does not know
probe_httpx() { # probe_httpx <resolved-list> <out-file>
  local resolved="$1" out="$2" errf="$WORKDIR/err.httpx"
  HTTPX_RC=0

  httpx_attempt file HTTPX_ARGS "$resolved" "$out"
  if (( LIVE_COUNT > 0 )); then
    ok "httpx found $LIVE_COUNT live host(s)."
    (( DEBUG )) && show_stderr "$errf" httpx
    return 0
  fi

  warn "httpx returned nothing with '-l <file>' (rc=$HTTPX_RC)."
  show_stderr "$errf" httpx
  log "Retrying with the host list on stdin ..."
  httpx_attempt stdin HTTPX_ARGS "$resolved" "$out"
  if (( LIVE_COUNT > 0 )); then
    ok "httpx found $LIVE_COUNT live host(s) via stdin."
    warn "'-l <file>' failed but stdin worked: httpx could not open the list file."
    warn "On Git Bash that means a path conversion problem -- install cygpath or"
    warn "run the script from the drive the output files live on."
    return 0
  fi

  show_stderr "$errf" httpx
  log "Retrying with minimal flags: ${HTTPX_MIN_ARGS[*]} ..."
  httpx_attempt stdin HTTPX_MIN_ARGS "$resolved" "$out"
  if (( LIVE_COUNT > 0 )); then
    ok "httpx found $LIVE_COUNT live host(s) with minimal flags."
    warn "This httpx build rejects one of the extra flags (likely -td, -fr or"
    warn "-location). Trim HTTPX_ARGS or update httpx. Report has fewer columns."
    return 0
  fi

  show_stderr "$errf" httpx
  warn "httpx found nothing in any mode. Common causes:"
  warn "  * every host is behind a WAF/firewall that drops the connection"
  warn "  * no outbound 80/443 (corporate proxy, VPN, Windows Firewall)"
  warn "  * on Windows, socket/port exhaustion -- try --httpx-threads 10"
  warn "  * httpx on PATH is not ProjectDiscovery's ($HTTPX_BIN)"
  warn "Run with --doctor for a single-host test with full output."
  return 0
}

stage2_probe() {
  log "Stage 2: probing with dnsx + httpx"
  local dnsx_out httpx_out resolved errf rc=0
  dnsx_out="$(new_temp dnsx)"; httpx_out="$(new_temp httpx)"; resolved="$(new_temp resolved)"
  errf="$WORKDIR/err.dnsx"; : > "$errf"

  log "Resolving with dnsx ..."
  local subs_arg; subs_arg="$(tool_path "$SUBS_FILE")"
  (( DEBUG )) && log "cmd: dnsx ${DNSX_ARGS[*]} -l $subs_arg"
  run_with_timeout "$PROBE_TIMEOUT" dnsx "${DNSX_ARGS[@]}" -l "$subs_arg" 2>"$errf" \
    | clean_stream > "$dnsx_out" || rc=$?
  (( rc == 124 )) && warn "dnsx hit the ${PROBE_TIMEOUT}s timeout (partial output kept)."
  (( rc != 0 && rc != 124 )) && warn "dnsx returned non-zero rc=$rc."

  # First field of each line is the resolved host. awk tolerates any whitespace.
  awk 'NF {print $1}' "$dnsx_out" | LC_ALL=C sort -u > "$resolved"
  local resolved_count; resolved_count="$(grep -c . "$resolved" || true)"

  # Empty input is zero live hosts, not an error -- only probe when non-empty.
  : > "$httpx_out"; LIVE_COUNT=0
  # Same path caveat as httpx: if -l produced nothing, try the list on stdin
  # before concluding that nothing resolves.
  if (( resolved_count == 0 )); then
    warn "dnsx resolved 0 hosts with '-l <file>'."
    show_stderr "$errf" dnsx
    log "Retrying dnsx with the host list on stdin ..."
    rc=0; : > "$errf"
    run_with_timeout "$PROBE_TIMEOUT" dnsx "${DNSX_ARGS[@]}" < "$SUBS_FILE" 2>"$errf" \
      | clean_stream > "$dnsx_out" || rc=$?
    awk 'NF {print $1}' "$dnsx_out" | LC_ALL=C sort -u > "$resolved"
    resolved_count="$(grep -c . "$resolved" || true)"
    if (( resolved_count > 0 )); then
      warn "stdin worked: dnsx could not open the list file ('-l <file>' path issue)."
    fi
  fi

  if (( resolved_count == 0 )); then
    warn "dnsx resolved 0 hosts; nothing for httpx to probe."
    show_stderr "$errf" dnsx
    warn "Check your resolver: 'echo $URL | dnsx -a -resp' should print an A record."
  else
    (( DEBUG )) && show_stderr "$errf" dnsx
    log "Probing $resolved_count resolved host(s) with httpx ..."
    probe_httpx "$resolved" "$httpx_out"
  fi

  write_report "$dnsx_out" "$httpx_out" "$resolved_count" "$LIVE_COUNT"
  ok "Stage 2 complete -> ${REPORT_MADE[*]}"
}

# ===========================================================================
# Doctor: why did a stage return nothing?
# ===========================================================================
doctor() {
  log "Doctor: environment and tool check"
  printf '  os           : %s\n' "${OSTYPE:-unknown}"
  printf '  bash         : %s\n' "${BASH_VERSION:-?}"
  printf '  target       : %s\n' "$URL"
  local t p
  for t in go amass subfinder assetfinder dnsx httpx httpx-toolkit timeout; do
    p="$(command -v "$t" 2>/dev/null || true)"
    printf '  %-13s: %s\n' "$t" "${p:--}"
  done
  printf '  httpx (PD)   : %s\n' "${HTTPX_BIN:--}"
  for t in dnsx "$HTTPX_BIN"; do
    [[ -n "$t" ]] && command -v "$t" >/dev/null 2>&1 &&
      printf '  %-13s: %s\n' "version" \
        "$("$t" -version 2>&1 | clean_stream | grep -iom1 'v[0-9][0-9.a-z-]*' | head -1)"
  done
  echo
  log "dnsx single-host test (stderr shown):"
  printf '%s\n' "$URL" | dnsx "${DNSX_ARGS[@]}" 2>&1 | clean_stream | sed 's/^/      /' || true
  echo
  log "httpx single-host test, full flag set (stderr shown):"
  printf '%s\n' "$URL" | "$HTTPX_BIN" "${HTTPX_ARGS[@]}" 2>&1 | clean_stream | sed 's/^/      /' || true
  echo
  log "httpx single-host test, minimal flags (stderr shown):"
  printf '%s\n' "$URL" | "$HTTPX_BIN" "${HTTPX_MIN_ARGS[@]}" 2>&1 | clean_stream | sed 's/^/      /' || true
  echo
  log "If the minimal test prints a line and the full one does not, a flag in"
  log "HTTPX_ARGS is unsupported. If neither prints, the connection is blocked."
}

# Pad tab-separated columns to equal width. Used instead of `column -t`, which
# is not present on Git Bash / minimal installs. Two passes: measure, then pad.
align_cols() { # align_cols <tsv-file>
  awk -F'\t' '
    { for(i=1;i<=NF;i++){ c[NR,i]=$i; if(length($i)>w[i])w[i]=length($i) }
      if(NF>maxnf)maxnf=NF; rows=NR }
    END{ for(r=1;r<=rows;r++){ line=""
           for(i=1;i<=maxnf;i++){ v=((r SUBSEP i) in c)?c[r,i]:""
             if(i<maxnf) line=line sprintf("%-*s  ", w[i], v); else line=line v }
           sub(/[ \t]+$/,"",line); print line } }' "$1"
}

# Collapse httpx's bracketed output into clean, aligned columns. Each "[..]"
# becomes one tab-separated cell (empty brackets -> "-"), URL first. The caller
# decides how to present the cells (padded text, md pipes, html td).
httpx_cells() { # httpx_cells <httpx_out>  -> URL \t cell \t cell ...
  awk '{
    url=$1; rest=$0; sub(/^[^ ]+[ ]*/,"",rest)
    out=url; n=0
    while (match(rest,/\[[^]]*\]/)) {
      c=substr(rest,RSTART+1,RLENGTH-2); if(c=="")c="-"
      out=out "\t" c; rest=substr(rest,RSTART+RLENGTH)
    }
    print out
  }' "$1"
}

# Host -> comma-joined A records, one per line, deduped.
dnsx_pairs() { # dnsx_pairs <dnsx_out>  -> host \t ip,ip
  awk 'NF{ ip=$3; gsub(/[][]/,"",ip); if(ip=="") next
           if(seen[$1 FS ip]++) next
           m[$1]=m[$1] (m[$1]?",":"") ip }
       END{ for(h in m) print h "\t" m[h] }' "$1" | LC_ALL=C sort
}

# --- plain text (aligned) --------------------------------------------------
render_txt() { # render_txt <httpx_cells_file> <dnsx_pairs_file> <out>
  local hc="$1" dp="$2" out="$3" t
  {
    echo "===================================================================="
    echo " subenum v$VERSION report - $PROJECT ($YEAR)"
    echo "===================================================================="
    echo "target       : $URL"
    [[ "$URL_RAW" != "$URL" ]] && echo "input        : $URL_RAW (normalized)"
    echo "date         : $REPORT_DATE"
    echo
    echo "-- summary --------------------------------------------------------"
    printf "subdomains   : %s\n" "$SUB_COUNT"
    printf "resolved     : %s\n" "$RESOLVED_COUNT"
    printf "live (httpx) : %s\n" "$LIVE"
    printf "status codes : %s\n" "$BREAKDOWN"
    echo
    echo "-- sources --------------------------------------------------------"
    if (( ${#TOOL_LINES[@]} > 0 )); then
      for t in "${!TOOL_LINES[@]}"; do printf "%-14s : %s host(s)\n" "$t" "${TOOL_LINES[$t]}"; done \
        | LC_ALL=C sort
    fi
    (( ${#TOOL_SKIPPED[@]} > 0 )) && printf "%-14s : %s\n" "skipped" "${TOOL_SKIPPED[*]}"
    echo
    echo "===================================================================="
    echo "[ HTTPX ] live hosts"
    echo "===================================================================="
    align_cols "$hc"
    echo
    echo "===================================================================="
    echo "[ DNSX ] resolved hosts  (host -> A records)"
    echo "===================================================================="
    sed 's/\t/ -> /' "$dp"
  } > "$out"
}

# --- markdown --------------------------------------------------------------
render_md() { # render_md <httpx_cells_file> <dnsx_pairs_file> <out>
  local hc="$1" dp="$2" out="$3" t
  {
    printf '# subenum report — %s (%s)\n\n' "$PROJECT" "$YEAR"
    printf '| | |\n|---|---|\n'
    printf '| target | `%s` |\n' "$URL"
    printf '| date | %s |\n' "$REPORT_DATE"
    printf '| subdomains | %s |\n' "$SUB_COUNT"
    printf '| resolved | %s |\n' "$RESOLVED_COUNT"
    printf '| live (httpx) | %s |\n' "$LIVE"
    printf '| status codes | %s |\n\n' "$BREAKDOWN"
    printf '## HTTPX — live hosts\n\n'
    # A code fence keeps the columns readable regardless of the flag set.
    printf '```\n'
    align_cols "$hc"
    printf '```\n\n'
    printf '## DNSX — resolved hosts\n\n'
    printf '| Host | A records |\n|---|---|\n'
    awk -F'\t' '{gsub(/\|/,"\\|",$1); gsub(/\|/,"\\|",$2); printf "| %s | %s |\n",$1,$2}' "$dp"
  } > "$out"
}

# --- html (renders identically in any browser, good for client deliverables) -
render_html() { # render_html <httpx_cells_file> <dnsx_pairs_file> <out>
  local hc="$1" dp="$2" out="$3"
  {
    cat <<HTML_HEAD
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>subenum report — $PROJECT ($YEAR)</title>
<style>
  :root{color-scheme:light dark}
  body{font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
       margin:0;padding:2rem;background:#0f1115;color:#e6e6e6}
  h1{font-size:1.3rem;margin:0 0 .25rem}
  .muted{color:#8a93a2}
  table{border-collapse:collapse;width:100%;margin:.5rem 0 1.5rem;font-size:13px}
  th,td{border:1px solid #2a2f3a;padding:.35rem .5rem;text-align:left;
        vertical-align:top;word-break:break-word}
  th{background:#161a22;position:sticky;top:0}
  tr:nth-child(even) td{background:#12151c}
  a{color:#6cb6ff;text-decoration:none} a:hover{text-decoration:underline}
  .sum td:first-child{color:#8a93a2;width:9rem}
  code{background:#161a22;padding:.1rem .3rem;border-radius:3px}
  @media(prefers-color-scheme:light){
    body{background:#fff;color:#1a1a1a}th{background:#f3f4f6}
    tr:nth-child(even) td{background:#fafafa}th,td{border-color:#ddd}a{color:#0a58ca}}
</style></head><body>
<h1>subenum report — $PROJECT ($YEAR)</h1>
<div class="muted">target <code>$URL</code> · $REPORT_DATE</div>
<table class="sum">
<tr><td>subdomains</td><td>$SUB_COUNT</td></tr>
<tr><td>resolved</td><td>$RESOLVED_COUNT</td></tr>
<tr><td>live (httpx)</td><td>$LIVE</td></tr>
<tr><td>status codes</td><td>$BREAKDOWN</td></tr>
</table>
<h2>HTTPX — live hosts</h2>
<table>
HTML_HEAD
    # httpx rows: first cell is the URL (linked), the rest are plain cells.
    awk -F'\t' '
      function esc(s){gsub(/&/,"\\&amp;",s);gsub(/</,"\\&lt;",s);gsub(/>/,"\\&gt;",s);gsub(/"/,"\\&quot;",s);return s}
      { printf "<tr><td><a href=\"%s\" rel=\"noopener noreferrer\">%s</a></td>", esc($1), esc($1)
        for(i=2;i<=NF;i++) printf "<td>%s</td>", esc($i)
        print "</tr>" }' "$hc"
    echo "</table><h2>DNSX — resolved hosts</h2><table><tr><th>Host</th><th>A records</th></tr>"
    awk -F'\t' '
      function esc(s){gsub(/&/,"\\&amp;",s);gsub(/</,"\\&lt;",s);gsub(/>/,"\\&gt;",s);return s}
      { printf "<tr><td>%s</td><td>%s</td></tr>\n", esc($1), esc($2) }' "$dp"
    echo "</table></body></html>"
  } > "$out"
}

write_report() { # write_report <dnsx_out> <httpx_out> <resolved_count> <live>
  local dnsx_out="$1" httpx_out="$2"
  RESOLVED_COUNT="$3"; LIVE="$4"
  SUB_COUNT="$(grep -c . "$SUBS_FILE" || true)"
  BREAKDOWN="$(status_breakdown "$httpx_out")"
  REPORT_DATE="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

  local hc dp; hc="$(new_temp httpx_cells)"; dp="$(new_temp dnsx_pairs)"
  httpx_cells "$httpx_out" > "$hc"
  dnsx_pairs  "$dnsx_out"  > "$dp"

  local -a made=()
  if (( WANT_TXT ));  then render_txt  "$hc" "$dp" "$REPORT_FILE";        made+=("$REPORT_FILE"); fi
  if (( WANT_MD ));   then render_md   "$hc" "$dp" "$REPORT_BASE.md";     made+=("$REPORT_BASE.md"); fi
  if (( WANT_HTML )); then render_html "$hc" "$dp" "$REPORT_BASE.html";   made+=("$REPORT_BASE.html"); fi
  REPORT_MADE=("${made[@]}")
}

# ===========================================================================
# Main
# ===========================================================================
main() {
  log "subenum v$VERSION | project=$PROJECT year=$YEAR target=$URL"
  if (( DOCTOR )); then SKIP_PROBE=0; fi
  ensure_tools
  if (( DOCTOR )); then doctor; exit 0; fi
  stage1_enumerate
  if (( SKIP_PROBE )); then
    warn "--skip-probe given; stage 2 skipped."
  else
    stage2_probe
  fi
  ok "Done."
  echo
  echo "  Subdomains : $SUBS_FILE"
  if (( ! SKIP_PROBE )); then
    local f
    for f in "${REPORT_MADE[@]:-}"; do [[ -n "$f" ]] && echo "  Report     : $f"; done
  fi
}

main