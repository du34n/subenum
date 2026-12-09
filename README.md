# subenum

Subdomain enumeration + live-host/DNS probing wrapper. It chains passive enumeration
tools into one deduped host list, resolves them with `dnsx`, probes the live ones with
`httpx`, and writes a single high-level report.

```
enum tools ──► merged/deduped subs ──► dnsx (resolve) ──► httpx (probe) ──► report
```

## Requirements

- `bash` 4.3+ (`mapfile`, associative arrays, namerefs); on macOS use Homebrew bash
- [`go`](https://go.dev/dl/) — only needed to auto-install missing tools
- Enumeration: `amass`, `subfinder`, `assetfinder`
- Probing: `dnsx`, `httpx`

Missing binaries are auto-installed with `go install` on first run (sources are in the
`TOOL_SOURCES` registry). An enumeration tool that can't be installed is skipped;
`dnsx` and `httpx` are required unless `--skip-probe` is given.

## Usage

```bash
./subenum_v7.sh -u <domain> -y <year> -pn <project> -o <output.txt>
```

| Flag  | Meaning                                   | Example       |
|-------|-------------------------------------------|---------------|
| `-u`  | Target root domain (scheme/path stripped) | `example.com` |
| `-y`  | Year tag for output filenames (4 digits)  | `2026`        |
| `-pn` | Project name for output filenames         | `myproject`        |
| `-o`  | Report filename                           | `report.txt`  |
| `-h`  | Help                                      |               |
| `--format` | Report formats: `txt`, `md`, `html`  | `txt,html`    |
| `--skip-probe` | Enumeration only                 |               |
| `--no-install` | Never run `go install`           |               |
| `--enum-timeout` / `--probe-timeout` | Seconds per tool, `0` = none | `600` |
| `--httpx-threads` | httpx concurrency (25 on Windows) | `10`    |
| `--keep-temp`, `--debug` | Troubleshooting        |               |
| `--doctor` | Tool diagnostics + single-host test  |               |
| `--selftest`, `-V` | Internal tests, version      |               |

Only `-u` is required. Run it against targets you are authorized to test.

Example:

```bash
./subenum_v7.sh -u example.com -y 2026 -pn myproject -o report.txt
```

## Output

Both files are prefixed with `<project>_<year>_` and written to the current directory:

- `<project>_<year>_subdomains.txt` — Stage 1: merged, deduped, in-scope subdomains
- `<project>_<year>_<output>` — Stage 2: combined report

Report layout:

```
subenum report - <project> (<year>)
-- summary --      subdomains / resolved / live / status-code breakdown
[ HTTPX ]          live hosts: url [status] [redirect] [len] [title] [ip] [tech]
[ DNSX ]           resolved hosts: host -> A records
```

The summary sits at the top so the high-level result (how many live hosts, status
spread) is readable at a glance before the per-host detail.

## Extending — add a tool

Everything is data-driven from one block. To add an enumeration tool:

1. Add its install source to `TOOL_SOURCES`.
2. Add a `"<binary>|<arg template>"` line to `ENUM_TOOLS`, using `{DOMAIN}` for the target.

```bash
TOOL_SOURCES=( ... [findomain]="github.com/findomain/findomain@latest" )
ENUM_TOOLS=(   ... "findomain|-q -t {DOMAIN}" )
```

The tool must print one hostname per line to stdout. Discovery, install, running, and
reporting all pick it up automatically — no other edits.

## How it works

**Stage 1 — enumerate.** Each `ENUM_TOOLS` entry runs in order, appending hosts to a
scratch file. Output is normalized (wildcard/whitespace stripped, lowercased), filtered
to the target scope, and deduped into the subdomains file.

**Stage 2 — probe.** `dnsx` resolves the list (A records); resolved hostnames are fed to
`httpx` for live-host detail. Both run with `-nc` and their output is additionally passed
through an ANSI-strip filter, so the report file stays plain text.

## Notes

- **Clean report output.** `dnsx`/`httpx` are run with `-nc` (no colour). Earlier versions
  let ANSI escape codes leak into the report file (`[[32m200[0m]`), which made the httpx
  section look broken; that is fixed.
- **httpx name clash (Kali).** The name `httpx` is used by BOTH ProjectDiscovery httpx
  and the Python `httpx` library's CLI. On Kali the python one often shadows the PATH and
  silently ignores our flags, so the httpx section comes back empty (tell-tale errors:
  `UnsupportedProtocol` / `ConnectError: [Errno 104]`). The script auto-resolves the real
  binary: it prefers `httpx-toolkit` (Kali's PD name), verifies `httpx` via its
  `projectdiscovery.io` version banner, and otherwise falls back to `~/go/bin/httpx`
  (installing it if needed). To fix it yourself: `apt install httpx-toolkit`, or ensure
  `~/go/bin` precedes `/usr/bin` on `PATH`.
- **CDN-fronted targets.** `httpx` runs with `-timeout 15 -retries 2`. When many hosts
  resolve to a few shared CDN IPs (e.g. an all-Cloudflare domain), the default 0 retries
  lets the edge silently rate-limit requests and httpx returns an empty result. The
  retries keep the probe reliable at the cost of a slightly longer run.
- **httpx exit codes.** `httpx` often exits non-zero on a perfectly good run (unreachable
  hosts in the list). A warning is only shown if it also returned zero live hosts.
- **Empty `[]` column** in the httpx line is the redirect `-location` field, empty when the
  final response is not a redirect.
- Temp files live in a single `mktemp -d` scratch dir wiped on exit (including Ctrl-C).
