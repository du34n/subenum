#!/usr/bin/env bash
# katana-recon.sh — Katana tabanlı crawl + çıktı sınıflandırma
# Yalnızca yetkili olduğunuz hedeflerde kullanın.
#
# Örnekler:
#   ./katana-recon.sh -d https://example.com
#   ./katana-recon.sh -l hedefler.txt -o out --headless -D 5
#   ./katana-recon.sh -d https://app.example.com -H "Cookie: session=abc" -p http://127.0.0.1:8080

set -euo pipefail

# ---------- Varsayılanlar ----------
TARGET=""
LIST=""
OUTDIR=""
DEPTH=3
RATE=50            # saniyede istek
CONCURRENCY=10
PARALLEL=10
DURATION=""        # ör. 30m (boşsa sınırsız)
HEADLESS=0
PROXY=""
SCOPE="rdn"        # rdn | fqdn | dn
HEADERS=()

RED='\033[0;31m'; GRN='\033[0;32m'; YLW='\033[1;33m'; BLU='\033[0;34m'; NC='\033[0m'
log()  { echo -e "${BLU}[*]${NC} $*"; }
ok()   { echo -e "${GRN}[+]${NC} $*"; }
warn() { echo -e "${YLW}[!]${NC} $*"; }
die()  { echo -e "${RED}[-]${NC} $*" >&2; exit 1; }

usage() {
cat <<EOF
Kullanım: $0 (-d URL | -l DOSYA) [seçenekler]

  -d URL         Tek hedef (https://example.com)
  -l DOSYA       Hedef listesi (her satırda bir URL)
  -o DİZİN       Çıktı dizini (varsayılan: katana_<hedef>_<tarih>)
  -D SAYI        Crawl derinliği (varsayılan: $DEPTH)
  -r SAYI        Rate limit, istek/sn (varsayılan: $RATE)
  -c SAYI        Concurrency (varsayılan: $CONCURRENCY)
  -t SÜRE        Maksimum crawl süresi (ör. 20m, 1h)
  -s KAPSAM      Field scope: rdn | fqdn | dn (varsayılan: $SCOPE)
  -H "Başlık"    Ek header (birden fazla verilebilir; auth cookie vb.)
  -p PROXY       Proxy (ör. http://127.0.0.1:8080 — Burp)
  --headless     Headless tarayıcı modunu aç (SPA'lar için)
  -h             Bu yardım
EOF
exit 0
}

# ---------- Argümanlar ----------
while [[ $# -gt 0 ]]; do
  case "$1" in
    -d) TARGET="$2"; shift 2 ;;
    -l) LIST="$2"; shift 2 ;;
    -o) OUTDIR="$2"; shift 2 ;;
    -D) DEPTH="$2"; shift 2 ;;
    -r) RATE="$2"; shift 2 ;;
    -c) CONCURRENCY="$2"; shift 2 ;;
    -t) DURATION="$2"; shift 2 ;;
    -s) SCOPE="$2"; shift 2 ;;
    -H) HEADERS+=("$2"); shift 2 ;;
    -p) PROXY="$2"; shift 2 ;;
    --headless) HEADLESS=1; shift ;;
    -h|--help) usage ;;
    *) die "Bilinmeyen seçenek: $1 (yardım için -h)" ;;
  esac
done

[[ -z "$TARGET" && -z "$LIST" ]] && usage
[[ -n "$LIST" && ! -f "$LIST" ]] && die "Liste dosyası bulunamadı: $LIST"
command -v katana >/dev/null 2>&1 || die "katana kurulu değil: go install github.com/projectdiscovery/katana/cmd/katana@latest"
command -v jq >/dev/null 2>&1 || warn "jq yok — JSONL tabanlı ayrıştırma atlanacak (apt install jq)"

# ---------- Çıktı dizini ----------
if [[ -z "$OUTDIR" ]]; then
  if [[ -n "$TARGET" ]]; then
    NAME=$(echo "$TARGET" | sed -E 's#https?://##; s#[/:]#_#g; s#_+$##')
  else
    NAME=$(basename "$LIST" .txt)
  fi
  OUTDIR="katana_${NAME}_$(date +%Y%m%d_%H%M%S)"
fi
mkdir -p "$OUTDIR"

RAW="$OUTDIR/katana.jsonl"
ALL="$OUTDIR/all_urls.txt"

# ---------- Katana komutu ----------
CMD=(katana
  -d "$DEPTH"
  -jc                 # JS dosyalarındaki uç noktaları çıkar
  -kf all             # robots.txt, sitemap.xml vb.
  -xhr                # XHR isteklerini yakala
  -fx                 # form çıkarımı
  -fs "$SCOPE"
  -c "$CONCURRENCY"
  -p "$PARALLEL"
  -rl "$RATE"
  -timeout 15
  -retry 2
  -ef "png,jpg,jpeg,gif,svg,ico,woff,woff2,ttf,eot,css,mp4,mp3,webp"
  -jsonl
  -silent
  -o "$RAW"
)

[[ -n "$TARGET" ]]   && CMD+=(-u "$TARGET")
[[ -n "$LIST" ]]     && CMD+=(-list "$LIST")
[[ -n "$DURATION" ]] && CMD+=(-ct "$DURATION")
[[ -n "$PROXY" ]]    && CMD+=(-proxy "$PROXY")
[[ $HEADLESS -eq 1 ]] && CMD+=(-headless -no-sandbox)
for h in "${HEADERS[@]+"${HEADERS[@]}"}"; do CMD+=(-H "$h"); done

log "Çıktı dizini: $OUTDIR"
log "Komut: ${CMD[*]}"
echo "${CMD[*]}" > "$OUTDIR/command.txt"

START=$(date +%s)
"${CMD[@]}" || warn "katana sıfır olmayan kodla çıktı, mevcut sonuçlar işleniyor"
ok "Crawl bitti ($(( $(date +%s) - START )) sn)"

[[ -s "$RAW" ]] || die "Hiç sonuç yok."

# ---------- Ayrıştırma ----------
if command -v jq >/dev/null 2>&1; then
  jq -r '.request.endpoint // empty' "$RAW" | sort -u > "$ALL"
  # Yanıt durum kodlarıyla birlikte
  jq -r 'select(.response.status_code != null) | "\(.response.status_code) \(.request.endpoint)"' "$RAW" \
    | sort -u > "$OUTDIR/status_urls.txt"
  # Form içeren sayfalar
  jq -r 'select(.response.forms != null and (.response.forms|length) > 0) | .request.endpoint' "$RAW" \
    | sort -u > "$OUTDIR/forms.txt"
else
  grep -oE '"endpoint":"[^"]+"' "$RAW" | cut -d'"' -f4 | sort -u > "$ALL"
fi

# Parametreli URL'ler (uro varsa tekilleştir)
grep -E '\?[^=]+=' "$ALL" > "$OUTDIR/params_raw.txt" || true
if command -v uro >/dev/null 2>&1; then
  uro -i "$OUTDIR/params_raw.txt" > "$OUTDIR/params.txt" 2>/dev/null || cp "$OUTDIR/params_raw.txt" "$OUTDIR/params.txt"
else
  cp "$OUTDIR/params_raw.txt" "$OUTDIR/params.txt"
fi
rm -f "$OUTDIR/params_raw.txt"

# Parametre isimleri (fuzzing wordlist'i için)
grep -oE '[?&][^=&]+=' "$ALL" | tr -d '?&=' | sort | uniq -c | sort -rn \
  | awk '{print $2}' > "$OUTDIR/param_names.txt" || true

# JS dosyaları
grep -iE '\.js(\?|$)' "$ALL" | sort -u > "$OUTDIR/js_files.txt" || true

# API / ilginç uçlar
grep -iE '/(api|v[0-9]+|graphql|gql|rest|rpc|swagger|openapi|actuator|admin|internal|debug|console|auth|oauth|token|upload|export|backup)([/?._-]|$)' \
  "$ALL" | sort -u > "$OUTDIR/interesting_endpoints.txt" || true

# Hassas olabilecek dosya uzantıları
grep -iE '\.(json|xml|yml|yaml|conf|config|ini|env|bak|old|orig|swp|sql|db|log|txt|zip|tar|gz|rar|7z|pdf|xls|xlsx|doc|docx|csv|map)(\?|$)' \
  "$ALL" | sort -u > "$OUTDIR/interesting_files.txt" || true

# Unique path'ler ve host'lar
sed -E 's#\?.*##' "$ALL" | sort -u > "$OUTDIR/paths.txt"
awk -F/ '{print $3}' "$ALL" | sort -u > "$OUTDIR/hosts.txt"

# Boş dosyaları temizle
find "$OUTDIR" -type f -empty -delete

# ---------- Özet ----------
count() { [[ -f "$1" ]] && wc -l < "$1" | tr -d ' ' || echo 0; }
echo
ok "Özet — $OUTDIR"
printf "  %-26s %s\n" "Toplam URL"            "$(count "$ALL")"
printf "  %-26s %s\n" "Host"                  "$(count "$OUTDIR/hosts.txt")"
printf "  %-26s %s\n" "Parametreli URL"       "$(count "$OUTDIR/params.txt")"
printf "  %-26s %s\n" "Parametre isimleri"    "$(count "$OUTDIR/param_names.txt")"
printf "  %-26s %s\n" "JS dosyası"            "$(count "$OUTDIR/js_files.txt")"
printf "  %-26s %s\n" "İlginç uç nokta"       "$(count "$OUTDIR/interesting_endpoints.txt")"
printf "  %-26s %s\n" "İlginç dosya"          "$(count "$OUTDIR/interesting_files.txt")"
printf "  %-26s %s\n" "Form içeren sayfa"     "$(count "$OUTDIR/forms.txt")"
