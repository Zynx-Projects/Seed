#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd)"
STRICT=0
BLOCK_DOMAINS="${ZYNX_PRIVACY_BLOCK_DOMAINS:-}"

while [ $# -gt 0 ]; do
    case "$1" in
        --strict) STRICT=1; shift ;;
        --root)   ROOT="$(cd "${2:-}" && pwd)"; shift 2 ;;
        --block-domains) BLOCK_DOMAINS="${2:-}"; shift 2 ;;
        -h|--help)
            echo "Usage: check_privacy.sh [--strict] [--root <dir>] [--block-domains <d1,d2>]"
            exit 0
            ;;
        *)
            echo "[FAIL] unknown option: $1" >&2
            exit 2
            ;;
    esac
done

HIGH=0
WARN=0

finding() {
    local sev="$1" cat="$2" loc="$3" detail="$4"
    if [ "$sev" = "HIGH" ]; then HIGH=$((HIGH + 1)); else WARN=$((WARN + 1)); fi
    echo "[$sev][$cat] $loc :: $detail"
}

is_self_skip() {
    case "$1" in
        .agents/skills/zynx-privacy-audit/scripts/check_privacy.ps1|\
        .agents/skills/zynx-privacy-audit/scripts/check_privacy.sh|\
        .agents/skills/zynx-privacy-audit/REFERENCE.md)
            return 0 ;;
        *) return 1 ;;
    esac
}

INTERNAL_RE='((https?|ssh)://[^/[:space:]"'\''>)]+\.(local|internal|lan|corp|home\.arpa)(:[0-9]+)?([/[:space:]"'\''>)]|$)|git@[^:/[:space:]"'\''>)]+\.(local|internal|lan|corp|home\.arpa)(:|/|[[:space:]]|$))'
if [ -n "$BLOCK_DOMAINS" ]; then
    IFS=',' read -ra _bdoms <<< "$BLOCK_DOMAINS"
    for _d in "${_bdoms[@]}"; do
        _d="$(echo "$_d" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
        if [ -n "$_d" ]; then
            _esc="$(printf '%s' "$_d" | sed 's/[.[*^$()+?{|\\]/\\&/g')"
            INTERNAL_RE="$INTERNAL_RE|$_esc"
        fi
    done
fi

PRIVATE_IP_RE='(^|[^0-9.])(192\.168\.[0-9]{1,3}\.[0-9]{1,3}|10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3})([^0-9.]|$)'
LOCAL_PATH_RE='([A-Za-z]:[\\/]+Users[\\/]+[^\\/[[:space:]"'\''<>|*?\)]+|/(Users|home)/[A-Za-z0-9._-]+)'
SECRET_RE='(-----BEGIN [A-Z ]*PRIVATE KEY-----|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9]{20,})'
PASS_RE='(password|passwd|密码)[[:space:]]*[:：=][[:space:]]*["'\'']?[^[:space:]"'\'',;)]{4,}'
EMAIL_RE='[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'

while IFS= read -r -d '' f; do
    rel="${f#"$ROOT/"}"
    case "$rel" in
        .git/*|*/.git/*|target/*|*/target/*) continue ;;
    esac
    base="$(basename "$rel")"
    case "$base" in
        .env|.env.local|.env.prod|.env.production|.env.dev|*.pem|*.key|*.pfx|*.p12|*.kdbx|id_rsa|id_ed25519|id_ecdsa|id_dsa|credentials|credentials.*)
            finding "HIGH" "sensitive-file" "$rel" "potentially sensitive filename '$base'"
            ;;
    esac
    if is_self_skip "$rel"; then continue; fi
    if ! LC_ALL=C grep -qI . "$f" 2>/dev/null; then continue; fi

    while IFS= read -r hit; do
        [ -n "$hit" ] && finding "HIGH" "internal-domain" "$rel:${hit%%:*}" "matched internal/private domain"
    done < <(grep -inE "$INTERNAL_RE" "$f" || true)

    while IFS= read -r hit; do
        [ -n "$hit" ] && finding "HIGH" "secret" "$rel:${hit%%:*}" "matched secret/key pattern"
    done < <(grep -nE "$SECRET_RE" "$f" || true)

    while IFS= read -r hit; do
        if [ -n "$hit" ]; then
            lval="${hit#*:}"
            if ! echo "$lval" | grep -iqE '(password|passwd|密码)[[:space:]]*[:：=][[:space:]]*["'\'']?(<|\$|%|\{|env\(|os\.|none|null|true|false|example|placeholder|xxx|changeme)'; then
                finding "HIGH" "secret" "$rel:${hit%%:*}" "possible hardcoded credential"
            fi
        fi
    done < <(grep -inE "$PASS_RE" "$f" || true)

    while IFS= read -r hit; do
        if [ -n "$hit" ]; then
            ln="${hit%%:*}"
            match_txt="${hit#*:}"
            if ! echo "$match_txt" | grep -iqE '(Users|home)[\\/](user|username|you|yourname|example|runner|alice|bob|ci|admin|build|name|owner|<|\{|$|%)([\\/]|$)'; then
                finding "HIGH" "local-path" "$rel:$ln" "matched local user path '$match_txt'"
            fi
        fi
    done < <(grep -inoE "$LOCAL_PATH_RE" "$f" || true)

    while IFS= read -r hit; do
        [ -n "$hit" ] && finding "WARN" "private-ip" "$rel:${hit%%:*}" "matched RFC1918 IP"
    done < <(grep -nE "$PRIVATE_IP_RE" "$f" || true)

    while IFS= read -r hit; do
        if [ -n "$hit" ]; then
            addr="$(echo "${hit#*:}" | tr '[:upper:]' '[:lower:]')"
            if ! echo "$addr" | grep -qE '@(users\.noreply\.github\.com|example\.(com|org|net)|localhost)$'; then
                finding "WARN" "email" "$rel:${hit%%:*}" "matched email '${hit#*:}'"
            fi
        fi
    done < <(grep -noE "$EMAIL_RE" "$f" || true)
done < <(find "$ROOT" -type f -print0)

if [ -d "$ROOT/.git" ]; then
    while IFS= read -r r; do
        if echo "$r" | grep -iqE "$INTERNAL_RE"; then
            finding "HIGH" "git-meta" ".git/config" "remote contains internal domain: $r"
        fi
    done < <(git -C "$ROOT" remote -v 2>/dev/null || true)

    gemail="$(git -C "$ROOT" config user.email 2>/dev/null || true)"
    if [ -n "$gemail" ] && ! echo "$gemail" | tr '[:upper:]' '[:lower:]' | grep -qE '@users\.noreply\.github\.com$'; then
        finding "WARN" "git-meta" "git config user.email" "effective commit email '$gemail' is not a GitHub noreply address"
    fi

    if git -C "$ROOT" rev-parse --verify HEAD >/dev/null 2>&1; then
        while IFS= read -r entry; do
            [ -z "$entry" ] && continue
            sha="${entry%% *}"
            addr="${entry#* }"
            lower="$(printf '%s' "$addr" | tr '[:upper:]' '[:lower:]')"
            if ! printf '%s' "$lower" | grep -qE '@users\.noreply\.github\.com$'; then
                finding "WARN" "git-meta" "git log ($sha)" "commit author/committer email '$addr' is not a GitHub noreply address"
            fi
        done < <(git -C "$ROOT" log --all --format='%h %ae%n%h %ce' 2>/dev/null | awk '!seen[$0]++' || true)
    fi
fi

echo "=== Privacy audit summary: HIGH=$HIGH WARN=$WARN ==="
[ "$HIGH" -gt 0 ] && exit 1
[ "$STRICT" -eq 1 ] && [ "$WARN" -gt 0 ] && exit 1
exit 0
