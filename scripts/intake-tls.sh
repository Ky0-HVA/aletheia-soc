#!/usr/bin/env bash
set -uo pipefail

LEAF_DAYS=90
RENEW_DAYS=30
CA_DAYS=3650
CA_MIN_DAYS=365
CA_BITS=4096
LEAF_BITS=3072
CA_SECRET=vector-intake-ca
LEAF_SECRET=vector-intake-tls
JOB=vector-intake-tls-issue
NS="${NS:-aletheia}"
KUBE="${KUBE:-kubectl}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SECRETS_FILE="${SECRETS_FILE:-$REPO/k8s/00-base/secrets.yaml}"
TMPD=""
trap '[ -z "$TMPD" ] || rm -rf "$TMPD"' EXIT

die() { echo "  ✗ $*" >&2; exit 2; }
scratch() { [ -n "$TMPD" ] || TMPD=$(mktemp -d) || die "no scratch directory"; }

FIRST_RUN="Once, before the first deploy:
      1. set INTAKE_TLS_NAMES in k8s/00-base/site.env: the DNS names and addresses customers connect to
      2. make intake-ca      the CA customers pin; back up k8s/00-base/secrets.yaml afterwards
      3. make secrets
    then make deploy-pipeline (or make up) again: it issues the server certificate itself."

canon_ipv6() {
  local a=$1 head tail g i best=-1 bestlen=1 run=0 start=0 out=""
  local -a h=() t=() groups=()
  [[ "$a" =~ ^[0-9a-f:]+$ ]] || return 1
  case "$a" in *:::*) return 1 ;; esac
  if [[ "$a" == *::* ]]; then
    head=${a%%::*}; tail=${a#*::}
    [[ "$tail" == *::* ]] && return 1
    [ -z "$head" ] || IFS=: read -r -a h <<< "$head"
    [ -z "$tail" ] || IFS=: read -r -a t <<< "$tail"
    [ $(( ${#h[@]} + ${#t[@]} )) -le 7 ] || return 1
    groups=(${h[@]+"${h[@]}"})
    for ((i = ${#h[@]} + ${#t[@]}; i < 8; i++)); do groups+=(0); done
    groups+=(${t[@]+"${t[@]}"})
  else
    IFS=: read -r -a groups <<< "$a"
    [[ "$a" == *: ]] && return 1
  fi
  [ "${#groups[@]}" -eq 8 ] || return 1
  for ((i = 0; i < 8; i++)); do
    g=${groups[$i]}
    [[ "$g" =~ ^[0-9a-f]{1,4}$ ]] || return 1
    groups[$i]=$(printf '%x' "$((16#$g))")
    if [ "${groups[$i]}" = 0 ]; then
      [ "$run" -eq 0 ] && start=$i
      run=$((run + 1))
      if [ "$run" -gt "$bestlen" ]; then best=$start; bestlen=$run; fi
    else
      run=0
    fi
  done
  for ((i = 0; i < 8; i++)); do
    if [ "$best" -ge 0 ] && [ "$i" -ge "$best" ] && [ "$i" -lt $((best + bestlen)) ]; then
      [ "$i" -eq "$best" ] && out="$out::"
      continue
    fi
    case "$out" in ""|*:) out="$out${groups[$i]}" ;; *) out="$out:${groups[$i]}" ;; esac
  done
  echo "$out"
}

canon_name() {
  local n o low
  n=$1
  low=$(printf '%s' "$n" | tr 'A-Z' 'a-z')
  if [[ "$n" =~ ^[0-9.]+$ ]]; then
    [[ "$n" =~ ^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$ ]] || return 1
    for o in "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}"; do
      [ "$o" -le 255 ] || return 1
    done
    echo "$n"
  elif [[ "$low" == *:* ]]; then
    canon_ipv6 "$low"
  elif [ "${#low}" -le 253 ] \
      && [[ "$low" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]]; then
    echo "$low"
  else
    return 1
  fi
}

check_names() {
  local names=$1 n c out="" seen=","
  [ -n "$names" ] || { echo "  ✗ no names: a certificate names what customers connect to" >&2; return 1; }
  case "$names" in *,|,*|*,,*) echo "  ✗ an empty name in '$names'" >&2; return 1 ;; esac
  local IFS=,
  for n in $names; do
    if ! c=$(canon_name "$n"); then
      echo "  ✗ $n is neither a DNS name nor an IP address (no wildcard, no leading zero in an IPv4 octet)" >&2
      return 1
    fi
    if [ "$c" != "$n" ]; then echo "  ✗ $n: write it as $c, the form the certificate holds" >&2; return 1; fi
    case "$seen" in *",$c,"*) echo "  ✗ $n is named twice" >&2; return 1 ;; esac
    seen="$seen$c,"
  done
  unset IFS
  out=$(printf '%s\n' ${seen//,/ } | LC_ALL=C sort | paste -sd, -)
  echo "$out"
}

check_ca() {
  local d=$1
  [ -s "$d/ca.crt" ] && [ -s "$d/ca.key" ] || { echo "  ✗ $d holds no ca.crt and ca.key" >&2; return 1; }
  openssl x509 -in "$d/ca.crt" -noout 2>/dev/null \
    || { echo "  ✗ ca.crt is not a certificate (the template's placeholder? make intake-ca, then make secrets)" >&2; return 1; }
  grep -q "CA:TRUE" <<<"$(openssl x509 -in "$d/ca.crt" -noout -text 2>/dev/null)" \
    || { echo "  ✗ ca.crt is not a CA certificate" >&2; return 1; }
  [ "$(openssl x509 -in "$d/ca.crt" -noout -pubkey 2>/dev/null)" = "$(openssl pkey -in "$d/ca.key" -pubout 2>/dev/null)" ] \
    || { echo "  ✗ ca.key is not the key of ca.crt" >&2; return 1; }
}

ca_make() {
  local d=${1:?usage: intake-tls.sh ca-make <dir>}
  umask 077
  mkdir -p "$d" || return 2
  cat > "$d/ca.cnf" <<EOF
[req]
distinguished_name = dn
prompt = no
x509_extensions = ca
[dn]
CN = Aletheia SOC intake CA $(date -u +%Y-%m-%d)
[ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF
  openssl genrsa -out "$d/ca.key" "$CA_BITS" 2>/dev/null || return 2
  openssl req -x509 -new -key "$d/ca.key" -config "$d/ca.cnf" -days "$CA_DAYS" -sha256 -out "$d/ca.crt" 2>/dev/null || return 2
  rm -f "$d/ca.cnf"
  chmod 600 "$d/ca.key"
}

issue() {
  local ca=${1:?usage: intake-tls.sh issue <ca dir> <out dir> <names>} out=${2:?} names=${3-} canon
  canon=$(check_names "$names") || return 2
  check_ca "$ca" || return 2
  openssl x509 -in "$ca/ca.crt" -noout -checkend $((LEAF_DAYS * 86400)) >/dev/null 2>&1 \
    || { echo "  ✗ the CA expires within $LEAF_DAYS days, before a leaf would: a new CA is a re-pin for every customer" >&2; return 2; }
  umask 077
  mkdir -p "$out" || return 2
  local work i=0 n alt=""
  work=$(mktemp -d) || return 2
  local IFS=,
  for n in $canon; do
    i=$((i + 1))
    if [[ "$n" =~ ^[0-9.]+$ || "$n" == *:* ]]; then alt="${alt}IP.$i = $n"$'\n'; else alt="${alt}DNS.$i = $n"$'\n'; fi
  done
  unset IFS
  printf '[leaf]\nbasicConstraints = critical,CA:FALSE\nkeyUsage = critical,digitalSignature,keyEncipherment\nextendedKeyUsage = serverAuth\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid\nsubjectAltName = @alt\n[alt]\n%s' "$alt" > "$work/leaf.cnf"
  openssl genrsa -out "$work/tls.key" "$LEAF_BITS" 2>/dev/null \
    && openssl req -new -key "$work/tls.key" -subj "/CN=vector-intake" -out "$work/tls.csr" 2>/dev/null \
    && openssl x509 -req -in "$work/tls.csr" -CA "$ca/ca.crt" -CAkey "$ca/ca.key" -set_serial "0x$(openssl rand -hex 16)" \
         -days "$LEAF_DAYS" -sha256 -extfile "$work/leaf.cnf" -extensions leaf -out "$work/tls.crt" 2>/dev/null \
    && openssl verify -CAfile "$ca/ca.crt" "$work/tls.crt" >/dev/null 2>&1 \
    && [ "$(cert_names "$work/tls.crt")" = "$canon" ] \
    || { rm -rf "$work"; echo "  ✗ openssl could not issue or verify the leaf for $canon" >&2; return 2; }
  cp "$work/tls.crt" "$out/tls.crt" && cp "$work/tls.key" "$out/tls.key" && cp "$ca/ca.crt" "$out/ca.crt" && chmod 600 "$out/tls.key"
  rm -rf "$work"
  echo "  ✓ leaf issued: $(openssl x509 -in "$out/tls.crt" -noout -serial) $(openssl x509 -in "$out/tls.crt" -noout -enddate)"
  echo "    names: $canon"
  echo "    leaf $(openssl x509 -in "$out/tls.crt" -noout -fingerprint -sha256)"
  echo "    CA   $(openssl x509 -in "$out/ca.crt" -noout -fingerprint -sha256)"
}

secret_field() {
  local secret=$1 field=$2 file=$3 err
  err=$($KUBE -n "$NS" get secret "$secret" -o "jsonpath={.data.${field//./\\.}}" 2>&1 >"$file.b64") || {
    case "$err" in *NotFound*|*"not found"*) return 3 ;; esac
    echo "  ✗ secret/$secret could not be read: ${err%%$'\n'*}" >&2; return 2; }
  base64 -d < "$file.b64" > "$file" 2>/dev/null; rm -f "$file.b64"
  [ -s "$file" ] || return 3
}

days_left() {
  local end
  end=$(openssl x509 -in "$1" -noout -enddate 2>/dev/null) || return 1
  awk -v d="${end#notAfter=}" -v now="$(date -u +%s)" 'BEGIN {
    split(d, a, " "); split(a[3], t, ":")
    m = (index("JanFebMarAprMayJunJulAugSepOctNovDec", a[1]) + 2) / 3; y = a[4] - (m <= 2)
    era = int(y / 400); yoe = y - era * 400
    doy = int((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + a[2] - 1
    days = era * 146097 + yoe * 365 + int(yoe / 4) - int(yoe / 100) + doy - 719468
    x = (days * 86400 + t[1] * 3600 + t[2] * 60 + t[3] - now) / 86400; f = int(x); if (f > x) f--
    print f }'
}

cert_names() {
  local line part v c out=""
  line=$(openssl x509 -in "$1" -noout -text 2>/dev/null | awk '/Subject Alternative Name:/ { getline; print; exit }')
  local IFS=,
  for part in $line; do
    part=${part# }; part=${part% }
    v=${part#*:}
    c=$(canon_name "$v") || c="?$v"
    out="$out$c"$'\n'
  done
  unset IFS
  printf '%s' "$out" | LC_ALL=C sort | paste -sd, -
}

site_names() { SITE_ENV="${SITE_ENV:-$REPO/k8s/00-base/site.env}" bash "$REPO/scripts/site-env.sh" INTAKE_TLS_NAMES; }

fingerprint() { openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null | sed 's/^.*=//'; }

file_ca() {
  [ -f "$SECRETS_FILE" ] || return 3
  python3 -c '
import importlib.util, subprocess, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("secrets_file", sys.argv[4])
sf = importlib.util.module_from_spec(spec); spec.loader.exec_module(sf)
path, out, name = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
try:
    entries, problems = sf._entries(path.read_text())
except sf.Refused as e:
    print(f"  ✗ {path.name} {e}", file=sys.stderr); sys.exit(2)
vals = next((e["values"] for e in entries if e["kind"] == "Secret" and e["name"] == name), {})
crt, key = (vals.get(k, (b"",))[0] for k in ("ca.crt", "ca.key"))
if sf._unset(crt) and sf._unset(key):
    sys.exit(3)
if sf._unset(crt) or sf._unset(key):
    print(f"  ✗ {path.name}: {name} holds one of ca.crt and ca.key and not the other", file=sys.stderr); sys.exit(2)
cpub = subprocess.run(["openssl", "x509", "-noout", "-pubkey"], input=crt, capture_output=True).stdout
kpub = subprocess.run(["openssl", "pkey", "-pubout"], input=key, capture_output=True).stdout
if not cpub or cpub != kpub:
    print(f"  ✗ {path.name}: {name}.ca.key is not the key of its ca.crt", file=sys.stderr); sys.exit(2)
out.write_bytes(crt)
' "$SECRETS_FILE" "$1" "$CA_SECRET" "$REPO/scripts/secrets-file.py"
}

cluster_ca() {
  secret_field "$CA_SECRET" ca.crt "$1"; local rc=$?
  [ "$rc" -eq 0 ] && { openssl x509 -in "$1" -noout 2>/dev/null || return 3; }
  return "$rc"
}
leaf_ca() {
  secret_field "$LEAF_SECRET" ca.crt "$1"; local rc=$?
  [ "$rc" -eq 0 ] && { openssl x509 -in "$1" -noout 2>/dev/null || return 3; }
  return "$rc"
}

ca_states() {
  local rc
  file_ca "$TMPD/file.crt"; rc=$?
  case $rc in 0) F=$(fingerprint "$TMPD/file.crt") ;; 3) F="" ;; *) return 2 ;; esac
  cluster_ca "$TMPD/cluster.crt"; rc=$?
  case $rc in 0) C=$(fingerprint "$TMPD/cluster.crt") ;; 3) C="" ;; *) echo "  ✗ the cluster could not be asked which intake CA it holds" >&2; return 2 ;; esac
  leaf_ca "$TMPD/leaf-ca.crt"; rc=$?
  case $rc in 0) L=$(fingerprint "$TMPD/leaf-ca.crt") ;; 3) L="" ;; *) echo "  ✗ the cluster could not be asked which CA its leaf names" >&2; return 2 ;; esac
}

LOST="If no copy of that CA's key exists anywhere, it is lost and every customer must pin a new CA. Only then, deliberately:
      kubectl -n $NS delete secret $LEAF_SECRET   # customers' TLS fails from the next roll until they re-pin
      make intake-ca (when secrets.yaml holds no CA) · make secrets · make deploy-pipeline · hand customers the new CA"

ca_guard() {
  local F C L
  scratch
  ca_states || exit 2
  ca_conflict
  if [ -n "$C" ]; then echo "  ✓ intake CA: secrets.yaml and the cluster hold the same ($F)"
  elif [ -n "$F" ]; then echo "  ✓ intake CA: secrets.yaml holds it ($F), the cluster takes it from this apply"
  else echo "  · no intake CA yet: make intake-ca before the intake can serve TLS"; fi
}

ca_conflict() {
  if [ -n "$C" ] && [ "$F" != "$C" ]; then
    if [ -z "$F" ]; then
      die "secret/$CA_SECRET in $NS holds the intake CA ($C), and k8s/00-base/secrets.yaml holds none: applying it would blank the CA customers pin. Nothing was applied.
    Restore k8s/00-base/secrets.yaml from the backup taken after make intake-ca, or copy the cluster's CA into it:
      make intake-ca-restore"
    fi
    die "secrets.yaml holds the intake CA $F, secret/$CA_SECRET in $NS holds $C${L:+ (the served leaf names $L)}: applying it would replace the CA customers pin. Nothing was applied.
    Restore the secrets.yaml backup that holds $C. If the file's CA is the wrong one and no backup holds $C:
      put the template's two vector-intake-ca placeholders (k8s/00-base/secrets.yaml.example) back into the file, then make intake-ca-restore"
  fi
  if [ -n "$L" ] && [ "$F" != "$L" ]; then
    die "secret/$LEAF_SECRET was issued by the intake CA $L, which customers pin; secrets.yaml holds ${F:-no CA}. Nothing was applied.
    Restore the secrets.yaml backup whose vector-intake-ca has the fingerprint $L, then make secrets.
    $LOST"
  fi
}

ca_create() {
  local F C L
  [ -f "$SECRETS_FILE" ] || die "no k8s/00-base/secrets.yaml: make secrets-fill builds it, then run this again"
  scratch
  ca_states || die "nothing was created"
  [ -z "$F" ] || die "secrets.yaml already holds an intake CA ($F). Customers pin it: it is never replaced here"
  [ -z "$C" ] || die "secret/$CA_SECRET in $NS already holds an intake CA ($C) and secrets.yaml none. Customers pin it: restore it from the backup of secrets.yaml, or make intake-ca-restore"
  [ -z "$L" ] || die "secret/$LEAF_SECRET was issued by an intake CA ($L) that neither secrets.yaml nor the cluster holds. Customers pin it: restore the secrets.yaml backup whose vector-intake-ca has that fingerprint, then make secrets.
    $LOST"
  ca_make "$TMPD/ca" || die "openssl could not make the CA"
  ALETHEIA_INTAKE_CA_CRT="$(cat "$TMPD/ca/ca.crt")" ALETHEIA_INTAKE_CA_KEY="$(cat "$TMPD/ca/ca.key")" \
    python3 "$REPO/scripts/secrets-file.py" set-once "$SECRETS_FILE" "$REPO/k8s" \
    "$CA_SECRET.ca.crt=ALETHEIA_INTAKE_CA_CRT,$CA_SECRET.ca.key=ALETHEIA_INTAKE_CA_KEY" || exit 2
  echo "  ✓ CA created in secrets.yaml: $(openssl x509 -in "$TMPD/ca/ca.crt" -noout -subject)"
  echo "    $(openssl x509 -in "$TMPD/ca/ca.crt" -noout -enddate) · $(openssl x509 -in "$TMPD/ca/ca.crt" -noout -fingerprint -sha256)"
  echo "    next: back up k8s/00-base/secrets.yaml · make secrets · make deploy-pipeline · make -s intake-ca-cert > aletheia-intake-ca.crt (what customers pin)"
}

ca_ensure() {
  local F C L
  [ -f "$SECRETS_FILE" ] || die "no k8s/00-base/secrets.yaml: make secrets-fill builds it, then run this again"
  scratch
  ca_states || die "nothing was created"
  if [ -n "$F" ]; then
    echo "  ✓ intake CA: secrets.yaml holds it ($F): kept, never replaced"
    [ -z "$C" ] || [ "$C" = "$F" ] || echo "  · secret/$CA_SECRET in $NS holds another CA ($C): nothing changed here; the preflight's intake CA line names the restore"
    return 0
  fi
  ca_create
}

ca_ready() {
  local F C L
  scratch
  ca_states || exit 2
  [ ! -f "$SECRETS_FILE" ] || ca_conflict
  if [ -n "$F" ]; then echo "  ✓ secrets.yaml holds it ($F)${C:+, the cluster the same}"; return 0; fi
  if [ -n "$C" ]; then echo "  ✓ the cluster holds it ($C)"; return 0; fi
  die "no intake CA: neither secrets.yaml nor the cluster holds one, and deploy-pipeline issues the intake's server certificate from it"
}

ca_restore() {
  local F C L key
  [ -f "$SECRETS_FILE" ] || die "no k8s/00-base/secrets.yaml: make secrets-fill builds it, then run this again"
  scratch
  ca_states || die "nothing was restored"
  [ -n "$C" ] || die "secret/$CA_SECRET in $NS holds no intake CA: there is nothing to restore from the cluster${L:+. The served leaf names $L: restore the secrets.yaml backup that holds it}"
  [ -z "$F" ] || { [ "$F" = "$C" ] && { echo "  ✓ secrets.yaml already holds the cluster's intake CA ($C)"; return 0; }
                   die "secrets.yaml holds another intake CA ($F): put the template's two vector-intake-ca placeholders back into the file first, after checking that no customer pins $F"; }
  [ -z "$L" ] || [ "$L" = "$C" ] || die "the served leaf names $L, the cluster's Secret holds $C: customers pin $L. Restore the secrets.yaml backup that holds it"
  key=$($KUBE -n "$NS" get secret "$CA_SECRET" -o 'jsonpath={.data.ca\.key}' 2>/dev/null | base64 -d 2>/dev/null) \
    && [ -n "$key" ] || die "secret/$CA_SECRET's key could not be read"
  ALETHEIA_INTAKE_CA_CRT="$(cat "$TMPD/cluster.crt")" ALETHEIA_INTAKE_CA_KEY="$key" \
    python3 "$REPO/scripts/secrets-file.py" set-once "$SECRETS_FILE" "$REPO/k8s" \
    "$CA_SECRET.ca.crt=ALETHEIA_INTAKE_CA_CRT,$CA_SECRET.ca.key=ALETHEIA_INTAKE_CA_KEY" || exit 2
  key=""
  file_ca "$TMPD/check.crt" && [ "$(fingerprint "$TMPD/check.crt")" = "$C" ] \
    || die "secrets.yaml does not hold the cluster's CA after the write: restore it from your backup"
  echo "  ✓ the cluster's intake CA ($C) is in secrets.yaml again; back the file up"
}

ca_cert() {
  local tmp rc
  scratch
  tmp=$TMPD
  secret_field "$CA_SECRET" ca.crt "$tmp/ca.crt"; rc=$?
  [ "$rc" -eq 3 ] && die "secret/$CA_SECRET is not in $NS: make intake-ca, then make secrets"
  [ "$rc" -eq 0 ] || exit 2
  openssl x509 -in "$tmp/ca.crt" -noout 2>/dev/null || die "secret/$CA_SECRET holds no certificate: make intake-ca, then make secrets"
  cat "$tmp/ca.crt"
  echo "  $(openssl x509 -in "$tmp/ca.crt" -noout -subject) · $(openssl x509 -in "$tmp/ca.crt" -noout -enddate) · $(openssl x509 -in "$tmp/ca.crt" -noout -fingerprint -sha256)" >&2
}

ready_to_issue() {
  local names rc
  names=$(site_names) || exit 2
  [ -n "$names" ] || die "the site file declares no INTAKE_TLS_NAMES, so the intake's server certificate cannot be issued. $FIRST_RUN"
  NAMES=$(check_names "$names") || die "INTAKE_TLS_NAMES in the site file is refused (above). $FIRST_RUN"
  secret_field "$CA_SECRET" ca.crt "$TMPD/ca.crt"; rc=$?
  [ "$rc" -eq 3 ] && die "secret/$CA_SECRET is not in $NS. $FIRST_RUN"
  [ "$rc" -eq 0 ] || exit 2
  openssl x509 -in "$TMPD/ca.crt" -noout 2>/dev/null || die "secret/$CA_SECRET holds the template's placeholder. $FIRST_RUN"
}

issue_prepare() {
  local NAMES
  scratch
  ready_to_issue
  if ! $KUBE -n "$NS" get secret "$LEAF_SECRET" -o name >/dev/null 2>&1; then
    $KUBE -n "$NS" create secret generic "$LEAF_SECRET" >/dev/null || die "secret/$LEAF_SECRET could not be created"
  fi
  $KUBE -n "$NS" create configmap "$JOB" --from-file=intake-tls.sh="$REPO/scripts/intake-tls.sh" \
    --from-literal=names="$NAMES" --dry-run=client -o yaml | $KUBE apply -f - >/dev/null || exit 2
  $KUBE -n "$NS" delete job "$JOB" --ignore-not-found >/dev/null || exit 2
}

issue_wait() {
  if ! $KUBE -n "$NS" wait --for=condition=complete --timeout=180s "job/$JOB" >/dev/null; then
    $KUBE -n "$NS" logs "job/$JOB" --tail=40 2>&1 | sed 's/^/    /'
    die "job/$JOB did not complete in 180 s: no new leaf"
  fi
  $KUBE -n "$NS" logs "job/$JOB" 2>&1 | sed 's/^/    /'
}

stamp() {
  local sha cur
  sha=$($KUBE -n "$NS" get secret "$LEAF_SECRET" -o 'jsonpath={.data.tls\.crt}' 2>/dev/null \
        | python3 -c 'import sys,hashlib; d=sys.stdin.buffer.read(); print(hashlib.sha256(d).hexdigest()[:12] if d else "")')
  [ -n "$sha" ] || die "secret/$LEAF_SECRET holds no tls.crt: make intake-tls-issue"
  $KUBE -n "$NS" get deploy/vector-intake -o name >/dev/null 2>&1 || { echo "  · deploy/vector-intake is not deployed yet: it starts on this leaf"; return 0; }
  case " $($KUBE -n "$NS" get deploy/vector-intake -o 'jsonpath={.spec.template.spec.volumes[*].secret.secretName}' 2>/dev/null) " in
    *" $LEAF_SECRET "*) ;;
    *) echo "  · deploy/vector-intake does not serve TLS yet: make deploy-pipeline rolls it onto this leaf"; return 0 ;;
  esac
  cur=$($KUBE -n "$NS" get deploy/vector-intake -o 'jsonpath={.spec.template.metadata.annotations.aletheia/tls-sha}' 2>/dev/null)
  [ "$sha" = "$cur" ] && { echo "  ✓ vector-intake started on this leaf ($sha)"; return 0; }
  echo "  leaf changed ($cur -> $sha): rolling vector-intake, one pod at a time"
  $KUBE -n "$NS" patch deploy/vector-intake --type merge \
    -p "{\"spec\":{\"template\":{\"metadata\":{\"annotations\":{\"aletheia/tls-sha\":\"$sha\"}}}}}" >/dev/null || exit 2
}

check_leaf() {
  local tmp rc names want have left bad=0
  scratch
  tmp=$TMPD
  secret_field "$LEAF_SECRET" tls.crt "$tmp/tls.crt"; rc=$?
  [ "$rc" -eq 3 ] && { echo "  ✗ secret/$LEAF_SECRET holds no server certificate: make intake-tls-issue (make deploy-pipeline issues it too)"; return 1; }
  [ "$rc" -eq 0 ] || return 2
  cluster_ca "$tmp/ca.crt"; rc=$?
  [ "$rc" -eq 0 ] || { echo "  ✗ secret/$CA_SECRET holds no CA certificate: the leaf cannot be checked against the CA"; return 2; }
  names=$(site_names) || return 2
  [ -n "$names" ] || { echo "  ✗ the site file declares no INTAKE_TLS_NAMES: what the leaf must name is unknown"; return 2; }
  want=$(check_names "$names") || return 2
  if ! openssl verify -CAfile "$tmp/ca.crt" "$tmp/tls.crt" >/dev/null 2>&1; then
    echo "  ✗ the leaf in secret/$LEAF_SECRET does not verify against secret/$CA_SECRET (expired, or another CA): make intake-tls-issue"; bad=1
  fi
  left=$(days_left "$tmp/tls.crt")
  if [ "$left" -le "$RENEW_DAYS" ]; then
    echo "  ✗ the intake's leaf expires in $left day(s), inside the $RENEW_DAYS-day renewal window: make intake-tls-issue"; bad=1
  fi
  have=$(cert_names "$tmp/tls.crt")
  if [ "$want" != "$have" ]; then
    echo "  ✗ the leaf names $have, the site file INTAKE_TLS_NAMES $want: make intake-tls-issue"; bad=1
  fi
  [ "$bad" -eq 0 ] && echo "  ✓ intake leaf: $left day(s) left (renewal at $RENEW_DAYS), names $have, from the CA"
  return "$bad"
}

ensure() {
  local NAMES rc
  scratch
  ready_to_issue
  check_leaf; rc=$?
  [ "$rc" -eq 1 ] && echo "  issuing the intake's server certificate from its CA for $NAMES"
  return "$rc"
}

ca_days_warning() {
  local tmp=$1 cleft
  cluster_ca "$tmp/ca-days.crt" || return 0
  cleft=$(days_left "$tmp/ca-days.crt")
  if [ "$cleft" -le "$CA_MIN_DAYS" ]; then
    echo "  ⚠ the intake CA expires in $cleft day(s): a new CA is a re-pin for every customer, and no rollover is built. Plan it now"
  fi
}

check() {
  local rc sha cur
  check_leaf; rc=$?
  [ "$rc" -eq 2 ] && return 2
  ca_days_warning "$TMPD"
  sha=$($KUBE -n "$NS" get secret "$LEAF_SECRET" -o 'jsonpath={.data.tls\.crt}' 2>/dev/null \
        | python3 -c 'import sys,hashlib; d=sys.stdin.buffer.read(); print(hashlib.sha256(d).hexdigest()[:12] if d else "")')
  cur=$($KUBE -n "$NS" get deploy/vector-intake -o 'jsonpath={.spec.template.metadata.annotations.aletheia/tls-sha}' 2>/dev/null)
  if [ -n "$sha" ] && [ "$sha" != "$cur" ]; then
    echo "  ✗ vector-intake's pods started on leaf ${cur:-unknown}, the Secret holds $sha: Vector reads its certificate at start only. make intake-tls-issue rolls it"
    rc=1
  fi
  return "$rc"
}

cmd=${1:-}
shift || true
case "$cmd" in
  ca-make)    ca_make "$@" ;;
  issue)      issue "$@" ;;
  names)      check_names "${1-}" ;;
  ca-create)  ca_create ;;
  ca-restore) ca_restore ;;
  ca-ensure)  ca_ensure ;;
  ca-ready)   ca_ready ;;
  ca-guard)   ca_guard ;;
  ca-cert)    ca_cert ;;
  issue-prepare) issue_prepare ;;
  issue-wait) issue_wait ;;
  ensure)     ensure ;;
  stamp)      stamp ;;
  check-leaf) check_leaf ;;
  check)      check ;;
  *) sed -n '2,20p' "${BASH_SOURCE[0]}"; exit 2 ;;
esac
