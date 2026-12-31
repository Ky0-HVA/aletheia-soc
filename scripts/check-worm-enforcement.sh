#!/usr/bin/env bash
set -euo pipefail

S3="${S3_ENDPOINT:-http://rook-ceph-rgw-soc.rook-ceph.svc.cluster.local}"
OWN_NAME="worm-probe-${WORM_PROBE_ID:-$$}"
BUCKET="${WORM_PROBE_BUCKET:-$OWN_NAME}"
OWN_BUCKET=0
LOCKED=0
KEY="enforcement-probe.txt"
aws_s3() { aws --endpoint-url "$S3" "$@"; }

fail()       { printf '  ❌ %s\n' "$1"; printf '== WORM NOT ENFORCED on %s ==\n' "$S3"; exit 1; }
unmeasured() { printf '  ❌ %s\n' "$1"; printf '== WORM UNMEASURED on %s ==\n' "$S3"; exit 4; }
note() { printf '  %s\n' "$1"; }
first_lines() { printf '%s' "$1" | head -3 | tr '\n' ' '; }

key_sources() {
  printf '     The endpoint and keys of the platform store, Ceph RGW:\n'
  printf '       kubectl -n rook-ceph port-forward svc/rook-ceph-rgw-soc 8080:80, S3_ENDPOINT=http://localhost:8080,\n'
  printf '       the keys of secret object-store-admin-credentials (namespace aletheia)\n'
}

not_about_the_lock() {
  local why=""
  case "$1" in
    *InvalidAccessKeyId*|*SignatureDoesNotMatch*) why=keys ;;
    *AccessDenied*) if [ "${2:-}" = first ]; then why=keys; fi ;;
    *"Could not connect to the endpoint URL"*|*"timeout on endpoint URL"*|*"Connection was closed"*) why=endpoint ;;
  esac
  case "$why" in
    keys)
      printf '  ❌ the store refused the KEYS — the probe did not run; this is NOT a result about object lock.\n'
      printf '     Store response: %s\n' "$(first_lines "$1")"
      key_sources
      printf '== WORM UNMEASURED on %s ==\n' "$S3"; exit 4 ;;
    endpoint)
      printf '  ❌ %s did not answer — the probe did not run; this is NOT a result about object lock.\n' "$S3"
      printf '     Store response: %s\n' "$(first_lines "$1")"
      key_sources
      printf '== WORM UNMEASURED on %s ==\n' "$S3"; exit 4 ;;
  esac
}

printf '== WORM enforcement probe — endpoint %s ==\n' "$S3"

if [ "$BUCKET" = "$OWN_NAME" ]; then
  OWN_BUCKET=1
  note "creating throwaway bucket $BUCKET with object lock enabled at CREATION"
  if ! OUT="$(aws_s3 s3api create-bucket --bucket "$BUCKET" --object-lock-enabled-for-bucket 2>&1)"; then
    not_about_the_lock "$OUT" first
    fail "create-bucket --object-lock-enabled-for-bucket was REFUSED: $(first_lines "$OUT")
     The store cannot make an object-lock bucket at all, so no retention set on it can mean anything."
  fi
fi

cleanup() {
  rm -f "${BODY:-}"
  if [ "$OWN_BUCKET" = "1" ]; then
    if [ "$LOCKED" = "1" ]; then
      note "removing $BUCKET once its retention lapses at $UNTIL (interrupted, it stays until then)"
      while [ "$(date -u +%s)" -le "$((UNTIL_EPOCH + 2))" ]; do sleep 5; done
    fi
    aws_s3 s3api delete-object --bucket "$BUCKET" --key "$KEY" ${VID:+--version-id "$VID"} >/dev/null 2>&1 || true
    if aws_s3 s3 rb "s3://$BUCKET" --force >/dev/null 2>&1; then
      if [ "$LOCKED" = "1" ]; then note "$BUCKET removed"; fi
    elif [ "$LOCKED" = "1" ]; then
      note "⚠ $BUCKET is still there after its retention lapsed: aws s3 rb s3://$BUCKET --force"
    fi
  fi
}
trap cleanup EXIT

note "checking the bucket reports an object-lock configuration"
FIRST=""; [ "$OWN_BUCKET" = "1" ] || FIRST=first
if ! OUT="$(aws_s3 s3api get-object-lock-configuration --bucket "$BUCKET" 2>&1)"; then
  not_about_the_lock "$OUT" "$FIRST"
  fail "get-object-lock-configuration returns nothing for $BUCKET — the bucket is not
     object-lock-enabled, so put-object-retention on its objects is decorative."
fi

BODY="$(mktemp)"
printf 'worm enforcement probe\n' > "$BODY"
VID="$(aws_s3 s3api put-object --bucket "$BUCKET" --key "$KEY" --body "$BODY" --query VersionId --output text)" \
  || unmeasured "could not write the probe object"
case "$VID" in ''|None|null) fail "the store returned no VersionId — versioning is off, and Object Lock holds versions" ;; esac

UNTIL_EPOCH=$(( $(date -u +%s) + 90 ))
UNTIL="$(date -u -d "@$UNTIL_EPOCH" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null \
        || date -u -r "$UNTIL_EPOCH" +%Y-%m-%dT%H:%M:%SZ)"
note "applying COMPLIANCE retention until $UNTIL"
aws_s3 s3api put-object-retention --bucket "$BUCKET" --key "$KEY" --version-id "$VID" \
  --retention "{\"Mode\":\"COMPLIANCE\",\"RetainUntilDate\":\"$UNTIL\"}" >/dev/null 2>&1 \
  || fail "put-object-retention was REFUSED. Honest, at least — the store is not pretending."
LOCKED=1

note "attempting DELETE of the locked version inside the retention window — the store MUST refuse"
if OUT="$(aws_s3 s3api delete-object --bucket "$BUCKET" --key "$KEY" --version-id "$VID" 2>&1)"; then
  LOCKED=0
  printf '  ❌ DELETE SUCCEEDED inside a COMPLIANCE retention window.\n'
  printf '     Store response: %s\n' "$(first_lines "$OUT")"
  printf '     The lock is a metadata field, not a retention policy. Do NOT describe this tier as\n'
  printf '     WORM, and do not answer a compliance question with it. Immutability here rests\n'
  printf '     entirely on IAM — which is a real control, and a different one.\n'
  printf '== WORM NOT ENFORCED on %s ==\n' "$S3"
  exit 1
fi
case "$OUT" in
  *AccessDenied*|*access\ denied*|*Access\ Denied*)
    printf '  ✅ DELETE refused with AccessDenied — retention is ENFORCED, not just recorded.\n' ;;
  *)
    not_about_the_lock "$OUT"
    printf '  ❌ DELETE failed, but not with AccessDenied — cannot attribute the refusal to the lock.\n'
    printf '     Store response: %s\n' "$(first_lines "$OUT")"
    printf '     A refusal for some other reason (network, policy, missing bucket) is UNMEASURED,\n'
    printf '     and an unmeasured control must never be reported as a working one.\n'
    printf '== WORM UNMEASURED on %s ==\n' "$S3"
    exit 4 ;;
esac

if aws_s3 s3api head-object --bucket "$BUCKET" --key "$KEY" --version-id "$VID" >/dev/null 2>&1; then
  printf '  ✅ the locked version is still readable after the delete attempt.\n'
else
  LOCKED=0
  fail "the locked version is GONE although the delete was refused — the refusal was not the lock."
fi
printf '== WORM enforcement PROVEN on %s ==\n' "$S3"
