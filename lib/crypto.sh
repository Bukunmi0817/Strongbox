#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

random_b64() {
  openssl rand -base64 "$1" | tr -d '\n'
}

sha256_hex() {
  printf '%s' "$1" | openssl dgst -sha256 -binary | xxd -p -c 256
}

kdf_hex32() {
  printf '%s' "$1" | openssl dgst -sha256 -binary | xxd -p -c 256
}

wrap_key() {
  local kek="$1" dek="$2"
  # We use our Python helper for AES-GCM wrapping too
  python3 "$SCRIPT_DIR/crypto_helper.py" encrypt "$(kdf_hex32 "$kek")" "$dek"
}

unwrap_key() {
  local kek="$1" wrapped="$2"
  python3 "$SCRIPT_DIR/crypto_helper.py" decrypt "$(kdf_hex32 "$kek")" "$wrapped"
}

encrypt_value() {
  local plaintext="$1" kek="$2" dek wrapped
  dek="$(random_b64 32)"
  wrapped="$(wrap_key "$kek" "$dek")"
  blob="$(python3 "$SCRIPT_DIR/crypto_helper.py" encrypt "$(kdf_hex32 "$dek")" "$plaintext")"
  printf '{"alg":"AES-256-GCM","blob":"%s","wrapped_dek":"%s"}' "$blob" "$wrapped"
}

decrypt_value() {
  local blob_json="$1" kek="$2" blob wrapped dek
  blob="$(printf '%s' "$blob_json" | sed -n 's/.*"blob":"\([^"]*\)".*/\1/p')"
  wrapped="$(printf '%s' "$blob_json" | sed -n 's/.*"wrapped_dek":"\([^"]*\)".*/\1/p')"
  dek="$(unwrap_key "$kek" "$wrapped")"
  python3 "$SCRIPT_DIR/crypto_helper.py" decrypt "$(kdf_hex32 "$dek")" "$blob"
}
