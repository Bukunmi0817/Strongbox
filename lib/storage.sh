#!/usr/bin/env bash
set -euo pipefail

: "${STRONGBOX_NODE_ID:=node1}"
: "${STRONGBOX_DATA_DIR:=/dev/shm/strongbox-${STRONGBOX_NODE_ID}}"
: "${STRONGBOX_PERSIST_DIR:=/data/strongbox-${STRONGBOX_NODE_ID}}"

storage_init() {
  mkdir -p "$STRONGBOX_DATA_DIR"/{secrets,tokens,policies,leases,audit,cluster,dynamic,seal,users}

  if [[ -n "${STRONGBOX_PERSIST_DIR:-}" && -d "$STRONGBOX_PERSIST_DIR" ]]; then
    local pb="" sb="" fn="" dt=""
    for pb in seal policies users; do
      [[ -d "$STRONGBOX_PERSIST_DIR/$pb" ]] || continue
      for sb in "$STRONGBOX_PERSIST_DIR/$pb"/*; do
        [[ -f "$sb" ]] || continue
        fn="$(basename "$sb")"
        [[ "$fn" == "sealed" ]] && continue
        dt="$STRONGBOX_DATA_DIR/$pb/$fn"
        [[ -f "$dt" ]] || cp "$sb" "$dt"
      done
    done
    if [[ -f "$STRONGBOX_DATA_DIR/seal/initialized" && \
          -f "$STRONGBOX_DATA_DIR/seal/kek" ]]; then
      rm -f "$STRONGBOX_DATA_DIR/seal/sealed"
    fi
  fi
}

storage_path() {
  local bucket="$1" key="${2:-}"
  key="${key#/}"
  key="${key//\//__}"
  printf '%s/%s/%s' "$STRONGBOX_DATA_DIR" "$bucket" "$key"
}

storage_put() {
  local bucket="$1" key="$2" tmp="" dest="" bname=""
  storage_init
  dest="$(storage_path "$bucket" "$key")"
  tmp="$(mktemp "${STRONGBOX_DATA_DIR}/.tmp.XXXXXX")"
  cat > "$tmp"
  mv "$tmp" "$dest"
  if [[ "$bucket" == "policies" || "$bucket" == "users" ]]; then
    if [[ -n "${STRONGBOX_PERSIST_DIR:-}" ]]; then
      mkdir -p "$STRONGBOX_PERSIST_DIR/$bucket"
      bname="$(basename "$dest")"
      cp "$dest" "$STRONGBOX_PERSIST_DIR/$bucket/$bname"
    fi
  fi
}

storage_get() {
  local p=""
  p="$(storage_path "$1" "$2")"
  [[ -f "$p" ]] || return 1
  cat "$p"
}

storage_exists() { [[ -f "$(storage_path "$1" "$2")" ]]; }

storage_delete() {
  local p=""
  p="$(storage_path "$1" "$2")"
  rm -f "$p"
  if [[ -n "${STRONGBOX_PERSIST_DIR:-}" ]]; then
    rm -f "$STRONGBOX_PERSIST_DIR/$1/$(basename "$p")" 2>/dev/null || true
  fi
}

storage_list() {
  local bucket="$1"
  storage_init
  find "$STRONGBOX_DATA_DIR/$bucket" -type f -maxdepth 1 -printf '%f\n' \
    2>/dev/null | sort
}
