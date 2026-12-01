#!/usr/bin/env bash
# Checks that the NANDA Town hooks in files the upstream sync owns are still in place
# (docs/NANDA_PORT.md, "Hooks in synced files"). A sync merge that drops or moves one would
# silently unwire the port, so CI runs this on every pull request, sync PRs included.
#
# Usage: scripts/nanda/check-hooks.sh [repo-root]
# Prints one line per problem to stderr and exits 1 if there are any. Runs on bash 3.2.
set -euo pipefail

root="${1:-$(cd "$(dirname "$0")/../.." && pwd)}"
manifest="$root/Cargo.toml"
marker='# ─── Nandatown'
problems=0

problem() {
  printf 'nanda hook check: %s\n' "$1" >&2
  problems=$((problems + 1))
}

# The lines inside the root manifest's [workspace] members array.
members_block() {
  awk '
    /^\[/ { in_workspace = ($0 == "[workspace]") }
    in_workspace && /^members[[:space:]]*=[[:space:]]*\[/ { in_members = 1; next }
    in_members && /^\]/ { in_members = 0 }
    in_members { print }
  ' "$manifest"
}

# The lines of [workspace.dependencies] from the Nandatown marker to the end of the table.
nanda_dependency_block() {
  awk -v marker="$marker" '
    /^\[/ { in_deps = ($0 == "[workspace.dependencies]"); in_block = 0; next }
    in_deps && index($0, marker) == 1 { in_block = 1 }
    in_block { print }
  ' "$manifest"
}

# The `name` under [package] in the crate manifest $1.
package_name() {
  awk '
    /^\[/ { in_package = ($0 == "[package]"); next }
    in_package && /^name[[:space:]]*=/ {
      sub(/^name[[:space:]]*=[[:space:]]*"/, ""); sub(/".*$/, ""); print; exit
    }
  ' "$1"
}

check_workspace_hooks() {
  local members block
  members="$(members_block)"
  if ! grep -qE '^[[:space:]]*"nanda/\*",?[[:space:]]*$' <<< "$members"; then
    problem 'Cargo.toml: "nanda/*" is missing from [workspace] members'
  fi
  block="$(nanda_dependency_block)"
  if [ -z "$block" ]; then
    problem "Cargo.toml: the Nandatown dependency block ('$marker ───') is missing from [workspace.dependencies]"
  fi
}

# Cargo's `nanda/*` glob loads every directory directly under nanda/ (hidden ones too) as a
# workspace member and skips plain files. So each directory must be a crate named nanda-* and
# declared in the Nandatown dependency block; a directory without a manifest breaks every cargo
# command in the workspace.
check_crates() {
  local block entry rel name
  block="$(nanda_dependency_block)"
  for entry in "$root"/nanda/* "$root"/nanda/.[!.]*; do
    [ -d "$entry" ] || continue
    rel="nanda/${entry##*/}"
    if [ ! -f "$entry/Cargo.toml" ]; then
      problem "$rel has no Cargo.toml; every directory directly under nanda/ is loaded as a crate"
      continue
    fi
    name="$(package_name "$entry/Cargo.toml")"
    case "$name" in
      nanda-*) ;;
      *) problem "$rel: package '$name' must be named nanda-*"; continue ;;
    esac
    if [ -n "$block" ] && ! grep -qE "^$name[[:space:]]*=.*path[[:space:]]*=[[:space:]]*\"$rel\"" <<< "$block"; then
      problem "Cargo.toml: $name ($rel) is not declared in the Nandatown dependency block"
    fi
  done
}

if [ ! -f "$manifest" ]; then
  problem "no Cargo.toml at $root"
  exit 1
fi

check_workspace_hooks
check_crates

if [ "$problems" -ne 0 ]; then
  printf 'nanda hook check: %d problem(s); see docs/NANDA_PORT.md, "Hooks in synced files"\n' "$problems" >&2
  exit 1
fi
printf 'nanda hook check: all hooks in place\n'
