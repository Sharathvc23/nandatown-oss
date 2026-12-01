#!/usr/bin/env bash
# Self-test for check-hooks.sh: it must pass on this repository and fail, with a reason, on
# copies where an upstream sync dropped or moved a hook. Runs on bash 3.2 (macOS) and CI.
set -u

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
check="$here/check-hooks.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

failures=0

# A copy of the parts of the repository the checker reads, as fixture $1.
fixture() {
  local dir="$work/$1"
  mkdir -p "$dir/nanda"
  cp "$repo/Cargo.toml" "$dir/Cargo.toml"
  cp -R "$repo/nanda/." "$dir/nanda/"
  printf '%s\n' "$dir"
}

expect_pass() {
  local name="$1" root="$2" out
  if out="$("$check" "$root" 2>&1)"; then
    printf 'ok    %s\n' "$name"
  else
    printf 'FAIL  %s: expected pass, got:\n%s\n' "$name" "$out"
    failures=$((failures + 1))
  fi
}

# Fails, and names the reason ($3) in its output.
expect_fail() {
  local name="$1" root="$2" reason="$3" out
  if out="$("$check" "$root" 2>&1)"; then
    printf 'FAIL  %s: expected failure, got pass\n' "$name"
    failures=$((failures + 1))
  elif ! printf '%s' "$out" | grep -qF "$reason"; then
    printf 'FAIL  %s: expected "%s" in:\n%s\n' "$name" "$reason" "$out"
    failures=$((failures + 1))
  else
    printf 'ok    %s\n' "$name"
  fi
}

# Remove every line containing the fixed string $2 from file $1.
drop_line() {
  grep -vF "$2" "$1" > "$1.tmp" && mv "$1.tmp" "$1"
}

expect_pass "this repository" "$repo"

dir="$(fixture members-dropped)"
drop_line "$dir/Cargo.toml" '"nanda/*",'
expect_fail "members hook dropped" "$dir" '[workspace] members'

dir="$(fixture members-moved)"
drop_line "$dir/Cargo.toml" '"nanda/*",'
printf '\n[workspace.metadata.stray]\nlist = [\n    "nanda/*",\n]\n' >> "$dir/Cargo.toml"
expect_fail "members hook outside [workspace] members" "$dir" '[workspace] members'

dir="$(fixture deps-dropped)"
drop_line "$dir/Cargo.toml" '# ─── Nandatown'
expect_fail "dependency block marker dropped" "$dir" 'Nandatown dependency block'

dir="$(fixture crate-undeclared)"
drop_line "$dir/Cargo.toml" 'nanda-records = { path = "nanda/records" }'
expect_fail "crate missing from the dependency block" "$dir" 'nanda-records'

dir="$(fixture crate-misnamed)"
mkdir -p "$dir/nanda/stray/src"
printf '[package]\nname = "nasiko-stray"\n' > "$dir/nanda/stray/Cargo.toml"
expect_fail "crate under nanda/ without the nanda- prefix" "$dir" 'nasiko-stray'

# Cargo's `nanda/*` glob skips plain files, so a README or a Finder .DS_Store is harmless.
dir="$(fixture files-in-nanda)"
printf 'notes\n' > "$dir/nanda/README.md"
: > "$dir/nanda/.DS_Store"
expect_pass "plain files under nanda/ (cargo skips them)" "$dir"

# A directory without a manifest stops every cargo command in the workspace.
dir="$(fixture dir-without-manifest)"
mkdir -p "$dir/nanda/notes"
expect_fail "directory under nanda/ without Cargo.toml" "$dir" 'nanda/notes has no Cargo.toml'

dir="$(fixture hidden-dir-without-manifest)"
mkdir -p "$dir/nanda/.scratch"
expect_fail "hidden directory under nanda/ without Cargo.toml" "$dir" 'nanda/.scratch has no Cargo.toml'

if [ "$failures" -ne 0 ]; then
  printf '\n%d check-hooks self-test(s) failed\n' "$failures"
  exit 1
fi
printf '\nall check-hooks self-tests passed\n'
