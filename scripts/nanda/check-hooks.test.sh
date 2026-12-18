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
  mkdir -p "$dir/server/src/agent_state"
  cp "$repo/server/Cargo.toml" "$dir/server/Cargo.toml"
  cp "$repo/server/src/lib.rs" "$dir/server/src/lib.rs"
  cp "$repo/server/src/agent_state/mod.rs" "$dir/server/src/agent_state/mod.rs"
  cp "$repo/server/src/agent_state/repo.rs" "$dir/server/src/agent_state/repo.rs"
  cp "$repo/server/src/state.rs" "$dir/server/src/state.rs"
  mkdir -p "$dir/server/src/nanda"
  cp "$repo/server/src/nanda/actions.rs" "$dir/server/src/nanda/actions.rs"
  mkdir -p "$dir/server/src/mcp/handlers"
  cp "$repo/server/src/mcp/handlers/gateway.rs" "$dir/server/src/mcp/handlers/gateway.rs"
  mkdir -p "$dir/mcp-gateway/src/provider"
  cp "$repo/mcp-gateway/Cargo.toml" "$dir/mcp-gateway/Cargo.toml"
  cp "$repo/mcp-gateway/src/state.rs" "$dir/mcp-gateway/src/state.rs"
  cp "$repo/mcp-gateway/src/protocol.rs" "$dir/mcp-gateway/src/protocol.rs"
  cp "$repo/mcp-gateway/src/permissions.rs" "$dir/mcp-gateway/src/permissions.rs"
  cp "$repo/mcp-gateway/src/provider/generic.rs" "$dir/mcp-gateway/src/provider/generic.rs"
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

# Insert line $3 into file $1 just before the first line equal to $2.
insert_before() {
  awk -v anchor="$2" -v text="$3" '!done && $0 == anchor { print text; done = 1 } { print }' \
    "$1" > "$1.tmp" && mv "$1.tmp" "$1"
}

# Insert line $3 into file $1 just after the first line equal to $2.
insert_after() {
  awk -v anchor="$2" -v text="$3" '{ print } !done && $0 == anchor { print text; done = 1 }' \
    "$1" > "$1.tmp" && mv "$1.tmp" "$1"
}

# The root manifest as upstream has it: without the members hook or the Nandatown block.
upstream_view() {
  awk '
    /^\[/ { in_deps = ($0 == "[workspace.dependencies]") }
    in_deps && index($0, "# ─── Nandatown") == 1 { skipping = 1 }
    skipping { if ($0 ~ /^[[:space:]]*$/) skipping = 0; next }
    index($0, "# ─── Nandatown") || index($0, "\"nanda/*\"") { next }
    { print }
  ' "$1"
}

expect_pass "this repository" "$repo"

for entry in 'server/src/mcp/handlers/gateway.rs|token_digest: nanda_action_gate::digest|native bearer hash binding' 'mcp-gateway/src/protocol.rs|http: access.holder_http.cloned|holder context admission binding' 'mcp-gateway/src/permissions.rs|pub holder_http: Option|per-request holder context' 'server/src/state.rs|crate::nanda::actions::from_env|native action gate installation' 'mcp-gateway/src/protocol.rs|gate.admit(&call).await|action claim before dispatch' 'mcp-gateway/src/protocol.rs|gate.retain(permit,|action response retention' 'mcp-gateway/src/provider/generic.rs|retry(reqwest::retry::never())|protected transport retry refusal'; do
  file="${entry%%|*}"; rest="${entry#*|}"; line="${rest%%|*}"; reason="${rest#*|}"
  dir="$(fixture "action-${failures}-${reason// /-}")"
  drop_line "$dir/$file" "$line"
  expect_fail "$reason removed" "$dir" "$reason"
done


for entry in 'server/src/nanda/actions.rs|nanda_earned_scope::EarnedScopeGuard|earned scope guard installation' 'server/src/nanda/actions.rs|earned_scope::routes|earned scope owner routes' 'server/src/nanda/actions.rs|Registry::record_block|earned scope refusal recording' 'nanda/action-gate/src/state.rs|params["nanda.earned-scope"]|earned scope signed decision reference'; do
  file="${entry%%|*}"; rest="${entry#*|}"; line="${rest%%|*}"; reason="${rest#*|}"
  dir="$(fixture "earned-${reason// /-}")"
  drop_line "$dir/$file" "$line"
  expect_fail "$reason removed" "$dir" "$reason"
done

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

dir="$(fixture dotdot-dir-without-manifest)"
mkdir -p "$dir/nanda/..scratch"
expect_fail "directory named ..* under nanda/ without Cargo.toml" "$dir" 'nanda/..scratch has no Cargo.toml'

# With no directory to match, cargo reads "nanda/*" as a literal member path and fails.
dir="$(fixture no-crates)"
rm -rf "$dir/nanda"/*
expect_fail "nanda/ with no crate directories" "$dir" 'nanda/ has no crate directories'

dir="$(fixture crate-wrong-path)"
sed 's|nanda-records = { path = "nanda/records" }|nanda-records = { path = "nanda/elsewhere" }|' \
  "$dir/Cargo.toml" > "$dir/Cargo.toml.tmp" && mv "$dir/Cargo.toml.tmp" "$dir/Cargo.toml"
expect_fail "crate declared with the wrong path" "$dir" 'nanda-records'

# The block ends at its first blank line; a declaration further down belongs to upstream.
dir="$(fixture crate-outside-block)"
drop_line "$dir/Cargo.toml" 'nanda-records = { path = "nanda/records" }'
insert_before "$dir/Cargo.toml" '[profile.release]' 'nanda-records = { path = "nanda/records" }'
expect_fail "crate declared below the Nandatown block" "$dir" 'nanda-records'

dir="$(fixture marker-in-other-table)"
drop_line "$dir/Cargo.toml" '# ─── Nandatown ───'
printf '\n[workspace.metadata.stray]\n# ─── Nandatown ───\n' >> "$dir/Cargo.toml"
expect_fail "dependency block marker in another table" "$dir" 'Nandatown dependency block'

# An upstream sync that starts declaring a crate our block declares too makes the key a
# duplicate, which stops every cargo command; the check names it and says which one to drop.
dir="$(fixture upstream-declares-ours)"
insert_before "$dir/Cargo.toml" '[profile.release]' 'indexmap = "2.14"'
expect_fail "upstream now declares a crate the Nandatown block declares" "$dir" \
  'indexmap is declared by upstream too'

# The hooks sit at the head of their lists because upstream appends at the tail (and may
# insert under its own section comments). Neither kind of upstream edit may conflict.
dir="$work/merge"
mkdir -p "$dir"
cp "$repo/Cargo.toml" "$dir/ours"
upstream_view "$dir/ours" > "$dir/base"
cp "$dir/base" "$dir/theirs"
insert_after "$dir/theirs" '    # ─── OSS crates ─────────────────────────────────────────────────────────' '    "upstream-first",'
insert_before "$dir/theirs" ']' '    "upstream-last",'
insert_after "$dir/theirs" '# ─── Internal OSS crates ────────────────────────────────────────────────────' 'upstream-first = { path = "upstream-first" }'
insert_before "$dir/theirs" '[profile.release]' '# ─── Upstream block ───'
insert_before "$dir/theirs" '[profile.release]' 'upstream-last = "1"'
insert_before "$dir/theirs" '[profile.release]' ''
if git merge-file -q -p "$dir/ours" "$dir/base" "$dir/theirs" > "$dir/merged"; then
  if grep -qF '"upstream-last",' "$dir/merged" && grep -qF 'upstream-first = ' "$dir/merged"; then
    tree="$(fixture merged-tree)"
    cp "$dir/merged" "$tree/Cargo.toml"
    expect_pass "upstream edits at both ends merge cleanly and keep the hooks" "$tree"
  else
    printf 'FAIL  merge simulation: upstream edits missing from the merge\n'
    failures=$((failures + 1))
  fi
else
  printf 'FAIL  merge simulation: upstream edits at the head or tail conflict with the hooks\n'
  failures=$((failures + 1))
fi

dir="$(fixture native-mount-dropped)"
drop_line "$dir/server/src/lib.rs" '.merge(nanda::mount(&state))'
expect_fail "native server mount dropped" "$dir" 'NANDA server mount'

dir="$(fixture native-module-dropped)"
drop_line "$dir/server/src/lib.rs" 'pub mod nanda;'
expect_fail "native server module dropped" "$dir" 'NANDA server module'

dir="$(fixture native-auth-bridge-dropped)"
drop_line "$dir/server/src/agent_state/mod.rs" 'state_bridge.rs'
expect_fail "native authentication bridge dropped" "$dir" 'native auth bridge'

dir="$(fixture native-storage-bridge-dropped)"
drop_line "$dir/server/src/agent_state/repo.rs" 'state_repository.rs'
expect_fail "native storage bridge dropped" "$dir" 'native storage bridge'

dir="$(fixture native-production-dependency-dropped)"
drop_line "$dir/server/Cargo.toml" 'nanda-task-evidence ='
expect_fail "native production dependency dropped" "$dir" 'nanda-task-evidence is missing'

if [ "$failures" -ne 0 ]; then
  printf '\n%d check-hooks self-test(s) failed\n' "$failures"
  exit 1
fi
printf '\nall check-hooks self-tests passed\n'
