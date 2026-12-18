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

# The Nandatown block of [workspace.dependencies]: from its marker to the first blank line.
nanda_dependency_block() {
  awk -v marker="$marker" '
    /^\[/ { in_deps = ($0 == "[workspace.dependencies]"); in_block = 0; next }
    in_deps && index($0, marker) == 1 { in_block = 1 }
    in_block && /^[[:space:]]*$/ { in_block = 0 }
    in_block { print }
  ' "$manifest"
}

# The lines of [workspace.dependencies] outside the Nandatown block: upstream's declarations.
upstream_dependencies() {
  awk -v marker="$marker" '
    /^\[/ { in_deps = ($0 == "[workspace.dependencies]"); in_block = 0; next }
    in_deps && index($0, marker) == 1 { in_block = 1 }
    in_block && /^[[:space:]]*$/ { in_block = 0 }
    in_deps && !in_block { print }
  ' "$manifest"
}

# A crate both blocks declare is a duplicate TOML key, which stops every cargo command. Upstream
# owns its line, so the fix is always to drop ours.
check_shared_dependencies() {
  local upstream key
  upstream="$(upstream_dependencies)"
  for key in $(nanda_dependency_block | sed -nE 's/^([A-Za-z0-9_-]+)[[:space:]]*=.*/\1/p'); do
    if grep -qE "^$key[[:space:]]*=" <<< "$upstream"; then
      problem "Cargo.toml: $key is declared by upstream too; delete it from the Nandatown block"
    fi
  done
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
  local block entry rel name crates=0
  block="$(nanda_dependency_block)"
  # dotglob: cargo's glob matches hidden names too (never `.` or `..`); nullglob: no literal `*`.
  shopt -s dotglob nullglob
  for entry in "$root"/nanda/*; do
    [ -d "$entry" ] || continue
    crates=$((crates + 1))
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
  shopt -u dotglob nullglob
  if [ "$crates" -eq 0 ]; then
    problem 'nanda/ has no crate directories; cargo reads an unmatched "nanda/*" as a literal member path'
  fi
}

if [ ! -f "$manifest" ]; then
  problem "no Cargo.toml at $root"
  exit 1
fi

require_hook() {
  local file="$1" pattern="$2" description="$3"
  if [ ! -f "$root/$file" ] || ! grep -qE "$pattern" "$root/$file"; then
    problem "$file: $description is missing"
  fi
}

check_native_evidence_hooks() {
  require_hook 'server/src/lib.rs' '^pub mod nanda;' 'NANDA server module'
  require_hook 'server/src/lib.rs' '^[[:space:]]*\.merge\(nanda::mount\(&state\)\)' 'NANDA server mount'
  require_hook 'server/src/agent_state/mod.rs' '^#\[path = "\.\./nanda/state_bridge\.rs"\]' 'native auth bridge'
  require_hook 'server/src/agent_state/mod.rs' '^pub\(crate\) mod nanda_bridge;' 'native auth bridge module'
  require_hook 'server/src/agent_state/repo.rs' '^#\[path = "\.\./nanda/state_repository\.rs"\]' 'native storage bridge'
  require_hook 'server/src/agent_state/repo.rs' '^pub\(super\) mod nanda;' 'native storage bridge module'
  require_hook 'nanda/task-evidence/Cargo.toml' '^name = "nanda-task-evidence"' 'native task evidence package'
  if [ -f "$root/server/Cargo.toml" ]; then
    local block key
    block="$(awk -v marker="$marker" '
      /^\[/ { in_deps = ($0 == "[dependencies]"); in_block = 0; next }
      in_deps && index($0, marker) == 1 { in_block = 1 }
      in_block && /^[[:space:]]*$/ { in_block = 0 }
      in_block { print }
    ' "$root/server/Cargo.toml")"
    for key in nanda-task-evidence nanda-evidence-signing nanda-locp nanda-delegation nanda-disclosure nanda-earned-scope; do
      if ! grep -qE "^$key[[:space:]]*=" <<< "$block"; then
        problem "server/Cargo.toml: $key is missing from the Nandatown production dependency block"
      fi
    done
  else
    problem 'server/Cargo.toml: native evidence dependencies are missing'
  fi
}

check_action_hooks() {
  require_hook 'server/src/mcp/handlers/gateway.rs' 'handle_bound_request' 'authenticated holder context dispatch'
  require_hook 'server/src/mcp/handlers/gateway.rs' 'token_digest: nanda_action_gate::digest' 'native bearer hash binding'
  require_hook 'mcp-gateway/src/protocol.rs' 'http: access.holder_http.cloned' 'holder context admission binding'
  require_hook 'mcp-gateway/src/permissions.rs' 'pub holder_http: Option' 'per-request holder context'
  require_hook 'server/src/state.rs' 'crate::nanda::actions::from_env' 'native action gate installation'
  require_hook 'mcp-gateway/src/state.rs' 'pub action_gate: Option<Arc<dyn nanda_action_gate::Gate>>' 'native action gate state'
  require_hook 'mcp-gateway/src/protocol.rs' 'gate.admit\(&call\).await' 'action claim before dispatch'
  require_hook 'mcp-gateway/src/protocol.rs' 'gate.retain\(permit,' 'action response retention'
  require_hook 'mcp-gateway/src/provider/generic.rs' 'pub async fn call_tool_once' 'protected single-send transport'
  require_hook 'mcp-gateway/src/provider/generic.rs' 'retry\(reqwest::retry::never\(\)\)' 'protected transport retry refusal'
  require_hook 'server/Cargo.toml' '^nanda-action-gate' 'action gate production dependency'
  require_hook 'mcp-gateway/Cargo.toml' '^nanda-action-gate' 'dispatcher action dependency'
}

check_earned_scope_hooks() {
  require_hook 'server/src/nanda/actions.rs' 'nanda_earned_scope::EarnedScopeGuard' 'earned scope guard installation'
  require_hook 'server/src/nanda/actions.rs' 'earned_scope::routes' 'earned scope owner routes'
  require_hook 'server/src/nanda/actions.rs' 'Registry::record_block' 'earned scope refusal recording'
  require_hook 'nanda/action-gate/src/state.rs' 'params\["nanda.earned-scope"\]' 'earned scope signed decision reference'
}

check_earned_scope_hooks
check_workspace_hooks
check_shared_dependencies
check_crates
check_native_evidence_hooks
check_action_hooks

if [ "$problems" -ne 0 ]; then
  printf 'nanda hook check: %d problem(s); see docs/NANDA_PORT.md, "Hooks in synced files"\n' "$problems" >&2
  exit 1
fi
printf 'nanda hook check: all hooks in place\n'
