#!/usr/bin/env bash
# Tests for cloud-init generation — guest authentication settings
# Run: bash tests/test_cloud_init.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

# Test framework
TESTS_RUN=0
TESTS_PASSED=0
TESTS_FAILED=0

pass() { TESTS_PASSED=$((TESTS_PASSED + 1)); TESTS_RUN=$((TESTS_RUN + 1)); echo "  ✓ $1"; }
fail() { TESTS_FAILED=$((TESTS_FAILED + 1)); TESTS_RUN=$((TESTS_RUN + 1)); echo "  ✗ $1: $2"; }

run_test() { "$@"; }

# ─── Setup ────────────────────────────────────────────────────────────────────

if ! command -v ssh-keygen &>/dev/null; then
    echo "=== cloud-init generation tests ==="
    echo "  SKIP: ssh-keygen not installed (needed to generate the guest keypair)"
    exit 0
fi

TEST_DIR=$(mktemp -d)
trap 'rm -rf "$TEST_DIR"' EXIT

# Source config.sh at top level so declare -A creates global associative arrays
source "$PROJECT_DIR/lib/config.sh"
source "$PROJECT_DIR/lib/cloud-init.sh"

# Render user-data for a flavor into a throwaway CLAUDE_VM_DIR and echo it.
# generate_cloud_init_userdata creates the guest keypair on first call, so each
# flavor gets its own directory rather than sharing one.
_render_userdata() {
    local flavor="$1"
    local out
    export CLAUDE_VM_DIR="$TEST_DIR/$flavor"
    export CLAUDE_VM_CONFIG="$CLAUDE_VM_DIR/config"
    mkdir -p "$CLAUDE_VM_DIR"
    load_config
    FLAVOR="$flavor"
    out="$CLAUDE_VM_DIR/cloud-init"
    mkdir -p "$out"
    generate_cloud_init_userdata "$out"
    cat "$out/user-data"
}

# ─── Tests ────────────────────────────────────────────────────────────────────

# `lock_passwd: true` is what actually disables the account password. Matching
# on `^ *passwd:` rather than a bare `passwd` keeps `lock_passwd:` from
# satisfying the assertion by accident.
test_no_password_hash() {
    local userdata
    userdata="$(_render_userdata debian)"

    if grep -qE '^[[:space:]]*passwd:' <<< "$userdata"; then
        fail "no password hash" "user-data still sets a passwd: hash"
    else
        pass "user-data sets no password hash"
    fi
}

test_account_password_locked() {
    local userdata
    userdata="$(_render_userdata debian)"

    if grep -qE '^[[:space:]]*lock_passwd:[[:space:]]*true' <<< "$userdata"; then
        pass "account password is locked"
    else
        fail "locked password" "lock_passwd: true not found in user-data"
    fi
}

test_sshd_rejects_password_auth() {
    local userdata
    userdata="$(_render_userdata debian)"

    if grep -qE '^[[:space:]]*PasswordAuthentication[[:space:]]+no' <<< "$userdata"; then
        pass "sshd config disables password authentication"
    else
        fail "sshd password auth" "PasswordAuthentication no not found in user-data"
    fi
}

# Key auth is the only way in once the password is gone — a regression here
# would lock every guest out rather than merely loosen it.
test_authorized_key_still_installed() {
    local userdata
    userdata="$(_render_userdata debian)"

    local ok=true
    if ! grep -qE '^[[:space:]]*ssh_authorized_keys:' <<< "$userdata"; then
        fail "authorized keys" "ssh_authorized_keys: block missing"; ok=false
    fi
    if ! grep -q 'ssh-ed25519 ' <<< "$userdata"; then
        fail "authorized keys" "no ed25519 public key in user-data"; ok=false
    fi
    if ! grep -qE '^[[:space:]]*PubkeyAuthentication[[:space:]]+yes' <<< "$userdata"; then
        fail "authorized keys" "PubkeyAuthentication yes not found"; ok=false
    fi
    if $ok; then
        pass "guest keypair is still the way in"
    fi
}

# user-data is flavor-dispatched, so the auth settings are asserted for every
# flavor rather than trusting that debian speaks for all of them.
test_all_flavors_passwordless() {
    local flavor userdata
    local ok=true

    while IFS= read -r flavor; do
        [[ -z "$flavor" ]] && continue
        userdata="$(_render_userdata "$flavor")"

        if grep -qE '^[[:space:]]*passwd:' <<< "$userdata"; then
            fail "flavor $flavor" "user-data sets a passwd: hash"; ok=false
        fi
        if ! grep -qE '^[[:space:]]*PasswordAuthentication[[:space:]]+no' <<< "$userdata"; then
            fail "flavor $flavor" "PasswordAuthentication no not found"; ok=false
        fi
    done < <(valid_flavors)

    if $ok; then
        pass "all flavors render passwordless auth"
    fi
}

# ─── Run ──────────────────────────────────────────────────────────────────────

echo "=== cloud-init generation tests ==="
echo ""

echo "--- guest authentication ---"
run_test test_no_password_hash
run_test test_account_password_locked
run_test test_sshd_rejects_password_auth
run_test test_authorized_key_still_installed
run_test test_all_flavors_passwordless

echo ""
echo "Results: ${TESTS_PASSED} passed, ${TESTS_FAILED} failed, ${TESTS_RUN} total"

if (( TESTS_FAILED > 0 )); then
    exit 1
fi
echo "All tests passed."
