# The caller owns an isolated checkout; these checks reject observed source
# drift, not an adversarial concurrent mutator. Do not refresh index stat
# metadata during a check: build.rs watches .git/index.
release_source_guard() {
    local root=$1 expected=${2:-} before after dirty
    before=$(git -C "$root" rev-parse --verify 'HEAD^{commit}') || return
    dirty=$(git --no-optional-locks -C "$root" status --porcelain --untracked-files=normal) || return
    after=$(git -C "$root" rev-parse --verify 'HEAD^{commit}') || return
    if [[ -n "$dirty" ]]; then
        printf '%s\n' 'preview release requires a clean source checkout' >&2
        return 1
    fi
    if [[ "$after" != "$before" || ( -n "$expected" && "$after" != "$expected" ) ]]; then
        printf '%s\n' 'preview release source commit changed' >&2
        return 1
    fi
    printf '%s\n' "$after"
}
