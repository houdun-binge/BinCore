#!/usr/bin/env bash
set -Eeuo pipefail

usage() {
    cat <<'USAGE'
Usage: upgrade-bincored.sh --binary PATH --config PATH [options]

Safely replace a systemd-managed bincored binary after preflight validation.
The previous binary and optional systemd unit are retained for rollback.

Required:
  --binary PATH          Candidate bincored executable
  --config PATH          Existing server configuration file

Options:
  --destination PATH     Installed binary path (default /opt/bincore/bin/bincored)
  --unit PATH            New systemd unit to install atomically
  --service NAME         systemd service name (default bincored)
  --socket PATH          Control socket checked after restart
  --health-timeout SECS  Startup plus stability timeout (default 30)
  --backup-root PATH     Backup root directory (default /var/backups/bincore)
  -h, --help             Show this help
USAGE
}

fail() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

log() {
    printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*"
}

binary=""
config=""
destination="/opt/bincore/bin/bincored"
unit=""
service="bincored"
socket=""
health_timeout=30
backup_root="/var/backups/bincore"

while (($# > 0)); do
    case "$1" in
        --binary)
            (($# >= 2)) || fail "--binary requires a value"
            binary="$2"
            shift 2
            ;;
        --config)
            (($# >= 2)) || fail "--config requires a value"
            config="$2"
            shift 2
            ;;
        --destination)
            (($# >= 2)) || fail "--destination requires a value"
            destination="$2"
            shift 2
            ;;
        --unit)
            (($# >= 2)) || fail "--unit requires a value"
            unit="$2"
            shift 2
            ;;
        --service)
            (($# >= 2)) || fail "--service requires a value"
            service="$2"
            shift 2
            ;;
        --socket)
            (($# >= 2)) || fail "--socket requires a value"
            socket="$2"
            shift 2
            ;;
        --health-timeout)
            (($# >= 2)) || fail "--health-timeout requires a value"
            health_timeout="$2"
            shift 2
            ;;
        --backup-root)
            (($# >= 2)) || fail "--backup-root requires a value"
            backup_root="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            fail "unknown argument: $1"
            ;;
    esac
done

[[ -n "${binary}" ]] || fail "--binary is required"
[[ -n "${config}" ]] || fail "--config is required"
[[ "$(id -u)" -eq 0 ]] || fail "this script must run as root"
[[ "$(uname -s)" == "Linux" ]] || fail "this script requires Linux and systemd"
for command in install mv realpath runuser systemctl flock timeout; do
    command -v "${command}" >/dev/null 2>&1 || fail "required command is missing: ${command}"
done
[[ "${health_timeout}" =~ ^[1-9][0-9]*$ ]] || fail "--health-timeout must be a positive integer"
[[ "${service}" =~ ^[A-Za-z0-9_.@-]+$ ]] || fail "invalid systemd service name"

binary="$(realpath -- "${binary}")" || fail "cannot resolve candidate binary"
config="$(realpath -- "${config}")" || fail "cannot resolve configuration path"
destination="$(realpath -m -- "${destination}")" || fail "cannot resolve destination path"
backup_root="$(realpath -m -- "${backup_root}")" || fail "cannot resolve backup root"
[[ -f "${binary}" ]] || fail "candidate binary does not exist: ${binary}"
[[ -f "${config}" ]] || fail "configuration does not exist: ${config}"
[[ "${destination}" == /* ]] || fail "destination must be absolute"
[[ "${backup_root}" == /* ]] || fail "backup root must be absolute"
if [[ -n "${socket}" ]]; then
    [[ "${socket}" == /* ]] || fail "--socket must be an absolute path"
    socket="$(realpath -m -- "${socket}")"
fi

mkdir -p -- "${backup_root}"
chown root:root "${backup_root}"
chmod 0700 "${backup_root}"

exec 9>/run/lock/bincore-upgrade.lock
flock -n 9 || fail "another bincored upgrade is already running"

load_state="$(systemctl show -p LoadState --value -- "${service}")"
[[ "${load_state}" == "loaded" ]] || fail "systemd service is not loaded: ${service}"
active_state="$(systemctl show -p ActiveState --value -- "${service}")"
case "${active_state}" in
    active)
        was_active=1
        ;;
    inactive)
        was_active=0
        ;;
    *)
        fail "refusing to upgrade while ${service} is in state ${active_state}"
        ;;
esac

run_user="$(systemctl show -p User --value -- "${service}")"
run_user="${run_user:-root}"
id -- "${run_user}" >/dev/null 2>&1 || fail "service user does not exist: ${run_user}"

destination_dir="$(dirname -- "${destination}")"
destination_name="$(basename -- "${destination}")"
[[ -d "${destination_dir}" ]] || fail "destination directory does not exist: ${destination_dir}"
[[ -f "${destination}" ]] || fail "installed binary does not exist: ${destination}"

candidate_tmp="${destination_dir}/.${destination_name}.candidate.$$"
unit_tmp=""
unit_destination=""
backup=""
install_started=0
unit_changed=0
trap 'status=$?; trap - ERR; if (( install_started == 1 )); then rollback "${status}"; fi; rm -f -- "${candidate_tmp}" ${unit_tmp:+"${unit_tmp}"}; exit "${status}"' ERR

run_as_service_user() {
    if [[ "$(id -u -- "${run_user}")" -eq 0 ]]; then
        "$@"
    else
        runuser -u "${run_user}" -- "$@"
    fi
}

verify_health() {
    local deadline=$((SECONDS + health_timeout))
    local pid=""
    local ready=0
    while ((SECONDS < deadline)); do
        if [[ "$(systemctl is-active -- "${service}" 2>/dev/null || true)" == "active" ]]; then
            pid="$(systemctl show -p MainPID --value -- "${service}")"
            if [[ "${pid}" =~ ^[1-9][0-9]*$ ]]; then
                if [[ -z "${socket}" ]]; then
                    ready=1
                    break
                fi
                if timeout 3 "${destination}" control --socket "${socket}" status >/dev/null 2>&1; then
                    ready=1
                    break
                fi
            fi
        fi
        sleep 1
    done
    ((ready == 1)) || return 1
    sleep 3
    [[ "$(systemctl is-active -- "${service}" 2>/dev/null || true)" == "active" ]] || return 1
    [[ "$(systemctl show -p MainPID --value -- "${service}")" == "${pid}" ]] || return 1
    if [[ -n "${socket}" ]]; then
        timeout 3 "${destination}" control --socket "${socket}" status >/dev/null 2>&1 || return 1
    fi
}

rollback() {
    local status="$1"
    local rollback_failed=0
    trap - ERR
    log "upgrade failed with status ${status}; restoring previous installation from ${backup}"

    if ! install -o root -g root -m 0755 "${backup}/${destination_name}" \
        "${destination_dir}/.${destination_name}.rollback.$$" \
        || ! mv -f -- "${destination_dir}/.${destination_name}.rollback.$$" "${destination}"; then
        log "rollback could not restore the previous binary"
        rollback_failed=1
    fi
    if (( unit_changed == 1 )); then
        if ! install -o root -g root -m 0644 "${backup}/${service}.service" \
            "${unit_destination}.rollback.$$" \
            || ! mv -f -- "${unit_destination}.rollback.$$" "${unit_destination}" \
            || ! systemctl daemon-reload; then
            log "rollback could not restore the previous systemd unit"
            rollback_failed=1
        fi
    fi
    if (( was_active == 1 )); then
        if ! systemctl restart -- "${service}" || ! verify_health; then
            log "previous service did not return to a healthy state"
            rollback_failed=1
        fi
    fi
    if (( rollback_failed == 1 )); then
        log "rollback incomplete; backup retained at ${backup}"
    else
        log "rollback completed; previous installation is healthy"
    fi
    rm -f -- "${destination_dir}/.${destination_name}.rollback.$$"
    if [[ -n "${unit_destination}" ]]; then
        rm -f -- "${unit_destination}.rollback.$$"
    fi
}

log "copying candidate ${binary} into ${destination_dir} for unprivileged preflight"
install -o root -g root -m 0755 -- "${binary}" "${candidate_tmp}"
run_as_service_user "${candidate_tmp}" --version
run_as_service_user "${candidate_tmp}" --help >/dev/null
log "running complete configuration preflight as ${run_user}"
run_as_service_user "${candidate_tmp}" check --config "${config}"

if [[ -n "${unit}" ]]; then
    unit="$(realpath -- "${unit}")" || fail "cannot resolve systemd unit"
    [[ -f "${unit}" ]] || fail "systemd unit does not exist: ${unit}"
    unit_destination="$(systemctl show -p FragmentPath --value -- "${service}")"
    [[ -n "${unit_destination}" ]] || fail "cannot determine installed unit path for ${service}"
    unit_dir="$(dirname -- "${unit_destination}")"
    [[ "${unit_destination}" == /* && -d "${unit_dir}" ]] \
        || fail "invalid systemd unit destination: ${unit_destination}"
    unit_tmp="${unit_dir}/.$(basename -- "${unit_destination}").next.$$"
    install -o root -g root -m 0644 -- "${unit}" "${unit_tmp}"
    if command -v systemd-analyze >/dev/null 2>&1; then
        log "verifying replacement systemd unit"
        systemd-analyze verify "${unit}"
    fi
fi

timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
backup="$(mktemp -d "${backup_root}/${timestamp}.XXXXXX")"
chmod 0700 "${backup}"
install -o root -g root -m 0700 -- "${destination}" "${backup}/${destination_name}"
if [[ -n "${unit_destination}" ]]; then
    install -o root -g root -m 0600 -- "${unit_destination}" "${backup}/${service}.service"
fi
{
    printf 'service=%s\n' "${service}"
    printf 'active_state_before=%s\n' "${active_state}"
    printf 'run_user=%s\n' "${run_user}"
    printf 'binary_before=%s\n' "$(sha256sum -- "${destination}" | awk '{print $1}')"
    printf 'binary_candidate=%s\n' "$(sha256sum -- "${candidate_tmp}" | awk '{print $1}')"
    printf 'config=%s\n' "${config}"
    printf 'config_sha256=%s\n' "$(sha256sum -- "${config}" | awk '{print $1}')"
    printf 'rustc=%s\n' "$(/root/.cargo/bin/rustc --version 2>/dev/null || printf unavailable)"
} > "${backup}/metadata.txt"

install_started=1
log "atomically installing candidate binary"
mv -f -- "${candidate_tmp}" "${destination}"
if [[ -n "${unit_tmp}" ]]; then
    log "atomically installing replacement systemd unit"
    mv -f -- "${unit_tmp}" "${unit_destination}"
    unit_changed=1
    systemctl daemon-reload
fi

if (( was_active == 1 )); then
    log "restarting ${service}"
    systemctl restart -- "${service}"
    if ! verify_health; then
        log "new service failed health verification"
        rollback 1
        trap - ERR
        rm -f -- "${candidate_tmp}" ${unit_tmp:+"${unit_tmp}"}
        exit 1
    fi
    log "upgrade healthy; service=${service} pid=$(systemctl show -p MainPID --value -- "${service}")"
else
    log "new installation validated; ${service} remains inactive"
fi

trap - ERR
rm -f -- "${candidate_tmp}" ${unit_tmp:+"${unit_tmp}"}
log "upgrade completed; previous installation retained at ${backup}"
