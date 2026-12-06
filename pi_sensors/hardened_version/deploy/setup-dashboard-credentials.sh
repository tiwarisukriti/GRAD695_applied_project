#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
APP_PATH="${SCRIPT_DIR}/../dashboard/app_debug_off.py"
CONFIG_DIR="${HOME}/.config/sensor-dashboard"
CREDENTIALS_FILE="${CONFIG_DIR}/credentials.sh"
BASHRC="${HOME}/.bashrc"

if [[ -n "${VIRTUAL_ENV:-}" && -x "${VIRTUAL_ENV}/bin/python3" ]]; then
    PYTHON="${VIRTUAL_ENV}/bin/python3"
elif [[ -x "${HOME}/sensor-env/bin/python3" ]]; then
    PYTHON="${HOME}/sensor-env/bin/python3"
elif command -v python3 >/dev/null 2>&1; then
    PYTHON="$(command -v python3)"
else
    printf 'Error: python3 was not found. Activate the existing sensor environment and retry.\n' >&2
    exit 1
fi

if [[ ! -f "${APP_PATH}" ]]; then
    printf 'Error: dashboard application not found at %s\n' "${APP_PATH}" >&2
    exit 1
fi

read -r -p "Dashboard username: " DASHBOARD_USERNAME
if [[ -z "${DASHBOARD_USERNAME}" || "${DASHBOARD_USERNAME}" == *:* ]]; then
    printf 'Error: username must be non-empty and must not contain a colon.\n' >&2
    exit 1
fi

umask 077
mkdir -p "${CONFIG_DIR}"
chmod 700 "${CONFIG_DIR}"
TEMP_FILE="$(mktemp "${CONFIG_DIR}/credentials.XXXXXX")"
trap 'rm -f -- "${TEMP_FILE}"' EXIT

DASHBOARD_PASSWORD_HASH="$("${PYTHON}" "${APP_PATH}" --generate-password-hash)"
if [[ -z "${DASHBOARD_PASSWORD_HASH}" ]]; then
    printf 'Error: password hash generation returned no hash.\n' >&2
    exit 1
fi

printf 'export DASHBOARD_USERNAME=%q\nexport DASHBOARD_PASSWORD_HASH=%q\n' \
    "${DASHBOARD_USERNAME}" "${DASHBOARD_PASSWORD_HASH}" > "${TEMP_FILE}"
chmod 600 "${TEMP_FILE}"
mv -- "${TEMP_FILE}" "${CREDENTIALS_FILE}"
trap - EXIT

SOURCE_LINE='source "$HOME/.config/sensor-dashboard/credentials.sh"'
touch "${BASHRC}"
if ! grep -Fqx -- "${SOURCE_LINE}" "${BASHRC}"; then
    printf '\n%s\n' "${SOURCE_LINE}" >> "${BASHRC}"
fi

printf 'Credentials saved securely. Bash will load them on future interactive SSH logins.\n'
printf 'Use "source ~/.bashrc" to load them in this session.\n'
