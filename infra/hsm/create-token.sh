#!/usr/bin/env bash
# Creates a SoftHSM2 token: the development stand-in for an HSM (ADR-0013).
#
# On real hardware this is done with the vendor's tool (e.g. lunash for Thales Luna, yubihsm-shell for YubiHSM);
# here softhsm2-util plays that role. Each token gets its own directory and configuration file, as each HSM would be
# a separate device.
#
# Usage:   infra/hsm/create-token.sh <token-label> <directory>
# Example: infra/hsm/create-token.sh civicmesh-issuing ~/.civicmesh/hsm/issuing
#
# softhsm2-util prompts for the PINs: they are never passed on the command line, where other users could see them
# (ps) and the shell would save them in its history.
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <token-label> <directory>" >&2
  exit 2
fi
label="$1"
directory="$(realpath -m "$2")"

if ! command -v softhsm2-util >/dev/null; then
  echo "softhsm2-util not found. Install SoftHSM2: 'sudo pacman -S softhsm' (Arch) or 'sudo apt install softhsm2' (Debian/Ubuntu)." >&2
  exit 1
fi
if [[ ! "${label}" =~ ^[a-z][a-z0-9-]{0,31}$ ]]; then
  echo "Token label must be lowercase letters, digits and hyphens, at most 32 characters." >&2
  exit 1
fi

# Key material must never live inside a git working tree (rule 6): check the directory and every parent.
current="${directory}"
while true; do
  if [[ -e "${current}/.git" ]]; then
    echo "Refusing to create a token inside the git working tree at ${current}." >&2
    exit 1
  fi
  [[ "${current}" == "/" ]] && break
  current="$(dirname "${current}")"
done

config="${directory}/softhsm2.conf"
if [[ -e "${config}" ]]; then
  echo "${config} already exists; refusing to overwrite an existing token." >&2
  exit 1
fi

umask 077
# If anything below fails, remove what this script created, so it can simply be run again.
created_directory=false
[[ -d "${directory}" ]] || created_directory=true
cleanup_on_failure() {
  if [[ "${created_directory}" == true ]]; then
    rm -rf "${directory}"
  else
    rm -f "${config}"
    rmdir "${directory}/tokens" 2>/dev/null || true
  fi
  echo "Token creation failed; nothing was left behind." >&2
}
trap cleanup_on_failure ERR

mkdir -p "${directory}/tokens"
cat > "${config}" <<CONF
# SoftHSM2 configuration for token '${label}'. Select it with: export SOFTHSM2_CONF=${config}
directories.tokendir = ${directory}/tokens
objectstore.backend = file
log.level = ERROR
slots.removable = false
CONF

echo "Initializing token '${label}'. You will be asked for:"
echo "  - the SO PIN (security officer: administers the token, can reset the user PIN)"
echo "  - the user PIN (needed to use the keys; this is what CivicMesh asks for)"
output="$(SOFTHSM2_CONF="${config}" softhsm2-util --init-token --free --label "${label}")"
echo "${output}"
slot="$(grep -oE 'reassigned to slot [0-9]+' <<<"${output}" | grep -oE '[0-9]+$')"
trap - ERR

cat <<DONE

Token '${label}' created.

  SOFTHSM2_CONF=${config}
  Slot:         ${slot}

Use these values in .env (see .env.example). Back up ${directory}/tokens as carefully as the key itself.
DONE
