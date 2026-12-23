#!/usr/bin/env bash
set -euo pipefail

caller_environment="${PLATFORM_CONFIG_ENVIRONMENT:-}"
caller_inventory="${PLATFORM_CONFIG_INVENTORY:-}"
env_file="${PLATFORM_CONFIG_ENV_FILE:-../platform-private/config/homelab.ansible.env}"

if [[ -f "$env_file" ]]; then
  # shellcheck source=/dev/null
  source "$env_file"
fi

if [[ ${PLATFORM_CONFIG_ENVIRONMENT:-homelab} != homelab ]]; then
  printf 'Expected the homelab environment. Check PLATFORM_CONFIG_ENV_FILE.\n' >&2
  exit 1
fi

if [[ "${1:-}" == "-i" || "${1:-}" == "--inventory" ]]; then
  if [[ -z "${2:-}" ]]; then
    printf 'Missing inventory path after %s\n' "$1" >&2
    exit 1
  fi
  inventory="$2"
  shift 2
elif [[ -n $caller_inventory && ${caller_environment:-homelab} != homelab ]]; then
  printf 'Inherited inventory belongs to another environment. Start a fresh shell.\n' >&2
  exit 1
else
  inventory="${caller_inventory:-${PLATFORM_CONFIG_INVENTORY:-../platform-private/config/inventories/homelab/hosts.yml}}"
fi

if [[ ! -f "$inventory" ]]; then
  printf 'Inventory not found: %s\n' "$inventory" >&2
  printf 'Create it in platform-private or set PLATFORM_CONFIG_INVENTORY.\n' >&2
  exit 1
fi

export PLATFORM_CONFIG_INVENTORY="$inventory"
ansible-playbook -i "$inventory" playbooks/site.yml "$@"
