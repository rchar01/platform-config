#!/usr/bin/env bash
set -euo pipefail

caller_environment="${PLATFORM_CONFIG_ENVIRONMENT:-}"
caller_inventory="${PLATFORM_CONFIG_INVENTORY:-}"
env_name="${PLATFORM_CONFIG_ENVIRONMENT:-homelab}"
env_file="${PLATFORM_CONFIG_ENV_FILE:-../platform-private/config/${env_name}.ansible.env}"

if [[ -f "$env_file" ]]; then
  # shellcheck source=/dev/null
  source "$env_file"
fi

if [[ $# -gt 0 ]]; then
  inventory="$1"
  shift
elif [[ -n $caller_inventory && -n $caller_environment && $caller_environment != "${PLATFORM_CONFIG_ENVIRONMENT:-}" ]]; then
  printf 'Inherited inventory belongs to another environment. Start a fresh shell.\n' >&2
  exit 1
else
  inventory="${caller_inventory:-${PLATFORM_CONFIG_INVENTORY:-../platform-private/config/inventories/${env_name}/hosts.yml}}"
fi

if [[ ! -f "$inventory" ]]; then
  printf 'Inventory not found: %s\n' "$inventory" >&2
  printf 'Create it in platform-private or pass an explicit inventory path.\n' >&2
  exit 1
fi

export PLATFORM_CONFIG_INVENTORY="$inventory"
ansible -i "$inventory" all -m ping "$@"
