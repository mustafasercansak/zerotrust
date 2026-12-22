#!/usr/bin/env bash
# Lets the backend container read the JWT signing key, and no other user.
#
# Compose mounts the file with its owner and permissions, and the backend runs as
# user 10001 (backend/Dockerfile). An access control list gives that one ID read
# access; the file keeps its owner, and no root rights are needed.
#
#   infra/scripts/grant-key-access.sh [key file]
#
# KEY_READER_ID and KEY_READER_GID are the user and group ID on this host that the
# user in the container has. They differ from 10001 when Docker maps IDs, see
# docs/configuration.md. The group is only used without setfacl.
set -euo pipefail

KEY_FILE="${1:-$(cd "$(dirname "$0")/../.." && pwd)/secrets/jwt_primary.pem}"
KEY_READER_ID="${KEY_READER_ID:-10001}"
KEY_READER_GID="${KEY_READER_GID:-$KEY_READER_ID}"

# "chmod 640" would also let the entries of an older access control list read the
# key again. GNU ls marks such a file with a plus sign; other versions may not.
# Only the exact permissions of a closed file without that sign count as "none"; a
# dot stands for an SELinux context.
has_no_acl() {
  local version listing
  version="$(ls --version 2>/dev/null)" && listing="$(ls -ldL "$KEY_FILE" 2>/dev/null)" || return 1
  case "$version" in *"GNU coreutils"*) ;; *) return 1 ;; esac
  case "$listing" in "-rw------- "* | "-rw-------. "*) return 0 ;; *) return 1 ;; esac
}

chmod 700 "$(dirname "$KEY_FILE")"
chmod 600 "$KEY_FILE"

if command -v setfacl >/dev/null 2>&1 && setfacl -b -m "u:$KEY_READER_ID:r" "$KEY_FILE" 2>/dev/null; then
  echo "The signing key is readable for you and for user ID $KEY_READER_ID (the backend)."
elif ! has_no_acl; then
  echo "WARNING: only you can read $KEY_FILE; the production backend will not start." >&2
  echo "The file has an access control list, or this system cannot tell." >&2
  echo "Install the package 'acl' and run this script again." >&2
elif chgrp "$KEY_READER_GID" "$KEY_FILE" 2>/dev/null; then
  chmod 640 "$KEY_FILE"
  echo "The signing key is readable for you and for group ID $KEY_READER_GID (the backend)."
else
  echo "WARNING: only you can read $KEY_FILE; the production backend will not start." >&2
  echo "Install the package 'acl' and run this script again, or run:" >&2
  echo "  sudo chgrp $KEY_READER_GID '$KEY_FILE' && sudo chmod 640 '$KEY_FILE'" >&2
fi
