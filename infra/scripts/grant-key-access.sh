#!/usr/bin/env bash
# Lets the backend container read the JWT signing key, and no other user.
#
# Compose mounts the file with its owner and mode, and the backend runs as user
# 10001 (backend/Dockerfile). An access control list gives that one ID read access;
# the file keeps its owner, and no root rights are needed.
#
#   infra/scripts/grant-key-access.sh [key file]
#
# KEY_READER_ID is the ID on this host that the user in the container has. It
# differs from 10001 when Docker maps user IDs, see docs/configuration.md.
set -euo pipefail

KEY_FILE="${1:-$(cd "$(dirname "$0")/../.." && pwd)/secrets/jwt_primary.pem}"
KEY_READER_ID="${KEY_READER_ID:-10001}"

chmod 700 "$(dirname "$KEY_FILE")"
chmod 600 "$KEY_FILE"

if command -v setfacl >/dev/null 2>&1 && setfacl -b -m "u:$KEY_READER_ID:r" "$KEY_FILE" 2>/dev/null; then
  echo "The signing key is readable for you and for user ID $KEY_READER_ID (the backend)."
elif chgrp "$KEY_READER_ID" "$KEY_FILE" 2>/dev/null; then
  chmod 640 "$KEY_FILE"
  echo "The signing key is readable for you and for group ID $KEY_READER_ID (the backend)."
else
  echo "WARNING: only you can read $KEY_FILE; the production backend will not start." >&2
  echo "Install the package 'acl' and run this script again, or run:" >&2
  echo "  sudo chgrp $KEY_READER_ID '$KEY_FILE' && sudo chmod 640 '$KEY_FILE'" >&2
fi
