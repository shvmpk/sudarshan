#!/bin/sh
set -eu

# Renders the Sudarshan Keycloak realm template strictly from environment
# variables without embedding or printing secrets.
#
# Required environment variables:
#   SUDARSHAN_REALM
#   SUDARSHAN_API_CLIENT_ID
#   SUDARSHAN_PUBLIC_CLIENT_ID
#   SUDARSHAN_PUBLIC_REDIRECT_URI
#   SUDARSHAN_PUBLIC_WEB_ORIGIN
#   SUDARSHAN_SERVICE_CLIENT_ID
#   SUDARSHAN_SERVICE_CLIENT_SECRET
#
# Optional:
#   SUDARSHAN_SSL_REQUIRED (default: external)
#   OUTPUT_FILE            (default: ./<SUDARSHAN_REALM>-realm.json)

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
TEMPLATE_FILE="${TEMPLATE_FILE:-$SCRIPT_DIR/realm-template.json}"
SUDARSHAN_SSL_REQUIRED="${SUDARSHAN_SSL_REQUIRED:-external}"
export SUDARSHAN_SSL_REQUIRED

for var in \
	SUDARSHAN_REALM \
	SUDARSHAN_API_CLIENT_ID \
	SUDARSHAN_PUBLIC_CLIENT_ID \
	SUDARSHAN_PUBLIC_REDIRECT_URI \
	SUDARSHAN_PUBLIC_WEB_ORIGIN \
	SUDARSHAN_SERVICE_CLIENT_ID \
	SUDARSHAN_SERVICE_CLIENT_SECRET; do
	eval "val=\${$var:-}"
	if [ -z "$val" ]; then
		echo "Missing required environment variable: $var" >&2
		exit 1
	fi
done

OUTPUT_FILE="${OUTPUT_FILE:-$SCRIPT_DIR/${SUDARSHAN_REALM}-realm.json}"

case "$SUDARSHAN_SSL_REQUIRED" in
	external|all|none) ;;
	*)
		echo "Invalid SUDARSHAN_SSL_REQUIRED; supported values: external, all, none" >&2
		exit 1
		;;
esac

umask 077
python3 - "$TEMPLATE_FILE" "$OUTPUT_FILE" <<'PY'
import json
import os
import sys

template_path, output_path = sys.argv[1], sys.argv[2]
with open(template_path, "r", encoding="utf-8") as handle:
    content = handle.read()

replacements = {
    "__SUDARSHAN_REALM__": os.environ["SUDARSHAN_REALM"],
    "__SUDARSHAN_SSL_REQUIRED__": os.environ["SUDARSHAN_SSL_REQUIRED"],
    "__SUDARSHAN_API_CLIENT_ID__": os.environ["SUDARSHAN_API_CLIENT_ID"],
    "__SUDARSHAN_PUBLIC_CLIENT_ID__": os.environ["SUDARSHAN_PUBLIC_CLIENT_ID"],
    "__SUDARSHAN_PUBLIC_REDIRECT_URI__": os.environ["SUDARSHAN_PUBLIC_REDIRECT_URI"],
    "__SUDARSHAN_PUBLIC_WEB_ORIGIN__": os.environ["SUDARSHAN_PUBLIC_WEB_ORIGIN"],
    "__SUDARSHAN_SERVICE_CLIENT_ID__": os.environ["SUDARSHAN_SERVICE_CLIENT_ID"],
    "__SUDARSHAN_SERVICE_CLIENT_SECRET__": os.environ["SUDARSHAN_SERVICE_CLIENT_SECRET"],
}

for token, value in replacements.items():
    escaped = json.dumps(value)[1:-1]
    content = content.replace(token, escaped)

# Ensure valid JSON and no unresolved placeholders.
json.loads(content)
if "__SUDARSHAN_" in content:
    raise SystemExit("Unresolved template placeholder detected")

with open(output_path, "w", encoding="utf-8") as handle:
    handle.write(content)
PY

echo "Rendered Keycloak realm configuration to $OUTPUT_FILE"
