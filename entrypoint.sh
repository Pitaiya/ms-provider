#!/bin/sh
# Starts the service with the secrets of the vault. Without a machine identity
# (local runs) it starts with the variables it was given.
set -eu

if [ -z "${INFISICAL_UNIVERSAL_AUTH_CLIENT_ID:-}" ]; then
	exec "$@"
fi

: "${INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET:?is required with the client id}"
: "${INFISICAL_PROJECT_ID:?is required: the Infisical project of this service}"
: "${INFISICAL_ENV:?is required: qa or prod}"

# The CLI reads the identity from the environment, so no secret goes on a command line.
INFISICAL_TOKEN=$(infisical login --method=universal-auth --plain --silent)
export INFISICAL_TOKEN
unset INFISICAL_UNIVERSAL_AUTH_CLIENT_ID INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET

# The service gets the secrets, not the token that reads them.
exec infisical run --projectId="$INFISICAL_PROJECT_ID" --env="$INFISICAL_ENV" -- env -u INFISICAL_TOKEN "$@"
