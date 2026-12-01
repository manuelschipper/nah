#!/bin/sh
# Runs a command with a directory of the caller's own bind-mounted over a
# runtime's managed directory, inside new user and mount namespaces, as an
# unprivileged agent could: `unshare -Urm` makes the caller root of a user
# namespace that owns a new mount namespace, which may bind-mount; a nested
# user namespace then maps the caller's own uid back, so the runtime runs as
# the account it started as (Claude Code refuses to bypass permissions as
# root).
#
#   userns-bind-mount.sh MANAGED_DIRECTORY REPLACEMENT command...
set -eu
managed=$1 replacement=$2
shift 2
uid=$(id -u) gid=$(id -g)
exec unshare -Urm sh -ec '
  mount --bind "$1" "$2"
  uid=$3 gid=$4
  shift 4
  exec unshare -U --map-user="$uid" --map-group="$gid" "$@"
' sh "$replacement" "$managed" "$uid" "$gid" "$@"
