#!/bin/sh
# Installs the latest Driftkey release for this computer (macOS or Linux):
#
#   curl -fsSL https://raw.githubusercontent.com/BenedettoLabs/driftkey/main/install.sh | sh
#
# It downloads from the project's GitHub releases, checks the SHA-256 against
# the release's checksums.txt and puts one file, driftkey, in ~/.local/bin.
# It never uses sudo. Set DRIFTKEY_BIN to use another folder and
# DRIFTKEY_VERSION (such as v0.3.0) for another version.
set -eu

main() {
  repo=https://github.com/BenedettoLabs/driftkey
  bin=${DRIFTKEY_BIN:-$HOME/.local/bin}
  fail() { echo "driftkey install: $1" >&2; exit 1; }

  case $(uname -s) in
    Darwin) os=darwin ;;
    Linux) os=linux ;;
    *) fail "only macOS and Linux are supported" ;;
  esac
  case $(uname -m) in
    x86_64|amd64) arch=amd64 ;;
    arm64|aarch64) arch=arm64 ;;
    *) fail "no download for the processor $(uname -m)" ;;
  esac
  command -v curl >/dev/null 2>&1 || fail "curl is needed"
  if command -v sha256sum >/dev/null 2>&1; then sum="sha256sum"
  elif command -v shasum >/dev/null 2>&1; then sum="shasum -a 256"
  else fail "sha256sum or shasum is needed to check the download"; fi
  get() { curl -fsSL --proto '=https' --proto-redir '=https' "$@"; }

  version=${DRIFTKEY_VERSION:-}
  if [ -z "$version" ]; then
    # GitHub sends "latest" on to the page of the newest release.
    latest=$(get -o /dev/null -w '%{url_effective}' "$repo/releases/latest") || fail "cannot reach GitHub"
    version=${latest##*/}
  fi
  case $version in
    v[0-9]*) ;;
    *) fail "cannot tell the version ($version)" ;;
  esac
  case $version in *[!A-Za-z0-9.-]*) fail "that is not a version" ;; esac

  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 1' HUP INT TERM
  name=driftkey_${version}_${os}_${arch}
  echo "Downloading Driftkey $version for $os/$arch ..."
  get -o "$tmp/$name.tar.gz" "$repo/releases/download/$version/$name.tar.gz" || fail "the download of $name.tar.gz failed"
  get -o "$tmp/checksums.txt" "$repo/releases/download/$version/checksums.txt" || fail "the download of checksums.txt failed"
  want=$(awk -v f="$name.tar.gz" '$2 == f || $2 == "*" f { print $1; exit }' "$tmp/checksums.txt")
  got=$($sum "$tmp/$name.tar.gz" | awk '{ print $1 }')
  if [ -z "$want" ] || [ "$want" != "$got" ]; then fail "the checksum does not match; nothing was installed"; fi

  tar -xzf "$tmp/$name.tar.gz" -C "$tmp" "$name/driftkey"
  mkdir -p "$bin"
  # A new file, then a rename: a running Driftkey keeps the old one.
  cp "$tmp/$name/driftkey" "$bin/.driftkey.new"
  chmod 755 "$bin/.driftkey.new"
  mv -f "$bin/.driftkey.new" "$bin/driftkey"
  echo "Installed $("$bin/driftkey" version) as $bin/driftkey"
  case ":$PATH:" in
    *":$bin:"*) run=driftkey ;;
    *) run=$bin/driftkey
       echo "That folder is not on your PATH. To use the short name, add this to your shell's startup file:"
       echo "  export PATH=\"$bin:\$PATH\"" ;;
  esac
  echo
  if "$bin/driftkey" help demo 2>/dev/null | grep -q 'recorded test\|test servers'; then
    echo "See it find a recorded break-in, no server needed:  $run demo"
  fi
  echo "Open the dashboard and scan your own:               $run ui"
}

# In a function, so that a download cut short runs nothing.
main
