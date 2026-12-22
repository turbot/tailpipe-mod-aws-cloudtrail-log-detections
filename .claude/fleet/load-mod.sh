#!/bin/sh
# Loads this mod as the PR test (.github/workflows/test-pr.yml) does: the newest Powerpipe
# release, checked against that release's checksums.txt, then `mod install` and a list of the
# mod's dashboards and benchmarks. A mod file that Powerpipe cannot parse, or a reference it
# cannot resolve, makes it exit non-zero.
#
# It never uses a `powerpipe` on PATH: a development build can load a mod that a release refuses.
# It does not catch two blocks with the same name: Powerpipe loads those without an error.
#
# Each release is downloaded once per machine into the temp folder. The mod is loaded from a
# copy of the working tree, so `mod install` writes nothing into the checkout.
set -eu

os=$(uname -s | tr '[:upper:]' '[:lower:]')
case $(uname -m) in
  x86_64 | amd64) arch=amd64 ;;
  arm64 | aarch64) arch=arm64 ;;
  *) echo "load-mod: no Powerpipe release for $(uname -m)" >&2; exit 1 ;;
esac
asset="powerpipe.$os.$arch.tar.gz"

# The newest release's tag, from where github.com/turbot/powerpipe/releases/latest redirects.
latest=$(curl -fsSL -o /dev/null -w '%{url_effective}' https://github.com/turbot/powerpipe/releases/latest)
tag=${latest##*/tag/}
case "$tag" in
  v[0-9]*) ;;
  *) echo "load-mod: could not read the newest Powerpipe release (got $latest)" >&2; exit 1 ;;
esac

cache="${TMPDIR:-/tmp}/powerpipe-release/$tag/$os.$arch"
bin="$cache/powerpipe"
if [ ! -x "$bin" ]; then
  mkdir -p "$cache"
  part=$(mktemp -d "$cache/part.XXXXXX")
  base="https://github.com/turbot/powerpipe/releases/download/$tag"
  curl -fsSL -o "$part/$asset" "$base/$asset"
  curl -fsSL -o "$part/checksums.txt" "$base/checksums.txt"
  want=$(awk -v f="$asset" '$2 == f { print $1 }' "$part/checksums.txt")
  got=$( (shasum -a 256 "$part/$asset" 2>/dev/null || sha256sum "$part/$asset") | cut -d' ' -f1)
  if [ -z "$want" ] || [ "$got" != "$want" ]; then
    echo "load-mod: $asset of $tag has sha256 $got; its checksums.txt says ${want:-nothing}" >&2
    rm -rf "$part"
    exit 1
  fi
  tar -xzf "$part/$asset" -C "$part"
  mv "$part/powerpipe" "$bin"
  rm -rf "$part"
fi

# A fresh install folder and a copy of the mod per run, so nothing from the machine's own
# Powerpipe is read and nothing is written into the checkout.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/home" "$work/mod"
tar -cf - --exclude=.git . | tar -xf - -C "$work/mod"
export POWERPIPE_INSTALL_DIR="$work/home" POWERPIPE_UPDATE_CHECK=false POWERPIPE_TELEMETRY=none

"$bin" --version
cd "$work/mod"
[ -s mod.pp ] || { echo "load-mod: no mod.pp" >&2; exit 1; }
"$bin" mod install --mod-location .
for kind in dashboard benchmark; do
  echo "== powerpipe $kind list"
  "$bin" "$kind" list --mod-location .
done
