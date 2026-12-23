#!/usr/bin/env bash
# Installs what the app needs to build and be tested on Ubuntu, for ci.yml.
#
#   scripts/linux-packages.sh <folder>
#
# <folder> keeps the downloaded packages between runs. With CACHED=true they were
# downloaded for this very machine image: they are all it needs, and nothing is
# downloaded. Otherwise apt takes those that are still current and downloads the
# rest, and <folder> then holds the new set.
#
# Change the packages here, and the number in the cache's key in ci.yml with them.
set -euo pipefail

folder=${1:?which folder keeps the packages}
packages=(libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf xvfb)
archives=/var/cache/apt/archives

install() {
  sudo apt-get install -y --no-install-recommends "$@"
}

if [ "${CACHED:-}" = true ]; then
  # Without the archive's lists: apt would rather download a package they name
  # than take the same one from the folder.
  install -o Dir::Etc::SourceList=/dev/null -o Dir::Etc::SourceParts=/dev/null "$folder"/*.deb
  # What the folder should have brought, in case the list above has changed.
  dpkg --status "${packages[@]}" > /dev/null
  exit
fi

mkdir -p "$folder"
sudo rm -f "$archives"/*.deb
find "$folder" -name '*.deb' -exec sudo cp -t "$archives" {} +
sudo apt-get update
# Drops what the archive no longer offers, so the new set doesn't keep growing.
sudo apt-get autoclean -y
install "${packages[@]}"
rm -f "$folder"/*.deb
cp "$archives"/*.deb "$folder"
