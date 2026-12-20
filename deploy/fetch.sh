#!/bin/sh
# Only this layer can fetch .deb files. The next layer installs offline.
set -eu
cd /locked
lock=$(dpkg --print-architecture).lock
install -d -o _apt -m 755 /packages
xargs -n 2 -P 6 sh -ec '
    file=/packages/$1.deb
    /usr/lib/apt/apt-helper -o Acquire::Retries=3 download-file \
        "http://deb.debian.org/$2" "$file" "SHA256:$1" ||
    /usr/lib/apt/apt-helper -o Acquire::Retries=3 download-file \
        "http://snapshot.debian.org/archive/${2%%/*}/20261220T030000Z/${2#*/}" "$file" "SHA256:$1"
' fetch < "$lock"
awk '{print $1 "  /packages/" $1 ".deb"}' "$lock" | sha256sum -c -
