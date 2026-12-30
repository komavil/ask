#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Construit les livrables de ASK dans dist/ : d'abord l'interface web (scripts/build-ui.sh → ui/,
# embarquée par crates/ask-server/build.rs), puis les deux exécutables qui l'embarquent :
#   dist/ask_<version>_<amd64|arm64>.deb  (architecture de la machine, glibc ; version Debian « 0.0.1~alpha »)
#   dist/ask-<version>-windows-x64.exe    (x86_64, MSVC, compilé sous Linux avec cargo-xwin)
#   dist/SHA256SUMS
# Prérequis : Rust stable + cibles wasm32-unknown-unknown et x86_64-pc-windows-msvc, wasm-bindgen-cli
# (version fixée dans crates/ask-ui/Cargo.toml), cargo-xwin, clang-cl / lld-link
# (LLVM) dans le PATH. ASK_BUILD_ENV=<fichier> : script sourcé avant le build pour régler
# le PATH des outils. Les builds s'enchaînent (jamais en parallèle : RAM).
# Usage : scripts/build.sh [linux|tout]   (défaut : tout ; linux = paquet .deb seul, utilisé par GitHub Actions)
set -euo pipefail
QUOI="${1:-tout}"
case "$QUOI" in linux|tout) ;; *) echo "usage : $0 [linux|tout]" >&2; exit 2 ;; esac
cd "$(dirname "$0")/.."
if [ -n "${ASK_BUILD_ENV:-}" ]; then
  # shellcheck disable=SC1090
  . "$ASK_BUILD_ENV"
fi
VERSION="$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n1)"
[ -n "$VERSION" ] || { echo "version introuvable dans Cargo.toml" >&2; exit 1; }
DEBARCH="$(dpkg --print-architecture)"
mkdir -p dist
# Chemins de compilation neutralisés dans les livrables (messages de panique).
R=$PWD
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--remap-path-prefix=$R=/build/ask --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=/rustup --remap-path-prefix=$HOME=/build"
rm -f "dist/ask_${VERSION}_${DEBARCH}.deb" "dist/ask-$VERSION-windows-x64.exe" dist/SHA256SUMS

echo "== Interface web (WebAssembly) =="
bash scripts/build-ui.sh
[ -f ui/index.html ] || { echo "ui/index.html absent après build-ui.sh" >&2; exit 1; }

echo "== Linux $DEBARCH =="
cargo build --release --locked -p ask-server
# « ~ » trie la pré-version avant la version finale (0.0.1~alpha < 0.0.1)
D=target/deb
rm -rf "$D"
install -Dm755 target/release/ask "$D/usr/bin/ask"
install -Dm644 packaging/ask.desktop "$D/usr/share/applications/ask.desktop"
install -Dm644 docs/logo/ask-icone.svg "$D/usr/share/icons/hicolor/scalable/apps/ask.svg"
for t in 16 32 48 64 128 256 512; do
  install -Dm644 "docs/logo/png/ask-$t.png" "$D/usr/share/icons/hicolor/${t}x${t}/apps/ask.png"
done
install -Dm644 README.md "$D/usr/share/doc/ask/README.md"
install -Dm644 LICENSE "$D/usr/share/doc/ask/LICENSE"
cat > "$D/usr/share/doc/ask/copyright" <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: ask
Source: https://github.com/komavil/ask

Files: *
Copyright: 2026 Gregory Roche and Claude Code
License: AGPL-3.0-or-later
 Full text: /usr/share/doc/ask/LICENSE
 or https://www.gnu.org/licenses/agpl-3.0.html
EOF
mkdir -p "$D/DEBIAN"
cat > "$D/DEBIAN/control" <<EOF
Package: ask
Version: ${VERSION/-/\~}
Architecture: $DEBARCH
Maintainer: Gregory Roche <114733630+gregoryrochevirt@users.noreply.github.com>
Homepage: https://github.com/komavil/ask
Section: net
Priority: optional
Depends: libc6 (>= 2.34)
Recommends: iproute2, xdg-utils
Description: network and Active Directory toolbox with a local web interface
 Ping, traceroute, port tests, SNMP switch lookups, LLDP/CDP discovery, network
 map, loop and rogue DHCP detection, Active Directory replication diagnosis,
 scheduled checks. One executable, web interface on 127.0.0.1:8137, in French
 or English.
EOF
chmod -R u+rwX,go+rX,go-w "$D"
dpkg-deb --root-owner-group --build "$D" "dist/ask_${VERSION}_${DEBARCH}.deb"

if [ "$QUOI" = linux ]; then ls -l dist/; exit 0; fi

echo "== Windows x64 (cargo-xwin) =="
cargo xwin build --release --locked -p ask-server --target x86_64-pc-windows-msvc
cp target/x86_64-pc-windows-msvc/release/ask.exe "dist/ask-$VERSION-windows-x64.exe"

( cd dist && sha256sum "ask_${VERSION}_${DEBARCH}.deb" "ask-$VERSION-windows-x64.exe" > SHA256SUMS )
ls -l dist/
cat dist/SHA256SUMS
