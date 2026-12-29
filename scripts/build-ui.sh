#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# ASK 2 — construit l'interface web (Rust → WebAssembly, Leptos CSR) dans ui/, dossier que
# crates/ask-server/build.rs embarque dans l'exécutable :
#   ui/index.html                   page (modèle crates/ask-ui/index.html, aucun script en ligne : CSP script-src 'self')
#   ui/favicon.svg                 favicon 16 px (bascule clair/sombre par prefers-color-scheme)
#   ui/ask-sombre.svg, ui/ask-clair.svg  logo (signe) pour fond sombre / fond clair, copies de docs/logo/
#   ui/assets/ask-<h>.js            colle JavaScript générée par wasm-bindgen (--target web)
#   ui/assets/ask-<h>_bg.wasm       l'interface (crate ask-ui)
#   ui/assets/boot-<h>.js           charge le module WebAssembly
#   ui/assets/theme-<h>.js          pose le thème clair / sombre avant le premier rendu (crates/ask-ui/theme.js)
#   ui/assets/style-<h>.css         feuille de style (charte de docs/ui/maquette/)
# Noms hachés : le serveur les sert avec « Cache-Control: immutable », index.html jamais en cache.
# Prérequis : rustup target add wasm32-unknown-unknown ; cargo install wasm-bindgen-cli --version <version
# fixée dans crates/ask-ui/Cargo.toml>. Pas de Trunk : ce script le remplace.
# Usage : bash scripts/build-ui.sh [--debug]
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"

PROFIL=release
FLAG=--release
if [[ "${1:-}" == --debug ]]; then PROFIL=debug; FLAG=; fi

WB_VOULU="$(sed -n 's/^wasm-bindgen = { version = "=\([0-9.]*\)".*/\1/p; s/^wasm-bindgen = "=\([0-9.]*\)".*/\1/p' crates/ask-ui/Cargo.toml | head -n1)"
WB_LA="$(wasm-bindgen --version | awk '{print $2}')"
if [[ -z "$WB_VOULU" || "$WB_VOULU" != "$WB_LA" ]]; then
  echo "wasm-bindgen ${WB_LA:-absent} installé, ${WB_VOULU:-?} attendu : cargo install wasm-bindgen-cli --version $WB_VOULU" >&2
  exit 1
fi

cargo build $FLAG --locked -p ask-ui --lib --target wasm32-unknown-unknown

OUT=ui
SRC=crates/ask-ui
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
wasm-bindgen --target web --no-typescript --remove-name-section --remove-producers-section --out-dir "$TMP" --out-name ask \
  "target/wasm32-unknown-unknown/$PROFIL/ask_ui.wasm"

h() { sha256sum "$1" | cut -c1-10; }

rm -rf "$OUT"
mkdir -p "$OUT/assets"
WASM="ask-$(h "$TMP/ask_bg.wasm")_bg.wasm"
cp "$TMP/ask_bg.wasm" "$OUT/assets/$WASM"
JS="ask-$(h "$TMP/ask.js").js"
cp "$TMP/ask.js" "$OUT/assets/$JS"
cat > "$TMP/boot.js" <<JS
// Généré par scripts/build-ui.sh — charge l'interface ASK (WebAssembly).
import init from "./${JS}";
init({ module_or_path: new URL("./${WASM}", import.meta.url) }).catch((e) => {
  const b = document.getElementById("boot");
  if (b) b.textContent = "ASK : " + e;
  throw e;
});
JS
BOOT="boot-$(h "$TMP/boot.js").js"
cp "$TMP/boot.js" "$OUT/assets/$BOOT"
THEME="theme-$(h "$SRC/theme.js").js"
cp "$SRC/theme.js" "$OUT/assets/$THEME"
CSS="style-$(h "$SRC/style.css").css"
cp "$SRC/style.css" "$OUT/assets/$CSS"
cp "$SRC/favicon.svg" "$SRC/ask-sombre.svg" "$SRC/ask-clair.svg" "$OUT/"
sed -e "s#%CSS%#/assets/$CSS#" -e "s#%JS%#/assets/$JS#" -e "s#%BOOT%#/assets/$BOOT#" -e "s#%THEME%#/assets/$THEME#" "$SRC/index.html" > "$OUT/index.html"
if grep -q '%[A-Z]*%' "$OUT/index.html"; then
  echo "marqueur non remplacé dans ui/index.html" >&2
  exit 1
fi

echo "ui/ ($PROFIL) :"
(cd "$OUT" && find . -type f -printf '%10s  %p\n' | sort -k2)
