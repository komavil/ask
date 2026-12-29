# SPDX-License-Identifier: AGPL-3.0-or-later
# ASK — Admin Survival Kit : image Linux (interface web + API sur 8137).
# Build multi-étapes, contexte = racine du dépôt. Étape 1 : interface web
# (WebAssembly), audit des dépendances, clippy -D warnings, tests, compilation
# (chaque étape bloque).
# Étape 2 : binaire seul, utilisateur non root.
FROM docker.io/library/rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY scripts ./scripts
# Interface web : Rust → WebAssembly (crate ask-ui), produite dans ui/ et embarquée par ask-server.
RUN rustup target add wasm32-unknown-unknown \
    && cargo install wasm-bindgen-cli --locked --version "$(sed -n 's/^wasm-bindgen = "=\([0-9.]*\)".*/\1/p' crates/ask-ui/Cargo.toml)" \
    && bash scripts/build-ui.sh
RUN cargo install cargo-audit --locked && cargo audit
RUN rustup component add clippy \
    && cargo clippy --workspace --all-targets --locked -- -D warnings \
    && cargo test --workspace --locked \
    && cargo build --release --locked -p ask-server

FROM docker.io/library/debian:trixie-slim
# iproute2 : configuration d'interface (onglet Découverte). Plus de curl/gzip :
# les bases hors ligne se téléchargent en HTTPS natif. Volontairement absents :
# ansible, openssh-client, sshpass (déploiement et cartographie SSH inertes en
# conteneur ; la cartographie SNMP fonctionne).
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10137 --no-create-home --shell /usr/sbin/nologin ask \
    && mkdir -p /data && chown 10137:10137 /data
COPY --from=build /src/target/release/ask /usr/local/bin/ask
COPY LICENSE /usr/share/doc/ask/LICENSE
# Non root. Ping sans capability : sysctl net.ipv4.ping_group_range à ouvrir
# côté hôte/orchestrateur (sockets ICMP « DGRAM »). La capture LLDP/CDP
# (AF_PACKET) exige NET_RAW : indisponible par défaut, signalée par l'API.
USER 10137:10137
ENV ASK_DATA=/data \
    ASK_CONFIG=/data/config.txt
VOLUME ["/data"]
EXPOSE 8137
HEALTHCHECK --interval=30s --timeout=5s CMD ["/usr/local/bin/ask", "port", "127.0.0.1", "8137", "-w", "2"]
# --lan = écoute 0.0.0.0 : le serveur REFUSE de démarrer sans ASK_TOKEN.
ENTRYPOINT ["/usr/local/bin/ask"]
CMD ["serve", "--lan", "-p", "8137"]
