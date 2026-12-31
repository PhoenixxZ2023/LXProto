#!/usr/bin/env bash
set -euo pipefail
# Instalador LXProto: baixa o binario das releases do SEU repositorio.
GITHUB_REPO="${LXPROTO_REPO:-PhoenixxZ2023/LXProto}"
INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/etc/lxproto"
[[ ${EUID} -eq 0 ]] || { echo "Execute como root (sudo)."; exit 1; }
case "$(uname -m)" in
  x86_64) ARCH="linux-amd64" ;;
  aarch64|arm64) ARCH="linux-arm64" ;;
  *) echo "Arquitetura nao suportada: $(uname -m)"; exit 1 ;;
esac
# curl e jq sao obrigatorios (instalador e menu usam os dois)
if ! command -v curl >/dev/null || ! command -v jq >/dev/null; then
  apt-get update -qq && apt-get install -y -qq curl jq
fi
VERSION="$(curl -fsSL "https://api.github.com/repos/${GITHUB_REPO}/releases/latest" 2>/dev/null | jq -r .tag_name 2>/dev/null || true)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
if [[ -n "${VERSION}" && "${VERSION}" != "null" ]]; then
  BASE="https://github.com/${GITHUB_REPO}/releases/download/${VERSION}"
  MENUS_SHA=1
else
  # Sem release publicada: usa os binarios versionados em dist/ na main
  VERSION="v0.9.1"
  BASE="https://raw.githubusercontent.com/${GITHUB_REPO}/main/dist"
  MENUS_SHA=0
  echo "Sem release publicada; instalando binarios de dist/ (main)."
fi
curl -fsSL -o "$TMP/lxproto-server" "${BASE}/lxproto-server-${ARCH}"
curl -fsSL -o "$TMP/lxproto-server.sha256" "${BASE}/lxproto-server-${ARCH}.sha256"
(cd "$TMP" && sed "s|lxproto-server-${ARCH}|lxproto-server|" lxproto-server.sha256 | sha256sum -c -)
install -m 0755 "$TMP/lxproto-server" "$INSTALL_DIR/lxproto-server"
for menu in lxproto-menu.sh slowdns.sh; do
  if [[ "${MENUS_SHA}" == "1" ]]; then
    curl -fsSL -o "$TMP/$menu" "${BASE}/$menu"
    curl -fsSL -o "$TMP/$menu.sha256" "${BASE}/$menu.sha256"
    (cd "$TMP" && sha256sum -c "$menu.sha256")
  else
    curl -fsSL -o "$TMP/$menu" "https://raw.githubusercontent.com/${GITHUB_REPO}/main/$menu"
  fi
done
install -m 0755 "$TMP/lxproto-menu.sh" "$INSTALL_DIR/lxproto"
install -m 0755 "$TMP/slowdns.sh" "$INSTALL_DIR/lxproto-slowdns"
mkdir -p "$CONFIG_DIR"
# Preserva config existente em atualizacao (merge: mantem o do usuario,
# completa campos novos do exemplo da mesma tag).
if [[ -f "$CONFIG_DIR/config.json" ]]; then
  curl -fsSL -o "$TMP/config.example.json" "https://raw.githubusercontent.com/${GITHUB_REPO}/${VERSION}/config.example.json" || curl -fsSL -o "$TMP/config.example.json" "https://raw.githubusercontent.com/${GITHUB_REPO}/main/config.example.json" || true
  if [[ -s "$TMP/config.example.json" ]] && jq -e . "$CONFIG_DIR/config.json" >/dev/null 2>&1; then
    jq -s '.[0] * .[1]' "$TMP/config.example.json" "$CONFIG_DIR/config.json" > "$TMP/config.merged.json"       && install -m 0600 "$TMP/config.merged.json" "$CONFIG_DIR/config.json"       && echo "Config existente preservada (campos novos completados)."
  fi
else
  curl -fsSL -o "$CONFIG_DIR/config.json" "https://raw.githubusercontent.com/${GITHUB_REPO}/${VERSION}/config.example.json" || curl -fsSL -o "$CONFIG_DIR/config.json" "https://raw.githubusercontent.com/${GITHUB_REPO}/main/config.example.json"
fi
echo "${VERSION#v}" > "$CONFIG_DIR/VERSION"
# Limpeza de servicos legados conflitantes (so para/desativa, nao apaga dados)
for svc in openproto.service openproto-dns.service proto-server.service dtproto.service proxydt.service; do
  if systemctl cat "$svc" >/dev/null 2>&1 && systemctl is-active --quiet "$svc"; then
    echo "Parando servico legado conflitante: $svc"
    systemctl stop "$svc" 2>/dev/null || true
    systemctl disable "$svc" 2>/dev/null || true
  fi
done
# Otimizacao de rede sysctl/BBR (opcional): LXPROTO_SYSCTL=1 ou pergunta no terminal
apply_sysctl() {
  cat > /etc/sysctl.d/99-lxproto.conf <<'SYSCTL'
net.ipv4.ip_forward = 1
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 67108864
net.core.wmem_max = 67108864
net.core.rmem_default = 33554432
net.core.wmem_default = 33554432
net.ipv4.tcp_rmem = 4096 87380 33554432
net.ipv4.tcp_wmem = 4096 65536 33554432
net.core.netdev_max_backlog = 100000
net.ipv4.tcp_fastopen = 3
SYSCTL
  modprobe tcp_bbr 2>/dev/null || true
  sysctl --system >/dev/null 2>&1 || true
  echo "Rede otimizada (BBR + buffers) em /etc/sysctl.d/99-lxproto.conf"
}
if [[ "${LXPROTO_SYSCTL:-}" == "1" ]]; then apply_sysctl
elif [[ -t 0 && "${LXPROTO_SYSCTL:-}" != "0" ]]; then
  read -rp "Otimizar rede da VPS (BBR + buffers sysctl)? [s/N] " a
  [[ "$a" =~ ^[sS]$ ]] && apply_sysctl
fi
cat > /etc/systemd/system/lxproto.service <<UNIT
[Unit]
Description=LXProto Server
After=network.target
[Service]
Type=simple
ExecStart=${INSTALL_DIR}/lxproto-server --config ${CONFIG_DIR}/config.json
Restart=on-failure
RestartSec=3
LimitNOFILE=65535
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
ProtectSystem=strict
ReadWritePaths=/etc/lxproto
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable lxproto.service
systemctl restart lxproto.service
sleep 1
if systemctl is-active --quiet lxproto.service; then
  echo "LXProto ${VERSION} instalado e rodando. Menu: lxproto"
else
  echo "ERRO: LXProto ${VERSION} instalado, mas o servico nao subiu."
  echo "Veja o motivo: journalctl -u lxproto.service -n 50 --no-pager"
  systemctl status lxproto.service --no-pager || true
  exit 1
fi
