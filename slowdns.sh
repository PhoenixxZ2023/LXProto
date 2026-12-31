#!/usr/bin/env bash
# LXProto SlowDNS (DNSTT oficial): compila da fonte, gera chaves,
# cria servico systemd em UDP 53 encaminhando para o SSH local.
set -uo pipefail
BIN="/usr/local/bin/lxproto-server"
FALLBACK_BIN="/usr/local/bin/lxproto-dnstt"
if [[ -x "$BIN" ]]; then DNSTT=("$BIN" dnstt); else DNSTT=("$FALLBACK_BIN"); fi
DIR="/etc/lxproto/slowdns"
CONF="$DIR/config.env"
SERVICE="lxproto-slowdns.service"
[[ ${EUID} -eq 0 ]] || { echo "Execute como root."; exit 1; }
mkdir -p "$DIR"
[[ -f "$CONF" ]] && source "$CONF"
DOMAIN="${DOMAIN:-}"; UDP_PORT="${UDP_PORT:-53}"; SSH_PORT="${SSH_PORT:-22}"; MTU="${MTU:-1232}"; ENGINE="${ENGINE:-dnstt}"; NAT_REDIRECT="${NAT_REDIRECT:-0}"

save_conf() {
  cat > "$CONF" <<CFG
DOMAIN="$DOMAIN"
UDP_PORT="$UDP_PORT"
SSH_PORT="$SSH_PORT"
MTU="$MTU"
ENGINE="$ENGINE"
NAT_REDIRECT="$NAT_REDIRECT"
CFG
  chmod 600 "$CONF"
}

build_dnstt() {
  if [[ -x "$BIN" ]]; then echo "SlowDNS embutido no binario unico: $BIN dnstt"; return 0; fi
  command -v go >/dev/null && command -v git >/dev/null || { echo "Instale o lxproto-server (binario unico) da release."; return 1; }
  echo "Compilando DNSTT oficial da fonte..."
  local tmp; tmp="$(mktemp -d)"
  git clone https://www.bamsoftware.com/git/dnstt.git "$tmp/dnstt" >/dev/null 2>&1 || { rm -rf "$tmp"; return 1; }
  (cd "$tmp/dnstt" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$FALLBACK_BIN" ./dnstt-server) || { rm -rf "$tmp"; return 1; }
  rm -rf "$tmp"
  DNSTT=("$FALLBACK_BIN")
  echo "Instalado (fallback, sem tocar no lxproto-server): $FALLBACK_BIN"
}

gen_keys() {
  if [[ "$ENGINE" == "hc" || "$ENGINE" == "openproto" ]]; then
    if [[ -f "$DIR/server.key" && -f "$DIR/server.pub" ]]; then
      echo "Chaves ja existem (trocar invalida perfis atuais)."
      read -rp "Gerar novas? [s/N] " a; [[ "$a" =~ ^[sS]$ ]] || return 0
    fi
    "$BIN" slowdns-hc -gen-key -privkey-file "$DIR/server.key" -pubkey-file "$DIR/server.pub" || return 1
    chmod 600 "$DIR/server.key"; chmod 644 "$DIR/server.pub"
    echo "Chave publica (hex):"; cat "$DIR/server.pub"; return 0
  fi
  build_dnstt || return 1
  if [[ -f "$DIR/server.key" && -f "$DIR/server.pub" ]]; then
    echo "Chaves ja existem (trocar invalida perfis atuais)."
    read -rp "Gerar novas? [s/N] " a; [[ "$a" =~ ^[sS]$ ]] || return 0
  fi
  "${DNSTT[@]}" -gen-key -privkey-file "$DIR/server.key" -pubkey-file "$DIR/server.pub" || return 1
  chmod 600 "$DIR/server.key"; chmod 644 "$DIR/server.pub"
  echo "Chave publica:"; cat "$DIR/server.pub"
}

write_iptables_script() {
  cat > "$DIR/dns-iptables.sh" <<EOS
#!/usr/bin/env bash
# Redirect UDP 53 -> porta do SlowDNS (opcional, NAT_REDIRECT=1)
PORT="$UDP_PORT"
case "\${1:-}" in
  sync)
    [[ "$NAT_REDIRECT" == "1" && "$PORT" != "53" ]] || exit 0
    iptables -t nat -C PREROUTING -p udp --dport 53 -m comment --comment lxproto-slowdns -j REDIRECT --to-ports "\$PORT" 2>/dev/null || \
      iptables -t nat -A PREROUTING -p udp --dport 53 -m comment --comment lxproto-slowdns -j REDIRECT --to-ports "\$PORT" ;;
  clear)
    iptables -t nat -D PREROUTING -p udp --dport 53 -m comment --comment lxproto-slowdns -j REDIRECT --to-ports "\$PORT" 2>/dev/null || true ;;
esac
EOS
  chmod 0755 "$DIR/dns-iptables.sh"
}

write_unit() {
  write_iptables_script
  local exec_start
  case "$ENGINE" in
    hc) exec_start="$BIN slowdns-hc -udp :$UDP_PORT -privkey-file $DIR/server.key $DOMAIN 127.0.0.1:$SSH_PORT" ;;
    openproto) exec_start="$BIN slowdns-openproto -dns-listen :$UDP_PORT -dns-privkey-file $DIR/server.key -dns-domain $DOMAIN -dns-ssh-port $SSH_PORT -dns-ssh-only" ;;
    *) exec_start="${DNSTT[*]} -udp :$UDP_PORT -privkey-file $DIR/server.key -mtu $MTU $DOMAIN 127.0.0.1:$SSH_PORT" ;;
  esac
  cat > "/etc/systemd/system/$SERVICE" <<UNIT
[Unit]
Description=LXProto SlowDNS ($ENGINE)
After=network.target
[Service]
Type=simple
ExecStartPre=$DIR/dns-iptables.sh sync
ExecStart=$exec_start
ExecStopPost=$DIR/dns-iptables.sh clear
Restart=always
RestartSec=2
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
}

configure() {
  echo "Motor SlowDNS: 1) DNSTT oficial (padrao)  2) HC proprio LXProto  3) OpenProto (binario de terceiro, opcional)"
  read -rp "Escolha [1]: " e
  case "$e" in 2) ENGINE="hc";; 3) ENGINE="openproto";; *) ENGINE="dnstt";; esac
  read -rp "Dominio NS delegado (ex.: ns.seudominio.com): " d
  [[ -n "$d" ]] && DOMAIN="$d"
  read -rp "Porta UDP [$UDP_PORT]: " p; [[ -n "$p" ]] && UDP_PORT="$p"
  read -rp "Porta SSH local [$SSH_PORT]: " s; [[ -n "$s" ]] && SSH_PORT="$s"
  read -rp "MTU DNSTT [$MTU] (1232 seguro; maior so se a rede aguentar): " m; [[ -n "$m" ]] && MTU="$m"
  read -rp "Redirect iptables UDP 53 -> porta do SlowDNS? (use se a 53 estiver ocupada) [s/N] " r
  if [[ "$r" =~ ^[sS]$ ]]; then NAT_REDIRECT=1; else NAT_REDIRECT=0; fi
  [[ -n "$DOMAIN" ]] || { echo "Dominio obrigatorio."; return 1; }
  if ss -lun 2>/dev/null | grep -q ":$UDP_PORT "; then
    echo "AVISO: UDP $UDP_PORT ja em uso. Pare o outro SlowDNS/DNS antes de iniciar."
  fi
  save_conf; gen_keys || return 1; write_unit
  echo "Configurado. Delegue NS de $DOMAIN para esta VPS e inicie pelo menu."
  echo "Chave publica para o perfil LumeX:"; cat "$DIR/server.pub" 2>/dev/null
}

case "${1:-menu}" in
  install) build_dnstt ;;
  configure) configure ;;
  start) [[ -n "$DOMAIN" ]] || { echo "Configure antes."; exit 1; }; write_unit; systemctl enable --now "$SERVICE" ;;
  stop) systemctl stop "$SERVICE" ;;
  restart) systemctl restart "$SERVICE" ;;
  status) systemctl status "$SERVICE" --no-pager ;;
  logs) journalctl -u "$SERVICE" -n 100 --no-pager ;;
  pubkey) cat "$DIR/server.pub" ;;
  menu)
    while true; do
      clear
      echo "╔══════════════════════════════════════════════╗"
      echo "║  🐌 LXPROTO SLOWDNS — DNSTT em UDP 53        ║"
      echo "╠══════════════════════════════════════════════╣"
      echo "║  📡 Status: $(systemctl is-active $SERVICE 2>/dev/null || echo inativo)"
      echo "║  🌐 Domínio: ${DOMAIN:-não configurado}  🔌 UDP $UDP_PORT → SSH $SSH_PORT"
      echo "╚══════════════════════════════════════════════╝"
      echo "  ▶ 01  ⚙️  Configurar (domínio, chaves, serviço)"
      echo "  ▶ 02  ▶️  Iniciar     ▶ 03  ⏹️  Parar"
      echo "  ▶ 04  🔄  Reiniciar   ▶ 05  🔑  Chave pública"
      echo "  ▶ 06  📜  Logs        ▶ 00  ↩️  Voltar"
      read -rp "  👉 Escolha uma opção: " o
      case "$o" in
        1|01) configure; read -rp "Enter..." _ ;;
        2|02) "$0" start; sleep 1 ;;
        3|03) "$0" stop ;;
        4|04) "$0" restart; sleep 1 ;;
        5|05) cat "$DIR/server.pub" 2>/dev/null || echo "Sem chave ainda."; read -rp "Enter..." _ ;;
        6|06) "$0" logs; read -rp "Enter..." _ ;;
        0|00) exit 0 ;;
      esac
    done ;;
  *) echo "Uso: $0 install|configure|start|stop|restart|status|logs|pubkey"; exit 1 ;;
esac
