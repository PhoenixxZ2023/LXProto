#!/usr/bin/env bash
# 🚀 LXProto — menu moderno
set -uo pipefail
CONFIG_FILE="/etc/lxproto/config.json"
SERVICE="lxproto.service"
if [[ -z "${NO_COLOR:-}" && -t 1 ]]; then
  C1=$'\033[38;5;45m'; C2=$'\033[38;5;141m'; OK=$'\033[38;5;42m'
  WARN=$'\033[38;5;214m'; DIM=$'\033[38;5;245m'; B=$'\033[1m'; R=$'\033[0m'
else C1=""; C2=""; OK=""; WARN=""; DIM=""; B=""; R=""; fi
[[ ${EUID} -eq 0 ]] || { echo "🔒 Execute como root (sudo lxproto)."; exit 1; }

status_icon() {
  if systemctl is-active --quiet "$SERVICE" 2>/dev/null; then echo "${OK}● ONLINE${R}";
  else echo "${WARN}● OFFLINE${R}"; fi
}
banner() {
  clear
  echo "${C1}╔══════════════════════════════════════════════╗${R}"
  echo "${C1}║${R}  🚀 ${B}LXPROTO${R} ${DIM}— o seu servidor, as suas regras${R}  ${C1}║${R}"
  echo "${C1}║${R}  🔓 Sem token   ⚡ Payload · SSL · BHTTP      ${C1}║${R}"
  echo "${C1}║${R}  🌐 XHTTP · SlowDNS        🛡️  amd64 · arm64  ${C1}║${R}"
  echo "${C1}╠══════════════════════════════════════════════╣${R}"
  echo "${C1}║${R}  📡 Status: $(status_icon)   🔌 Portas: $(jq -c '[.proxy.listen[] | .port]' "$CONFIG_FILE" 2>/dev/null || echo '[]')"
  echo "${C1}╚══════════════════════════════════════════════╝${R}"
  echo
  echo "  ${C2}▶${R} ${B}01${R}  ▶️  Iniciar serviço"
  echo "  ${C2}▶${R} ${B}02${R}  ⏹️  Parar serviço"
  echo "  ${C2}▶${R} ${B}03${R}  🔄  Reiniciar serviço"
  echo "  ${C2}▶${R} ${B}04${R}  🔌  Portas e modos"
  echo "  ${C2}▶${R} ${B}05${R}  📜  Logs"
  echo "  ${C2}▶${R} ${B}06${R}  🐌  SlowDNS (DNSTT)"
  echo "  ${C2}▶${R} ${B}07${R}  📊  Monitoramento em tempo real"
  echo "  ${C2}▶${R} ${B}08${R}  👥  Usuários (criar/listar)"
  echo "  ${C2}▶${R} ${B}00${R}  🚪  Sair"
  echo
}
while true; do
  banner
  read -rp "  👉 Escolha uma opção: " opt
  case "$opt" in
    1|01) systemctl start "$SERVICE" && echo "  ✅ Serviço iniciado."; sleep 1 ;;
    2|02) systemctl stop "$SERVICE" && echo "  🛑 Serviço parado."; sleep 1 ;;
    3|03) systemctl restart "$SERVICE" && echo "  🔄 Serviço reiniciado."; sleep 1 ;;
    4|04) jq . "$CONFIG_FILE" 2>/dev/null || echo "  ⚠️  Config não encontrada."; read -rp "  ⏎ Enter..." _ ;;
    5|05) journalctl -u "$SERVICE" -n 100 --no-pager; read -rp "  ⏎ Enter..." _ ;;
    6|06) /usr/local/bin/lxproto-slowdns ;;
    7|07) echo "  📊 Atualizando a cada 2s — Ctrl+C para voltar."
          while true; do clear; echo "  🚀 LXPROTO — monitoramento"; echo
            if [[ -f /etc/lxproto/stats.json ]]; then jq . /etc/lxproto/stats.json; else echo "  ⚠️  Sem estatísticas ainda (stats_file no config)."; fi
            echo "  👥 Online (SSH): $(who 2>/dev/null | awk '{print $1}' | sort -u | paste -sd, - || echo nenhum)"
            echo; echo "  📡 Serviço: $(systemctl is-active lxproto.service 2>/dev/null || echo inativo)   🐌 SlowDNS: $(systemctl is-active lxproto-slowdns.service 2>/dev/null || echo inativo)"
            sleep 2; done ;;
    8|08) echo "  👥 Usuários do sistema (uid>=1000):"
          awk -F: '$3>=1000 && $1!="nobody" {print "   - " $1}' /etc/passwd
          echo "  🟢 Online agora (SSH): $(who 2>/dev/null | awk '{print $1}' | sort -u | paste -sd, - || echo nenhum)"
          read -rp "  Criar usuário novo? nome (Enter = voltar): " u
          if [[ -n "$u" ]]; then
            id "$u" >/dev/null 2>&1 || useradd -m -s /usr/sbin/nologin "$u"
            passwd "$u" && echo "  ✅ Usuário $u pronto."
          fi
          read -rp "  ⏎ Enter..." _ ;;
    0|00) echo "  👋 Até logo!"; exit 0 ;;
    *) echo "  ❌ Opção inválida."; sleep 1 ;;
  esac
done
