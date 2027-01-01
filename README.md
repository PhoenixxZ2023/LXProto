# 🚀 LXProto

**O seu servidor. As suas regras. Sem token.** 🔓

Servidor de túnel moderno em Go, sem licença e sem depender de
ninguém: ⚡ **Payload** e **SSL**, 🌐 **BHTTP**, 🚄 **XHTTP** sobre
TLS/HTTP2 e 🐌 **SlowDNS** em UDP 53 — num único binário, para
**amd64 e arm64** 🛡️, com menu em português, instalador com
SHA-256 conferido e releases automáticas. Você compila, você
publica, você manda. 💪

> **LXProto — liberdade de conexão, do seu jeito.** ✨

**Versão atual: v0.9.1**

## 📦 Instalação

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/PhoenixxZ2023/LXProto/main/install.sh)
sudo lxproto
```

O instalador baixa o binário da última release, confere o SHA-256,
preserva a configuração existente em atualizações e mostra falha de
serviço em vez de esconder. Sysctl/BBR e redirect iptables da UDP 53
são opcionais.

## 🌐 Modos de conexão

| Modo | Porta padrão | Descrição |
|---|---|---|
| ⚡ `payload` | 80 | Payload HTTP → resposta 101 → SSH local |
| 🔒 `ssl` | 443 | Igual ao payload, sobre TLS |
| 🌐 `bhttp` | 7080 | BHTTP enquadrado real (frames), com fallback cru |
| 🚄 `xhttp` | 7443 | SSH_XHTTP v2 sobre TLS/HTTP2 (LumeX) |
| 🐌 SlowDNS | UDP 53 | DNSTT oficial embutido, motor HC próprio ou OpenProto |

- **Payload**: aceita GET/POST/CONNECT/HEAD, mesma payload do DTProto
  trocando host/porta. Depois do 101 é SSH puro.
- **SSL**: sem certificado, gera um autoassinado por VPS e reutiliza
  entre restarts (avisa se faltarem menos de 15 dias para expirar).
  Para o app aceitar, use certificado válido do seu domínio
  (`cert_file`/`key_file`, ex. Let's Encrypt).
- **BHTTP**: frames `[tamanho][dados]` detectados pelos headers,
  compatível com clientes BHTTP enquadrados; cliente cru continua
  funcionando pelo fallback.
- **XHTTP**: `POST /` com headers `x-http-*`, upload ordenado e
  download com frames e ACK. Exige certificado válido para o
  domínio/SNI — o LumeX recusa autoassinado. Config de exemplo em
  `config.xhttp.example.json`.
- **SlowDNS**: menu `lxproto` → `06 SLOWDNS`. Três motores: DNSTT
  oficial embutido (padrão), motor HC próprio do LXProto e OpenProto
  embutido (opcional). Chaves em `/etc/lxproto/slowdns/` (privada
  `600`), MTU padrão 1232. Precisa de delegação NS no DNS e UDP 53
  livre — não rode junto com outro SlowDNS/FAST DNS/MasterDNS.

## 🔐 Autenticação opcional

Desligada por padrão. Quando ligada, o proxy pede usuário/senha
(resposta `407`) antes de abrir o túnel:

- Arquivo JSON: `{"usuario": "senha"}` ou `{"usuario": "sha256:<hex>"}`
- Ou URL externa HTTPS (POST) que valida as credenciais

## 🖥️ Menu

Menu moderno em português, com emoji e cores (`NO_COLOR=1` desliga):
status ● ONLINE/OFFLINE, instalação, SlowDNS (`06`), monitoramento
em tempo real (`07`) e usuários (`08`).

## ⚙️ Configuração

`/etc/lxproto/config.json`: listeners com `host`, `port`, `mode`,
`ssl`, `message` (resposta HTTP 101), `ssh_port` (destino local,
padrão 22) e `cert_file`/`key_file` opcionais. A versão instalada
fica em `/etc/lxproto/VERSION`.

Domínio no Cloudflare: registro **A** apontando para a VPS em modo
**DNS only** (nuvem cinza). Para SlowDNS, também A `ns.` + NS
`slow.` delegando para `ns.`.

## 🛡️ Performance e proteção

- Buffers de 64 KB com flush garantido para pacote pequeno
- Limites: 1024 conexões globais / 64 por IP (XHTTP: 512 / 32)
- Timeout de 5 min para conexão ociosa, header timeout de 10s no XHTTP
- Erro fecha os dois lados; listener que falha desativa só ele
- Encerramento gracioso (até 10s) e isolamento no systemd
- Estatísticas a cada 5s, monitoramento em tempo real no menu

## 🏷️ Publicar uma versão

```bash
git tag v0.9.2
git push origin v0.9.2
```

O GitHub Actions compila `lxproto-server-linux-amd64` e
`lxproto-server-linux-arm64` com `.sha256`, anexa `lxproto-menu.sh`
e `slowdns.sh`, e cria a release que o instalador baixa e confere.
