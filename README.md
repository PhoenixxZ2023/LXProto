# 🚀 LXProto

**O seu servidor. As suas regras. Sem token.** 🔓

Servidor de túnel moderno em Go, sem licença e sem depender de
ninguém: ⚡ **Payload** e **SSL**, 🌐 **BHTTP**, 🚄 **XHTTP** sobre
TLS/HTTP2 e 🐌 **SlowDNS (DNSTT)** em UDP 53 — num único instalador,
para **amd64 e arm64** 🛡️, com menu em português, binários com
SHA-256 conferido e releases automáticas. Você compila, você
publica, você manda. 💪

> **LXProto — liberdade de conexão, do seu jeito.** ✨

Servidor proxy TCP/SSL com payload HTTP para SSH local, menu e
instalador proprios. Sem token, sem dependencia de terceiros.

## Instalacao

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/PhoenixxZ2023/LXProto/main/install.sh)
sudo lxproto
```



## Publicar uma versao

```bash
git tag v0.7.0
git push origin v0.7.0
```

O GitHub Actions compila `lxproto-server-linux-amd64` e
`lxproto-server-linux-arm64` com `.sha256` e cria a release que o
instalador baixa e confere.

## Configuracao

`/etc/lxproto/config.json`: listeners com `host`, `port`, `ssl`,
`message` (resposta HTTP 101), `ssh_port` (destino local, padrao 22),
`cert_file`/`key_file` opcionais. Sem certificado, o servidor gera um
autoassinado por VPS, salva e reutiliza entre restarts. Para certificado valido do seu
dominio, aponte `cert_file`/`key_file` para o par do Let's Encrypt.

## Modos (campo `mode` do listener)

- `payload` — HTTP payload -> resposta 101 -> SSH local
- `ssl` — igual, sobre TLS
- `bhttp` — listener HTTP para clientes BHTTP/payload -> SSH local
- `xhttp` — SSH_XHTTP v2 sobre TLS/HTTP2 compativel com LumeX
  (`POST /`, headers `x-http-*`, upload ordenado, download com frames
  e ACK). Exige certificado valido para o dominio/SNI; sem
  `cert_file`/`key_file` usa autoassinado, que o LumeX recusa.

## SlowDNS (DNSTT)

Menu `lxproto` -> `06 SLOWDNS`, ou direto: `lxproto-slowdns configure`.
O DNSTT oficial vai embutido no binario unico
(`lxproto-server dnstt`); nao ha binario SlowDNS separado. Gera
chaves em `/etc/lxproto/slowdns/` (privada 600), cria o servico
`lxproto-slowdns` em UDP 53 encaminhando para o SSH local e mostra a
chave publica para o perfil do Painel LumeX (dominio NS delegado +
chave publica + login SSH + fingerprint SHA256 do sshd; nunca a
chave privada). Nao rode junto com outro SlowDNS/FAST DNS/MasterDNS
na mesma UDP 53. TUN/DTunnel e o proximo modulo.

## Performance e protecao (v0.7.0)

Escritas pequenas coalescidas (buffer e flush em 64KB, com flush
garantido para pacote pequeno) nos modos payload/ssl/bhttp, limite de
1024 conexoes no total e 64 por IP, timeout de 5 min para conexao
ociosa, estatisticas em `stats_file` a cada 5s (menu `07` mostra em
tempo real), encerramento controlado e isolamento no systemd. MTU do
SlowDNS configuravel no menu (padrao seguro 1232).
