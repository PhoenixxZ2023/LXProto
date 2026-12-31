# SlowDNS HC próprio do LXProto

Servidor DNS/UDP próprio (`lxproto-server slowdns-hc`), estilo HC:
chaves X25519 em hex (64 chars), handshake X25519, dados AES-256-GCM.

- Consulta: `<base32(session8|seq4|tipo1|payload)>.<dominio>` (TXT)
- tipo 0 = handshake (payload = pubkey do cliente); resposta TXT = pubkey do servidor
- tipo 1 = dados cifrados (nonce derivado do seq); resposta TXT = bloco de descida cifrado ou vazio (poll)
- Requer delegação NS do domínio para a VPS e UDP 53 livre.

É protocolo próprio do LXProto: cliente precisa implementar este formato.
Para clientes DNSTT use o motor `dnstt`; para o binário de terceiro, o motor `openproto` (opcional, fechado).
