package main

// SlowDNS HC proprio do LXProto (v0.9.0): servidor DNS/UDP com handshake
// X25519 (chaves hex, estilo HC) e dados cifrados AES-256-GCM em consultas
// DNS (subdominio base32) e respostas TXT. Implementacao propria, sem
// dependencias externas; protocolo documentado em docs/SLOWDNS-HC.md.
// Uso: lxproto-server slowdns-hc -gen-key -privkey-file k -pubkey-file p
//      lxproto-server slowdns-hc -udp :53 -privkey-file k dominio 127.0.0.1:22
import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

type hcSession struct {
	key  []byte
	ssh  net.Conn
	down chan []byte
	seq  uint32
}

func hcGenKey(privFile, pubFile string) error {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := os.WriteFile(privFile, []byte(hex.EncodeToString(priv.Bytes())+"\n"), 0600); err != nil {
		return err
	}
	return os.WriteFile(pubFile, []byte(hex.EncodeToString(priv.PublicKey().Bytes())+"\n"), 0644)
}

func hcLoadPriv(path string) (*ecdh.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, err
	}
	return ecdh.X25519().NewPrivateKey(raw)
}

func hcSeal(key []byte, seq uint32, plain []byte) []byte {
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint32(nonce[8:], seq)
	return gcm.Seal(nil, nonce, plain, nil)
}

func hcOpen(key []byte, seq uint32, sealed []byte) ([]byte, error) {
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint32(nonce[8:], seq)
	return gcm.Open(nil, nonce, sealed, nil)
}

// parseDNSQuery extrai id, nome e tipo da primeira pergunta.
func parseDNSQuery(pkt []byte) (uint16, string, uint16, int, bool) {
	if len(pkt) < 12 {
		return 0, "", 0, 0, false
	}
	id := binary.BigEndian.Uint16(pkt)
	off := 12
	var labels []string
	for off < len(pkt) && pkt[off] != 0 {
		l := int(pkt[off])
		off++
		if off+l > len(pkt) {
			return 0, "", 0, 0, false
		}
		labels = append(labels, string(pkt[off:off+l]))
		off += l
	}
	off++
	if off+4 > len(pkt) {
		return 0, "", 0, 0, false
	}
	return id, strings.Join(labels, "."), binary.BigEndian.Uint16(pkt[off:]), off + 4, true
}

func dnsTXTResponse(query []byte, qend int, payload []byte) []byte {
	resp := make([]byte, 0, 512)
	hdr := make([]byte, 12)
	copy(hdr, query[:12])
	hdr[2] = 0x81
	hdr[3] = 0x80
	binary.BigEndian.PutUint16(hdr[6:], 1)
	resp = append(resp, hdr...)
	resp = append(resp, query[12:qend]...)
	resp = append(resp, 0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 0)
	txt := b32.EncodeToString(payload)
	rdlen := 0
	var chunks [][]byte
	for len(txt) > 0 {
		n := 200
		if len(txt) < n {
			n = len(txt)
		}
		chunks = append(chunks, []byte(txt[:n]))
		rdlen += n + 1
		txt = txt[n:]
	}
	if len(chunks) == 0 {
		chunks = append(chunks, []byte{})
		rdlen = 1
	}
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(rdlen))
	resp = append(resp, l[:]...)
	for _, c := range chunks {
		resp = append(resp, byte(len(c)))
		resp = append(resp, c...)
	}
	return resp
}

func runSlowDNSHC(args []string) {
	fs := flag.NewFlagSet("slowdns-hc", flag.ExitOnError)
	gen := fs.Bool("gen-key", false, "gera par de chaves hex")
	privFile := fs.String("privkey-file", "", "chave privada hex")
	pubFile := fs.String("pubkey-file", "", "chave publica hex")
	udp := fs.String("udp", ":53", "endereco UDP")
	fs.Parse(args)
	if *gen {
		if err := hcGenKey(*privFile, *pubFile); err != nil {
			log.Fatal(err)
		}
		fmt.Println("chaves geradas")
		return
	}
	rest := fs.Args()
	if len(rest) < 2 || *privFile == "" {
		log.Fatal("uso: slowdns-hc -udp :53 -privkey-file chave dominio 127.0.0.1:22")
	}
	domain, target := strings.ToLower(rest[0]), rest[1]
	priv, err := hcLoadPriv(*privFile)
	if err != nil {
		log.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", *udp)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("LXProto SlowDNS HC escutando %s dominio=%s -> %s", *udp, domain, target)
	var mu sync.Mutex
	sessions := map[string]*hcSession{}
	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			continue
		}
		pkt := append([]byte{}, buf[:n]...)
		go func() {
			_, name, _, qend, ok := parseDNSQuery(pkt)
			if !ok || !strings.HasSuffix(strings.ToLower(name), "."+domain) {
				return
			}
			sub := strings.TrimSuffix(strings.ToLower(name), "."+domain)
			raw, err := b32.DecodeString(strings.ToUpper(strings.ReplaceAll(sub, ".", "")))
			if err != nil || len(raw) < 13 {
				return
			}
			sid := hex.EncodeToString(raw[:8])
			seq := binary.BigEndian.Uint32(raw[8:12])
			typ := raw[12]
			payload := raw[13:]
			mu.Lock()
			sess := sessions[sid]
			mu.Unlock()
			if typ == 0 { // handshake: payload = pubkey do cliente
				pub, err := ecdh.X25519().NewPublicKey(payload)
				if err != nil {
					return
				}
				shared, err := priv.ECDH(pub)
				if err != nil {
					return
				}
				key := sha256.Sum256(shared)
				ssh, err := net.DialTimeout("tcp", target, 10*time.Second)
				if err != nil {
					return
				}
				sess = &hcSession{key: key[:], ssh: ssh, down: make(chan []byte, 64)}
				mu.Lock()
				sessions[sid] = sess
				mu.Unlock()
				go func() {
					tmp := make([]byte, 900)
					for {
						m, err := ssh.Read(tmp)
						if m > 0 {
							sess.down <- append([]byte{}, tmp[:m]...)
						}
						if err != nil {
							return
						}
					}
				}()
				pc.WriteTo(dnsTXTResponse(pkt, qend, priv.PublicKey().Bytes()), addr)
				return
			}
			if sess == nil {
				return
			}
			if typ == 1 && len(payload) > 0 {
				if plain, err := hcOpen(sess.key, seq, payload); err == nil {
					sess.ssh.Write(plain)
				}
			}
			// Responde com proximo bloco de descida (ou vazio = poll).
			select {
			case data := <-sess.down:
				sess.seq++
				pc.WriteTo(dnsTXTResponse(pkt, qend, hcSeal(sess.key, sess.seq, data)), addr)
			case <-time.After(200 * time.Millisecond):
				pc.WriteTo(dnsTXTResponse(pkt, qend, nil), addr)
			}
		}()
	}
}
