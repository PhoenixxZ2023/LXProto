package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// Auth opcional (v0.8.0): arquivo JSON de credenciais ou URL externa.
// Desligado por padrao; quando ligado, exige Proxy-Authorization Basic
// antes do 101, respondendo 407 se faltar ou estiver errado.
// Arquivo: {"usuario": "senha"} ou {"usuario": "sha256:<hex da senha>"}.
type AuthConfig struct {
	Enabled bool   `json:"enabled"`
	File    string `json:"file"`
	URL     string `json:"url"`
}

var authCfg atomic.Value // AuthConfig

func setAuth(a AuthConfig) { authCfg.Store(a) }

func checkAuth(headers map[string]string) bool {
	a, _ := authCfg.Load().(AuthConfig)
	if !a.Enabled {
		return true
	}
	raw := headers["proxy-authorization"]
	if raw == "" {
		raw = headers["authorization"]
	}
	if !strings.HasPrefix(strings.ToLower(raw), "basic ") {
		return false
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw[6:]))
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(dec), ":")
	if !ok || user == "" {
		return false
	}
	if a.File != "" {
		data, err := os.ReadFile(a.File)
		if err != nil {
			log.Printf("auth: ler %s: %v", a.File, err)
			return false
		}
		var creds map[string]string
		if json.Unmarshal(data, &creds) != nil {
			return false
		}
		want, ok := creds[user]
		if !ok {
			return false
		}
		if strings.HasPrefix(want, "sha256:") {
			sum := sha256.Sum256([]byte(pass))
			return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(strings.TrimPrefix(want, "sha256:"))) == 1
		}
		return subtle.ConstantTimeCompare([]byte(pass), []byte(want)) == 1
	}
	if a.URL != "" {
		body, _ := json.Marshal(map[string]string{"username": user, "password": pass})
		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := client.Post(a.URL, "application/json", bytes.NewReader(body))
		if err != nil {
			log.Printf("auth url: %v", err)
			return false
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return resp.StatusCode >= 200 && resp.StatusCode < 300
	}
	return false
}

// BHTTP enquadrado (v0.8.0): frames [len BE u32][payload], max 32 KB por
// frame na descida; na subida aceita frames ate 1 MB e cai para cru se o
// cliente nao enquadrar (compatibilidade com payload simples).
func isBHTTP(headers map[string]string) bool {
	for _, k := range []string{"x-bhttp", "x-bhttp-mode"} {
		if _, ok := headers[k]; ok {
			return true
		}
	}
	for _, k := range []string{"x-transport", "x-connection-mode", "user-agent"} {
		if strings.Contains(strings.ToLower(headers[k]), "bhttp") {
			return true
		}
	}
	return false
}

func relayBHTTP(conn net.Conn, br *bufio.Reader, upstream net.Conn) {
	done := make(chan struct{}, 2)
	go func() { // cliente -> SSH: desenquadra
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 0, 65536)
		tmp := make([]byte, 65536)
		framed := true
		conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		for len(buf) < 4 {
			n, err := br.Read(tmp)
			if n > 0 {
				buf = append(buf, tmp[:n]...)
			}
			if err != nil {
				framed = false
				break
			}
		}
		conn.SetReadDeadline(time.Now().Add(5 * time.Minute))
		if framed && len(buf) >= 4 {
			ln := binary.BigEndian.Uint32(buf[:4])
			if ln == 0 || ln > 1048576 {
				framed = false
			}
		}
		for {
			if !framed {
				if len(buf) > 0 {
					if _, err := upstream.Write(buf); err != nil {
						return
					}
					bytesUp.Add(int64(len(buf)))
					buf = buf[:0]
				}
				n, err := br.Read(tmp)
				if n > 0 {
					if _, werr := upstream.Write(tmp[:n]); werr != nil {
						return
					}
					bytesUp.Add(int64(n))
				}
				if err != nil {
					return
				}
				continue
			}
			for len(buf) < 4 {
				n, err := br.Read(tmp)
				if n > 0 {
					buf = append(buf, tmp[:n]...)
				}
				if err != nil {
					return
				}
			}
			ln := int(binary.BigEndian.Uint32(buf[:4]))
			if ln == 0 || ln > 1048576 {
				framed = false
				continue
			}
			for len(buf) < 4+ln {
				n, err := br.Read(tmp)
				if n > 0 {
					buf = append(buf, tmp[:n]...)
				}
				if err != nil {
					return
				}
			}
			if _, err := upstream.Write(buf[4 : 4+ln]); err != nil {
				return
			}
			bytesUp.Add(int64(ln))
			buf = append(buf[:0], buf[4+ln:]...)
		}
	}()
	go func() { // SSH -> cliente: enquadra
		defer func() { done <- struct{}{} }()
		tmp := make([]byte, 32768)
		var hdr [4]byte
		for {
			n, err := upstream.Read(tmp)
			if n > 0 {
				binary.BigEndian.PutUint32(hdr[:], uint32(n))
				if _, werr := conn.Write(append(hdr[:], tmp[:n]...)); werr != nil {
					return
				}
				bytesDown.Add(int64(n))
			}
			if err != nil {
				return
			}
		}
	}()
	<-done
	conn.Close()
	upstream.Close()
}

var _ = fmt.Sprintf
