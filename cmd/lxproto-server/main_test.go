package main

import (
	"bufio"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func dialPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); ch <- c }()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return client, <-ch
}

func TestCoalesceCopyFlushPequeno(t *testing.T) {
	srcClient, srcServer := dialPair(t) // app -> coalesce
	dstClient, dstServer := dialPair(t) // coalesce -> destino
	var counter atomic.Int64
	go coalesceCopy(dstClient, srcServer, &counter)
	go srcClient.Write([]byte("oi"))
	buf := make([]byte, 2)
	dstServer.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := dstServer.Read(buf)
	if err != nil || string(buf[:n]) != "oi" {
		t.Fatalf("flush falhou: n=%d err=%v", n, err)
	}
	if counter.Load() != 2 {
		t.Fatalf("contador=%d", counter.Load())
	}
}

func TestModeName(t *testing.T) {
	if modeName(Listener{SSL: true}) != "ssl" || modeName(Listener{}) != "payload" || modeName(Listener{Mode: "XHTTP"}) != "xhttp" {
		t.Fatal("modeName incorreto")
	}
}

func echoUpstream(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { io.Copy(c, c); c.Close() }(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestPayload101EEcho(t *testing.T) {
	up := echoUpstream(t)
	client, server := dialPair(t)
	go handle(server, Listener{Mode: "payload", SSHPort: up})
	client.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	br := bufio.NewReader(client)
	client.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, "101") {
		t.Fatalf("payload sem 101: %q %v", line, err)
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil || l == "\r\n" {
			break
		}
	}
	client.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo falhou: %q %v", buf, err)
	}
}

func TestLimitePorIP(t *testing.T) {
	ip := "203.0.113.7"
	for i := 0; i < perIPLimit; i++ {
		if !acquireIP(ip) {
			t.Fatalf("bloqueou antes do limite em %d", i)
		}
	}
	if acquireIP(ip) {
		t.Fatal("passou do limite por IP")
	}
	for i := 0; i < perIPLimit; i++ {
		releaseIP(ip)
	}
	if !acquireIP(ip) {
		t.Fatal("nao liberou apos release")
	}
	releaseIP(ip)
}

func TestDNSTTEmbutido(t *testing.T) {
	if len(dnsttBinary) < 1<<20 {
		t.Fatalf("dnstt embutido pequeno demais: %d bytes", len(dnsttBinary))
	}
}

func TestXHTTPProbe(t *testing.T) {
	srv := httptest.NewUnstartedServer(newXHTTPServer(xhttpConfig{target: "127.0.0.1:22"}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	req, _ := http.NewRequest("POST", srv.URL+"/", strings.NewReader("x"))
	req.Header.Set("x-http-sid", "probe")
	req.Header.Set("x-http-mode", "upload")
	req.Header.Set("x-http-seq", "0")
	req.Header.Set("x-http-version", "2")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("xhttp probe esperado 400, veio %d", resp.StatusCode)
	}
}

func TestAuthArquivo(t *testing.T) {
	f := t.TempDir() + "/creds.json"
	os.WriteFile(f, []byte(`{"joao":"segredo"}`), 0600)
	setAuth(AuthConfig{Enabled: true, File: f})
	defer setAuth(AuthConfig{})
	good := map[string]string{"proxy-authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("joao:segredo"))}
	bad := map[string]string{"proxy-authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("joao:errada"))}
	if !checkAuth(good) || checkAuth(bad) || checkAuth(map[string]string{}) {
		t.Fatal("auth arquivo falhou")
	}
}

func TestBHTTPEnquadrado(t *testing.T) {
	if !isBHTTP(map[string]string{"x-bhttp": "1"}) && !isBHTTP(map[string]string{"user-agent": "BHTTP/1.0"}) {
		t.Fatal("deteccao bhttp")
	}
}
