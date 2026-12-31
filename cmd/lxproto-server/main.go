// LXProto server: proxy TCP/SSL com payload HTTP para SSH local.
// Implementacao propria, sem token e sem dependencias externas.
package main

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var version = "0.9.1"

type Listener struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	SSL      bool   `json:"ssl"`
	Message  string `json:"message"`
	SSHPort  int    `json:"ssh_port"`
	Mode     string `json:"mode"`
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
}

type Config struct {
	Server struct {
		StatsFile string     `json:"stats_file"`
		Auth      AuthConfig `json:"auth"`
	} `json:"server"`
	Proxy struct {
		Enabled bool       `json:"enabled"`
		Listen  []Listener `json:"listen"`
	} `json:"proxy"`
}

var active atomic.Int64
var totalConns atomic.Int64
var bytesUp atomic.Int64
var bytesDown atomic.Int64

const globalLimit = 1024
const perIPLimit = 64

var connSem = make(chan struct{}, globalLimit)
var startTime = time.Now()
var ipMu sync.Mutex
var ipConns = map[string]int{}
var listenersMu sync.Mutex
var listeners []io.Closer
var shuttingDown atomic.Bool

func acquireIP(ip string) bool {
	ipMu.Lock()
	defer ipMu.Unlock()
	if ipConns[ip] >= perIPLimit {
		return false
	}
	ipConns[ip]++
	return true
}

func releaseIP(ip string) {
	ipMu.Lock()
	defer ipMu.Unlock()
	if ipConns[ip] <= 1 {
		delete(ipConns, ip)
	} else {
		ipConns[ip]--
	}
}

func trackListener(ln io.Closer) {
	listenersMu.Lock()
	listeners = append(listeners, ln)
	listenersMu.Unlock()
}

// coalesceCopy agrupa escritas pequenas, com flush garantido e
// tratamento de erro: qualquer falha de leitura/escrita encerra.
func coalesceCopy(dst net.Conn, src io.Reader, counter *atomic.Int64) error {
	bw := bufio.NewWriterSize(dst, 64<<10)
	buf := make([]byte, 32<<10)
	for {
		if c, ok := src.(net.Conn); ok {
			c.SetReadDeadline(time.Now().Add(5 * time.Minute)) // ocioso 5min encerra
		}
		n, err := src.Read(buf)
		if n > 0 {
			counter.Add(int64(n))
			if _, werr := bw.Write(buf[:n]); werr != nil {
				return werr
			}
			dst.SetWriteDeadline(time.Now().Add(30 * time.Second))
			ferr := bw.Flush()
			dst.SetWriteDeadline(time.Time{})
			if ferr != nil {
				return ferr
			}
		}
		if err != nil {
			bw.Flush()
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

func writeStats(path string) {
	if path == "" {
		return
	}
	for {
		time.Sleep(5 * time.Second)
		data, _ := json.Marshal(map[string]int64{
			"active": active.Load(), "total_connections": totalConns.Load(),
			"bytes_up": bytesUp.Load(), "bytes_down": bytesDown.Load(),
			"uptime_seconds": int64(time.Since(startTime).Seconds()),
			"per_ip_limit":   perIPLimit, "global_limit": globalLimit,
		})
		os.WriteFile(path, data, 0644)
	}
}

func loadOrCreateSelfSigned() (tls.Certificate, error) {
	dir := "/etc/lxproto"
	certPath := filepath.Join(dir, "selfsigned-cert.pem")
	keyPath := filepath.Join(dir, "selfsigned-key.pem")
	if cert, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		warnCertExpiry(cert)
		return cert, nil
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(time.Now().Unix()),
		Subject:      pkix.Name{CommonName: "LXProto"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if os.MkdirAll(dir, 0755) == nil {
		os.WriteFile(certPath, certPEM, 0644)
		os.WriteFile(keyPath, keyPEM, 0600)
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

func warnCertExpiry(cert tls.Certificate) {
	if len(cert.Certificate) == 0 {
		return
	}
	if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
		days := int(time.Until(leaf.NotAfter).Hours() / 24)
		if days < 15 {
			log.Printf("AVISO: certificado TLS vence em %d dias (%s)", days, leaf.NotAfter.Format("2006-01-02"))
		}
	}
}

func loadCert(l Listener) (tls.Certificate, error) {
	if l.CertFile != "" && l.KeyFile != "" {
		cert, err := tls.LoadX509KeyPair(l.CertFile, l.KeyFile)
		if err == nil {
			warnCertExpiry(cert)
		}
		return cert, err
	}
	return loadOrCreateSelfSigned()
}

func handle(conn net.Conn, l Listener) {
	select {
	case connSem <- struct{}{}:
		defer func() { <-connSem }()
	default:
		conn.Close()
		return
	}
	defer conn.Close()
	ip, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	if ip != "" && !acquireIP(ip) {
		log.Printf("limite por IP atingido: %s", ip)
		return
	}
	if ip != "" {
		defer releaseIP(ip)
	}
	active.Add(1)
	totalConns.Add(1)
	defer active.Add(-1)
	sshPort := l.SSHPort
	if sshPort == 0 {
		sshPort = 22
	}
	msg := l.Message
	if msg == "" {
		msg = "LXProto"
	}
	// Le o payload HTTP inicial (se houver) e responde 101.
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(conn)
	headers := map[string]string{}
	first, err := br.Peek(4)
	if err == nil && (strings.HasPrefix(string(first), "GET ") || strings.HasPrefix(string(first), "POST") || strings.HasPrefix(string(first), "CONN") || strings.HasPrefix(string(first), "HEAD")) {
		total := 0
		for i := 0; i < 64; i++ {
			line, err := br.ReadString('\n')
			total += len(line)
			if total > 64<<10 {
				return
			}
			if k, v, ok := strings.Cut(line, ":"); ok {
				headers[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
			}
			if err != nil || line == "\r\n" || line == "\n" {
				break
			}
		}
		if !checkAuth(headers) {
			fmt.Fprintf(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"LXProto\"\r\nContent-Length: 0\r\n\r\n")
			return
		}
		if _, err := fmt.Fprintf(conn, "HTTP/1.1 101 %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", msg); err != nil {
			return
		}
	}
	conn.SetReadDeadline(time.Time{})
	upstream, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", sshPort), 10*time.Second)
	if err != nil {
		log.Printf("upstream ssh %d: %v", sshPort, err)
		return
	}
	defer upstream.Close()
	if modeName(l) == "bhttp" && isBHTTP(headers) {
		relayBHTTP(conn, br, upstream)
		return
	}
	done := make(chan struct{}, 2)
	go func() { coalesceCopy(upstream, br, &bytesUp); upstream.Close(); conn.Close(); done <- struct{}{} }()
	go func() { coalesceCopy(conn, upstream, &bytesDown); conn.Close(); upstream.Close(); done <- struct{}{} }()
	<-done
}

func serve(l Listener) error {
	if strings.EqualFold(l.Mode, "xhttp") {
		return serveXHTTP(l)
	}
	host := l.Host
	if host == "" {
		host = "0.0.0.0"
	}
	addr := fmt.Sprintf("%s:%d", host, l.Port)
	var ln net.Listener
	var err error
	if l.SSL {
		var cert tls.Certificate
		if l.CertFile != "" && l.KeyFile != "" {
			cert, err = tls.LoadX509KeyPair(l.CertFile, l.KeyFile)
		} else {
			cert, err = loadCert(l)
		}
		if err != nil {
			return err
		}
		ln, err = tls.Listen("tcp", addr, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	} else {
		ln, err = net.Listen("tcp", addr)
	}
	if err != nil {
		return err
	}
	trackListener(ln)
	log.Printf("LXProto escutando %s modo=%s ssl=%v ssh=%d", addr, modeName(l), l.SSL, l.SSHPort)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if shuttingDown.Load() {
				return nil
			}
			return err
		}
		go handle(conn, l)
	}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "dnstt" {
		runDNSTT(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "slowdns-hc" {
		runSlowDNSHC(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "slowdns-openproto" {
		runOpenProto(os.Args[2:])
		return
	}
	configPath := flag.String("config", "/etc/lxproto/config.json", "arquivo de configuracao")
	showVersion := flag.Bool("version", false, "mostra a versao")
	flag.Parse()
	if *showVersion {
		fmt.Println("LXProto", version)
		return
	}
	data, err := os.ReadFile(*configPath)
	if err != nil {
		log.Fatal(err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		log.Fatal(err)
	}
	if !cfg.Proxy.Enabled {
		log.Fatal("proxy.enabled=false no config")
	}
	if len(cfg.Proxy.Listen) == 0 {
		log.Fatal("nenhum listener em proxy.listen")
	}
	setAuth(cfg.Server.Auth)
	go writeStats(cfg.Server.StatsFile)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sig
		log.Printf("encerrando com calma: fechando listeners, aguardando conexoes...")
		shuttingDown.Store(true)
		listenersMu.Lock()
		for _, ln := range listeners {
			ln.Close()
		}
		listenersMu.Unlock()
		deadline := time.Now().Add(10 * time.Second)
		for active.Load() > 0 && time.Now().Before(deadline) {
			time.Sleep(200 * time.Millisecond)
		}
		log.Printf("encerrado (conexoes restantes: %d)", active.Load())
		os.Exit(0)
	}()
	// Listener que falha (ex.: certificado XHTTP ausente) nao derruba os outros.
	done := make(chan struct{}, len(cfg.Proxy.Listen))
	for _, l := range cfg.Proxy.Listen {
		go func(l Listener) {
			if err := serve(l); err != nil {
				log.Printf("listener %s:%d (%s) desativado: %v", l.Host, l.Port, modeName(l), err)
			}
			done <- struct{}{}
		}(l)
	}
	for range cfg.Proxy.Listen {
		<-done
	}
	if shuttingDown.Load() {
		return
	}
	log.Fatal("todos os listeners encerraram")
}

func modeName(l Listener) string {
	if l.Mode == "" {
		if l.SSL {
			return "ssl"
		}
		return "payload"
	}
	return strings.ToLower(l.Mode)
}

// serveXHTTP: SSH_XHTTP v2 sobre TLS/HTTP2, compativel com LumeX.
// Exige certificado valido para o dominio/SNI em producao.
func serveXHTTP(l Listener) error {
	host := l.Host
	if host == "" {
		host = "0.0.0.0"
	}
	sshPort := l.SSHPort
	if sshPort == 0 {
		sshPort = 22
	}
	cert, err := loadCert(l)
	if err != nil {
		return err
	}
	target := fmt.Sprintf("127.0.0.1:%d", sshPort)
	if err := validateLoopbackTarget(target); err != nil {
		return err
	}
	handler := newXHTTPServer(xhttpConfig{target: target})
	srv := &http.Server{
		Addr:              fmt.Sprintf("%s:%d", host, l.Port),
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    64 << 10,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
			NextProtos:   []string{"h2"},
		},
	}
	trackListener(srv)
	log.Printf("LXProto XHTTP escutando %s ssh=%d", srv.Addr, sshPort)
	err = srv.ListenAndServeTLS("", "")
	if shuttingDown.Load() {
		return nil
	}
	return err
}
