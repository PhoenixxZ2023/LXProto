// XHTTP transport compativel com LumeX SSH_XHTTP v2.
//
// The client sends ordered upload frames and one long-lived download stream
// as HTTP/2 POST requests protected by TLS. This server joins those requests
// into one TCP stream to the local SSH service.
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	headerSID            = "x-http-sid"
	headerMode           = "x-http-mode"
	headerSequence       = "x-http-seq"
	headerVersion        = "x-http-version"
	headerDownloadACK    = "x-http-download-ack"
	headerDownloadFormat = "x-http-download-format"
	headerUploadACK      = "x-http-ack"
	protocolVersion      = "2"
	downloadPrefix       = ":\r\n\r\n"

	maxUploadBody       = 1 << 20
	maxPendingUpload    = 8 << 20
	maxRetainedDownload = 16 << 20
	maxSequenceGap      = 1024
	downloadChunkSize   = 256 << 10
)

type xhttpConfig struct {
	target         string
	allowedHosts   map[string]struct{}
	sessionTimeout time.Duration
	maxSessions    int
	logger         *log.Logger
	dial           func(string) (net.Conn, error)
}

type xhttpServer struct {
	config   xhttpConfig
	mu       sync.Mutex
	sessions map[string]*xhttpSession
	ipCount  map[string]int
	closed   chan struct{}
	close    sync.Once
	wait     sync.WaitGroup
}

func newXHTTPServer(cfg xhttpConfig) *xhttpServer {
	if cfg.target == "" {
		cfg.target = "127.0.0.1:22"
	}
	if cfg.sessionTimeout <= 0 {
		cfg.sessionTimeout = 2 * time.Minute
	}
	if cfg.maxSessions <= 0 {
		cfg.maxSessions = 512
	}
	if cfg.logger == nil {
		cfg.logger = log.Default()
	}
	if cfg.dial == nil {
		dialer := net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		cfg.dial = func(address string) (net.Conn, error) {
			conn, err := dialer.Dial("tcp", address)
			if tcp, ok := conn.(*net.TCPConn); err == nil && ok {
				_ = tcp.SetNoDelay(true)
			}
			return conn, err
		}
	}
	s := &xhttpServer{config: cfg, sessions: make(map[string]*xhttpSession), ipCount: make(map[string]int), closed: make(chan struct{})}
	s.wait.Add(1)
	go s.cleanupLoop()
	return s
}

func normalizeHost(value string) string {
	value = strings.TrimSpace(strings.ToLower(value))
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	return strings.Trim(value, "[]")
}

func parseAllowedHosts(value string) map[string]struct{} {
	hosts := make(map[string]struct{})
	for _, item := range strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == '#' || r == ';' || r == ' ' || r == '\t'
	}) {
		if host := normalizeHost(item); host != "" {
			hosts[host] = struct{}{}
		}
	}
	return hosts
}

func validSID(value string) bool {
	if len(value) < 16 || len(value) > 128 {
		return false
	}
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

func shortSID(sid string) string {
	if len(sid) > 8 {
		return sid[:8]
	}
	return sid
}

func (s *xhttpServer) getSession(sid, ip string) (*xhttpSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.closed:
		return nil, net.ErrClosed
	default:
	}
	if current := s.sessions[sid]; current != nil {
		current.touch()
		return current, nil
	}
	if len(s.sessions) >= s.config.maxSessions {
		return nil, errors.New("too many xhttp sessions")
	}
	if ip != "" && s.ipCount[ip] >= 32 {
		return nil, errors.New("too many xhttp sessions for this ip")
	}
	target, err := s.config.dial(s.config.target)
	if err != nil {
		return nil, err
	}
	current := newXHTTPSession(sid, target)
	current.ip = ip
	s.sessions[sid] = current
	if ip != "" {
		s.ipCount[ip]++
	}
	s.config.logger.Printf("SSH_XHTTP session %s opened -> %s", shortSID(sid), s.config.target)
	return current, nil
}

func (s *xhttpServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.TLS == nil || r.ProtoMajor != 2 {
		http.Error(w, "SSH_XHTTP requires TLS and HTTP/2", http.StatusHTTPVersionNotSupported)
		return
	}
	if len(s.config.allowedHosts) > 0 {
		if _, ok := s.config.allowedHosts[normalizeHost(r.Host)]; !ok {
			http.Error(w, "invalid xhttp host", http.StatusMisdirectedRequest)
			return
		}
	}
	sid := r.Header.Get(headerSID)
	if !validSID(sid) {
		http.Error(w, "invalid xhttp session", http.StatusBadRequest)
		return
	}
	mode := strings.ToLower(r.Header.Get(headerMode))
	if mode != "upload" && mode != "download" && mode != "ack" {
		http.Error(w, "invalid xhttp mode", http.StatusBadRequest)
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	current, err := s.getSession(sid, ip)
	if err != nil {
		s.config.logger.Printf("SSH_XHTTP session %s target unavailable: %v", shortSID(sid), err)
		http.Error(w, "SSH target unavailable", http.StatusBadGateway)
		return
	}
	current.touch()
	w.Header().Set(headerVersion, protocolVersion)
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.Header().Set("Pragma", "no-cache")

	switch mode {
	case "upload":
		s.handleUpload(w, r, current)
	case "download":
		s.handleDownload(w, r, current)
	case "ack":
		s.handleACK(w, r, current)
	}
}

func parseUintHeader(r *http.Request, name string, required bool) (uint64, error) {
	value := r.Header.Get(name)
	if value == "" && !required {
		return 0, nil
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid %s", name)
	}
	return parsed, nil
}

func (s *xhttpServer) handleUpload(w http.ResponseWriter, r *http.Request, current *xhttpSession) {
	sequence, err := parseUintHeader(r, headerSequence, true)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxUploadBody+1))
	if err != nil || len(body) > maxUploadBody {
		http.Error(w, "invalid xhttp upload body", http.StatusRequestEntityTooLarge)
		return
	}
	if ack, err := parseUintHeader(r, headerDownloadACK, false); err == nil && r.Header.Get(headerDownloadACK) != "" {
		current.acknowledgeDownload(ack)
	}
	uploadACK, err := current.writeUpload(sequence, body)
	if err != nil {
		http.Error(w, "xhttp upload failed", http.StatusBadGateway)
		return
	}
	w.Header().Set(headerUploadACK, strconv.FormatUint(uploadACK, 10))
	w.Header().Set(headerDownloadACK, strconv.FormatUint(current.downloadACK(), 10))
	w.WriteHeader(http.StatusOK)
}

func (s *xhttpServer) handleACK(w http.ResponseWriter, r *http.Request, current *xhttpSession) {
	ack, err := parseUintHeader(r, headerDownloadACK, true)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	current.acknowledgeDownload(ack)
	w.Header().Set(headerDownloadACK, strconv.FormatUint(ack, 10))
	w.WriteHeader(http.StatusOK)
}

func (s *xhttpServer) handleDownload(w http.ResponseWriter, r *http.Request, current *xhttpSession) {
	start, err := parseUintHeader(r, headerDownloadACK, false)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if r.Header.Get(headerDownloadACK) != "" {
		current.acknowledgeDownload(start)
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Content-Encoding", "identity")
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Set(headerDownloadFormat, "frame")
	w.WriteHeader(http.StatusOK)
	if _, err := io.WriteString(w, downloadPrefix); err != nil {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		return
	}
	flusher.Flush()
	for sequence := start; ; sequence++ {
		payload, err := current.waitDownload(r.Context(), sequence)
		if err != nil {
			return
		}
		var header [12]byte
		binary.BigEndian.PutUint64(header[:8], sequence)
		binary.BigEndian.PutUint32(header[8:], uint32(len(payload)))
		if _, err := w.Write(header[:]); err != nil {
			return
		}
		if len(payload) > 0 {
			if _, err := w.Write(payload); err != nil {
				return
			}
		}
		flusher.Flush()
		current.touch()
	}
}

func (s *xhttpServer) cleanupLoop() {
	defer s.wait.Done()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case now := <-ticker.C:
			s.mu.Lock()
			for sid, current := range s.sessions {
				if now.Sub(current.lastActivity()) > s.config.sessionTimeout {
					if current.ip != "" && s.ipCount[current.ip] > 0 {
						s.ipCount[current.ip]--
					}
					delete(s.sessions, sid)
					current.Close()
				}
			}
			s.mu.Unlock()
		case <-s.closed:
			return
		}
	}
}

func (s *xhttpServer) Close() {
	s.close.Do(func() {
		close(s.closed)
		s.mu.Lock()
		for sid, current := range s.sessions {
			delete(s.sessions, sid)
			current.Close()
		}
		s.mu.Unlock()
	})
	s.wait.Wait()
}

type xhttpSession struct {
	sid    string
	ip     string
	target net.Conn
	done   chan struct{}

	uploadMu      sync.Mutex
	uploadNext    uint64
	uploadPending map[uint64][]byte
	uploadBytes   int

	downloadMu     sync.Mutex
	downloadNext   uint64
	downloadAcked  uint64
	downloadFrames map[uint64][]byte
	downloadBytes  int
	downloadSignal chan struct{}
	downloadClosed bool
	downloadErr    error

	lastSeenMu sync.Mutex
	lastSeen   time.Time
	closeOnce  sync.Once
}

func newXHTTPSession(sid string, target net.Conn) *xhttpSession {
	current := &xhttpSession{
		sid:            sid,
		target:         target,
		done:           make(chan struct{}),
		uploadPending:  make(map[uint64][]byte),
		downloadFrames: make(map[uint64][]byte),
		downloadSignal: make(chan struct{}),
		lastSeen:       time.Now(),
	}
	go current.readTarget()
	return current
}

func (current *xhttpSession) touch() {
	current.lastSeenMu.Lock()
	current.lastSeen = time.Now()
	current.lastSeenMu.Unlock()
}

func (current *xhttpSession) lastActivity() time.Time {
	current.lastSeenMu.Lock()
	defer current.lastSeenMu.Unlock()
	return current.lastSeen
}

func (current *xhttpSession) signalDownloadLocked() {
	close(current.downloadSignal)
	current.downloadSignal = make(chan struct{})
}

func (current *xhttpSession) readTarget() {
	buffer := make([]byte, downloadChunkSize)
	for {
		count, err := current.target.Read(buffer)
		if count > 0 {
			payload := append([]byte(nil), buffer[:count]...)
			current.downloadMu.Lock()
			if current.downloadBytes+len(payload) > maxRetainedDownload {
				current.downloadClosed = true
				current.downloadErr = errors.New("xhttp download buffer limit exceeded")
				current.signalDownloadLocked()
				current.downloadMu.Unlock()
				current.Close()
				return
			}
			sequence := current.downloadNext
			current.downloadNext++
			current.downloadFrames[sequence] = payload
			current.downloadBytes += len(payload)
			current.signalDownloadLocked()
			current.downloadMu.Unlock()
			current.touch()
		}
		if err != nil {
			current.downloadMu.Lock()
			current.downloadClosed = true
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				current.downloadErr = err
			}
			current.signalDownloadLocked()
			current.downloadMu.Unlock()
			return
		}
	}
}

func (current *xhttpSession) writeUpload(sequence uint64, payload []byte) (uint64, error) {
	current.uploadMu.Lock()
	defer current.uploadMu.Unlock()
	if sequence < current.uploadNext {
		return current.uploadNext, nil
	}
	if sequence-current.uploadNext > maxSequenceGap {
		return current.uploadNext, errors.New("xhttp upload sequence gap too large")
	}
	if _, exists := current.uploadPending[sequence]; !exists {
		if current.uploadBytes+len(payload) > maxPendingUpload {
			return current.uploadNext, errors.New("xhttp upload buffer limit exceeded")
		}
		current.uploadPending[sequence] = append([]byte(nil), payload...)
		current.uploadBytes += len(payload)
	}
	for {
		chunk, exists := current.uploadPending[current.uploadNext]
		if !exists {
			return current.uploadNext, nil
		}
		delete(current.uploadPending, current.uploadNext)
		current.uploadBytes -= len(chunk)
		if len(chunk) > 0 {
			if err := writeAll(current.target, chunk); err != nil {
				return current.uploadNext, err
			}
		}
		current.uploadNext++
		current.touch()
	}
}

func (current *xhttpSession) acknowledgeDownload(next uint64) {
	current.downloadMu.Lock()
	if next > current.downloadAcked {
		current.downloadAcked = next
		for sequence, payload := range current.downloadFrames {
			if sequence < next {
				delete(current.downloadFrames, sequence)
				current.downloadBytes -= len(payload)
			}
		}
	}
	current.downloadMu.Unlock()
	current.touch()
}

func (current *xhttpSession) downloadACK() uint64 {
	current.downloadMu.Lock()
	defer current.downloadMu.Unlock()
	return current.downloadAcked
}

func (current *xhttpSession) waitDownload(ctx context.Context, sequence uint64) ([]byte, error) {
	for {
		current.downloadMu.Lock()
		if payload, exists := current.downloadFrames[sequence]; exists {
			out := append([]byte(nil), payload...)
			current.downloadMu.Unlock()
			return out, nil
		}
		if current.downloadClosed {
			err := current.downloadErr
			if err == nil {
				err = io.EOF
			}
			current.downloadMu.Unlock()
			return nil, err
		}
		signal := current.downloadSignal
		current.downloadMu.Unlock()
		select {
		case <-signal:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-current.done:
			return nil, net.ErrClosed
		}
	}
}

func (current *xhttpSession) Close() {
	current.closeOnce.Do(func() {
		close(current.done)
		_ = current.target.Close()
		current.downloadMu.Lock()
		current.downloadClosed = true
		current.signalDownloadLocked()
		current.downloadMu.Unlock()
	})
}

func writeAll(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		count, err := writer.Write(data)
		if err != nil {
			return err
		}
		if count <= 0 {
			return io.ErrShortWrite
		}
		data = data[count:]
	}
	return nil
}

func validateLoopbackTarget(address string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid target %q: %w", address, err)
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return fmt.Errorf("invalid target port %q", port)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("target must be a loopback address, got %q", address)
	}
	return nil
}
