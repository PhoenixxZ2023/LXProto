package main

// SlowDNS embutido: o binario DNSTT oficial vai dentro do lxproto-server
// (go:embed) e roda com "lxproto-server dnstt <args>".
import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

func runEmbedded(name string, bin []byte, args []string) {
	if len(bin) == 0 {
		fmt.Fprintln(os.Stderr, "SlowDNS nao embutido nesta arquitetura")
		os.Exit(1)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(bin))[:16]
	dir := filepath.Join(os.TempDir(), "lxproto-"+sum)
	path := filepath.Join(dir, name)
	if _, err := os.Stat(path); err != nil {
		if err := os.MkdirAll(dir, 0755); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, bin, 0755); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Rename(tmp, path)
	}
	// Substitui o processo pelo DNSTT (sinais e exit code diretos).
	if err := syscall.Exec(path, append([]string{path}, args...), os.Environ()); err != nil {
		cmd := exec.Command(path, args...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				os.Exit(ee.ExitCode())
			}
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}

func runDNSTT(args []string)     { runEmbedded("lxproto-dnstt", dnsttBinary, args) }
func runOpenProto(args []string) { runEmbedded("slowdns-openproto", openprotoBinary, args) }
