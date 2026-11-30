// Command liteagent is a minimal ssh-agent that serves private keys loaded
// from files, made primarily with litewitness in mind.
//
// liteagent supports whatever x/crypto/ssh/agent supports.
// (In particular, that includes ssh-mldsa-44 keys.)
package main

import (
	"context"
	"flag"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

var listenFlag = flag.String("listen", "litewitness.sock", "path of the unix socket to serve the ssh-agent protocol on")

func main() {
	var keyFiles []string
	flag.Func("key-file", "path to a PEM private key file (PKCS#8 or OpenSSH format) (can be repeated)", func(path string) error {
		keyFiles = append(keyFiles, path)
		return nil
	})
	flag.Parse()

	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))

	if len(keyFiles) == 0 {
		fatal("at least one -key-file is required")
	}
	keyring := agent.NewKeyring()
	for _, path := range keyFiles {
		data, err := os.ReadFile(path)
		if err != nil {
			fatal("reading key file", "path", path, "err", err)
		}
		key, err := ssh.ParseRawPrivateKey(data)
		if err != nil {
			fatal("parsing key file", "path", path, "err", err)
		}
		if err := keyring.Add(agent.AddedKey{PrivateKey: key}); err != nil {
			fatal("adding key to keyring", "path", path, "err", err)
		}
		s, err := ssh.NewSignerFromKey(key)
		if err != nil {
			fatal("loading key", "path", path, "err", err)
		}
		slog.Info("loaded key", "path", path, "type", s.PublicKey().Type(),
			"fingerprint", ssh.FingerprintSHA256(s.PublicKey()))
	}

	// Only the owner should be able to connect to the agent, like ssh-agent.
	syscall.Umask(0o077)
	l, err := net.Listen("unix", *listenFlag)
	if err != nil {
		fatal("listening", "err", err)
	}
	slog.Info("listening", "addr", *listenFlag)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		l.Close()
	}()

	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				slog.Info("shutting down")
				return
			}
			fatal("accepting connection", "err", err)
		}
		go func() {
			defer conn.Close()
			if err := agent.ServeAgent(keyring, conn); err != nil {
				slog.Debug("agent connection closed", "err", err)
			}
		}()
	}
}

func fatal(msg string, args ...any) {
	slog.Error(msg, args...)
	os.Exit(1)
}
