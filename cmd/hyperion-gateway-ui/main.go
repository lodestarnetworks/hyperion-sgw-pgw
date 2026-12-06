package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gatewayui"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	listen := flag.String("listen", "127.0.0.1:8090", "browser console TCP address")
	fd := flag.Int("listen-fd", -1, "use an inherited TCP listener (local demo)")
	configs := flag.String("config-dir", "/etc/hyperion-gateway", "directory holding the four role YAML files")
	state := flag.String("state-dir", "./console-state", "private directory holding admin-password")
	cert := flag.String("tls-cert", "", "TLS certificate for HTTPS")
	key := flag.String("tls-key", "", "TLS private key for HTTPS")
	manager := flag.String("service-manager", "none", "restart control: none, systemd or systemd-user")
	bins := flag.String("bin-dir", "/usr/local/libexec/hyperion-gateway", "absolute directory of the installed gateway binaries, for controller state preflight")
	demo := flag.Bool("demo", false, "manage the isolated console-demo processes")
	flag.Parse()
	if (*cert == "") != (*key == "") {
		return errors.New("specify both -tls-cert and -tls-key")
	}
	listener, err := gatewayui.Listen(*listen, *fd, *cert != "")
	if err != nil {
		return err
	}
	defer listener.Close()
	opts := gatewayui.Options{ConfigDir: *configs, StateDir: *state, ServiceManager: *manager, BinDir: *bins}
	if *demo {
		if *fd < 3 || *manager != "none" || !listener.Addr().(*net.TCPAddr).IP.IsLoopback() {
			return errors.New("-demo requires the console demo launcher's inherited loopback listener")
		}
		restart, closeDemo, err := startDemo(*configs, *bins, *state)
		if err != nil {
			return err
		}
		defer closeDemo()
		opts.RestartRole = restart
	}
	handler, err := gatewayui.NewHandler(opts)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	scheme := "http"
	if *cert != "" {
		scheme = "https"
	}
	passwordPath, _ := filepath.Abs(filepath.Join(*state, "admin-password"))
	log.Printf("Hyperion SGW/PGW console %s://%s/ (operator password file %s)", scheme, listener.Addr(), passwordPath)
	if *cert != "" {
		err = server.ServeTLS(listener, *cert, *key)
	} else {
		err = server.Serve(listener)
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
