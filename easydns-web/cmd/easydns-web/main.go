// Command easydns-web serves the EasyDNS web panel mockup.
//
// The mockup shows every planned screen with fixed sample data; it does not
// connect to an EasyDNS server and never changes anything. The api.Backend
// interface is the seam where a REST client for /api/v1 will be plugged in.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"git.linuxiarz.pl/gru/easydns-web/internal/mock"
	"git.linuxiarz.pl/gru/easydns-web/internal/web"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8054", "address to listen on (loopback by default)")
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	now := time.Now
	h, err := web.New(mock.New(now()), log, now)
	if err != nil {
		log.Error("start", "err", err)
		os.Exit(1)
	}
	if host, _, err := net.SplitHostPort(*listen); err == nil {
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			log.Warn("the mockup has no authentication; keep it on a loopback address", "listen", *listen)
		}
	}
	srv := &http.Server{
		Addr: *listen, Handler: h,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 32 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Info("EasyDNS web mockup", "url", "http://"+*listen)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("serve", "err", err)
		os.Exit(1)
	}
}
