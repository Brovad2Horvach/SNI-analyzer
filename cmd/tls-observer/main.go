//go:build linux

// Command tls-observer is a passive Prometheus exporter for TLS ClientHello delivery.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"sni_analyzer/tls-observer/internal/capture"
	"sni_analyzer/tls-observer/internal/exporter"
	"sni_analyzer/tls-observer/internal/observer"
)

const (
	listen = "127.0.0.1:9819"
	batch  = 4096
)

func env(name string) (string, error) {
	v, ok := os.LookupEnv(name)
	if !ok {
		return "", fmt.Errorf("environment variable %s is not set", name)
	}
	return v, nil
}

func domain() (string, error) {
	v := os.Getenv("DOMAIN") // Empty enables automatic SNI labels.
	b := []byte(v)
	for i, c := range b {
		if c >= 0x80 {
			return "", errors.New("DOMAIN must be ASCII (use punycode)")
		}
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b), nil
}

func run(ctx context.Context) error {
	target, err := domain()
	if err != nil {
		return err
	}
	iface, err := env("INTERFACE")
	if err != nil {
		return err
	}
	addresses, err := env("ADDRESSES")
	if err != nil {
		return err
	}
	local, err := capture.ParseAddresses(addresses)
	if err != nil {
		return err
	}
	filter, err := capture.Filter(addresses)
	if err != nil {
		return err
	}
	dir := os.Getenv("GEO_DIR")
	if dir == "" {
		dir = "/var/lib/sni_analyzer-geo"
	}
	geo, err := exporter.OpenGeo(filepath.Join(dir, "asn.mmdb"), filepath.Join(dir, "city.mmdb"))
	if err != nil {
		return err
	}
	source, err := capture.OpenLive(iface, filter)
	if err != nil {
		return err
	}
	defer source.Close()

	metrics := exporter.New(geo)
	if err := metrics.SetMonitoringIPs(os.Getenv("MONITORING_IPS")); err != nil {
		return err
	}
	obs := observer.New(target, local, metrics.Emit, metrics.Skipped)
	obs.TrackProgress(metrics.Progress)
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", metrics.Handler())
	mux.Handle("/", metrics.Handler()) // the Python server answered on any path
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout: 30 * time.Second, MaxHeaderBytes: 1 << 14}
	failed := make(chan error, 1)
	go func() { failed <- server.Serve(listener) }()
	defer server.Close()

	start := time.Now()
	var tick time.Duration
	var previousDrops uint64
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-failed:
			return err
		default:
		}
		source.Wait(1000)
		for i := 0; i < batch; i++ {
			frame, err := source.Next()
			if err != nil {
				return err
			}
			if frame == nil {
				break
			}
			obs.Packet(frame, time.Since(start))
		}
		if now := time.Since(start); now >= tick {
			if drops, ok := source.Drops(); ok {
				if drops != previousDrops {
					obs.MarkLoss()
				}
				previousDrops = drops
				metrics.Drops.Set(float64(drops))
			}
			metrics.Pending.Set(float64(obs.Expire(now)))
			metrics.Tracking.Set(float64(obs.Tracking()))
			metrics.Heartbeat.SetToCurrentTime()
			tick = now + time.Second
		}
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		log.Fatal(err)
	}
}
