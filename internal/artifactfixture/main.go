// A loopback-only process fixture using the standard relay and CP heartbeat.
// This is not a deployment tool and cannot bind or contact a non-loopback host.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/buzzmean/veliq/core/controlclient"
	"github.com/buzzmean/veliq/core/security"
	"github.com/buzzmean/veliq/core/transport"
	"github.com/buzzmean/veliq/services/relay"
	"io"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"
)

var variant = "fixture"

type configuration struct {
	Address, Node, CP, CA, Cert, Key, Heartbeat string
	Trust                                       map[string]string
}

func main() {
	path := flag.String("config", "", "owned loopback fixture configuration")
	flag.Parse()
	fail := func() {
		_, _, line, _ := runtime.Caller(1)
		fmt.Fprintln(os.Stderr, "fixture_stage_line", line)
		os.Exit(1)
	}
	b, e := os.ReadFile(*path)
	if e != nil {
		fail()
	}
	var c configuration
	if security.Parse(b, &c) != nil {
		fail()
	}
	address, e := netip.ParseAddrPort(c.Address)
	u, f := url.Parse(c.CP)
	if f != nil || u == nil {
		fail()
	}
	ip, g := netip.ParseAddr(u.Hostname())
	if e != nil || !address.Addr().IsLoopback() || address.Port() == 0 || f != nil || g != nil || !ip.IsLoopback() || u.Scheme != "https" || !security.FleetNodeID(c.Node) {
		fail()
	}
	keys := map[string]ed25519.PublicKey{}
	for id, raw := range c.Trust {
		k, e := security.DecodePublicKey(raw)
		if e != nil {
			fail()
		}
		keys[id] = k
	}
	t, e := transport.TLS(c.Cert, c.Key, c.CA, true)
	if e != nil {
		fail()
	}
	gate, e := relay.NewFleetAdmission(c.Node, keys)
	if e != nil {
		fail()
	}
	r, e := relay.Listen(c.Address, relay.Config{TLS: t, TicketVerifier: security.NewTicketVerifier(keys, c.Node), Fleet: gate, MaxSessions: 8, MaxFlows: 64})
	if e != nil {
		fail()
	}
	defer r.Close()
	http, e := controlclient.HTTPSClient(c.CA)
	if e != nil {
		fail()
	}
	cp := &controlclient.Client{BaseURL: c.CP, HTTP: http}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(500 * time.Millisecond)
		defer tick.Stop()
		for {
			now := time.Now().UTC()
			load, valid := r.FleetSample(now)
			req, cancel := context.WithTimeout(ctx, 2*time.Second)
			policy, e := cp.FleetHeartbeat(req, security.FleetHeartbeat{ID: c.Node, Sequence: uint64(now.UnixNano()), AppliedVersion: gate.Version(), Sampled: valid, Used: load}, c.Heartbeat)
			cancel()
			if e == nil {
				_ = gate.Apply(policy, time.Now())
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"ready": variant})
	if os.Getenv("VELIQ_FIXTURE_SYSTEMD") == "1" {
		c := make(chan os.Signal, 1)
		signal.Notify(c, syscall.SIGTERM, os.Interrupt)
		<-c
		signal.Stop(c)
	} else {
		_, _ = io.Copy(io.Discard, os.Stdin)
	}
	stop()
	<-done
}
