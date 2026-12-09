package routing

import (
	"context"
	"net"
	"testing"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/observe"
)

// TestObserveEngineEvents (M12): Explain records a route decision,
// Resolve records a DNS event, Publish records a service-health
// event, and a successful SetRule records one rule change.
func TestObserveEngineEvents(t *testing.T) {
	peer := testDevice(t, "nu-sh-1217", "10.144.144.66:4433")
	s, self, _ := testStore(t, "xc-pc-linux", peer)
	rec := observe.NewRecorder(nil, 0)
	e := NewEngine(s.Dir(), s, self, nil)
	e.Observe = rec

	// Publish on a listening port: the app-layer probe passes
	// (Publish refuses a port nothing listens on, 遗留 15) and
	// records a service-health event with the measured latency (R119).
	ln, err := net.Listen("tcp", "127.0.0.1:18991")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := e.Publish(core.Service{Name: "demo.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "tcp", Port: 18991}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	health := rec.EventsOf("service-health")
	if len(health) != 1 {
		t.Fatalf("service-health events = %d, want 1", len(health))
	}
	hev := health[0].Event.(observe.ServiceHealthEvent)
	if hev.Service != "demo.xc-pc-linux.internal" || hev.Health != "ok" || hev.Port != 18991 {
		t.Fatalf("service-health event = %+v", hev)
	}

	// Resolve: one DNS event (R106), result carries the peer address.
	if _, err := e.Resolve("nu-sh-1217.internal"); err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	dns := rec.EventsOf("dns")
	if len(dns) != 1 {
		t.Fatalf("dns events = %d, want 1", len(dns))
	}
	dev := dns[0].Event.(observe.DNSEvent)
	if dev.Name != "nu-sh-1217.internal" || dev.Source != "internal" || dev.Status != "ok" {
		t.Fatalf("dns event = %+v", dev)
	}
	if dev.Result != "10.144.144.66:4433" {
		t.Fatalf("dns result = %q, want the peer address", dev.Result)
	}

	// Explain: one route-decision event (G05).
	if _, err := e.Explain("demo.nu-sh-1217.internal"); err != nil {
		t.Fatalf("Explain: %v", err)
	}
	decisions := rec.EventsOf("route-decision")
	if len(decisions) != 1 {
		t.Fatalf("route-decision events = %d, want 1", len(decisions))
	}
	dec := decisions[0].Event.(observe.RouteDecision)
	if dec.Destination != "demo.nu-sh-1217.internal" || dec.Action != "direct" || dec.MatchedRule == "" {
		t.Fatalf("route-decision event = %+v", dec)
	}

	// ExplainProbed with no dialer records exactly once more (no
	// double record from the Explain it wraps).
	if _, err := e.ExplainProbed(context.Background(), "demo.nu-sh-1217.internal"); err != nil {
		t.Fatalf("ExplainProbed: %v", err)
	}
	if got := len(rec.EventsOf("route-decision")); got != 2 {
		t.Fatalf("route-decision events = %d, want 2 (Explain + ExplainProbed)", got)
	}

	// SetRule applies in V1 (m5 rule engine): a successful
	// application records exactly one rule-change event.
	if v, err := e.SetRule(Rule{Domain: "example.com", Action: ActionBlock, Priority: 10}); err != nil {
		t.Fatalf("SetRule: %v", err)
	} else if v == 0 {
		t.Fatalf("SetRule version = 0, want >= 1")
	}
	if got := len(rec.EventsOf("rule-change")); got != 1 {
		t.Fatalf("rule-change events = %d, want 1 (applied, not attempted)", got)
	}
}

// TestObserveDialServiceLocal (M12): a local DialService records one
// outbound service connection with exit "local".
func TestObserveDialServiceLocal(t *testing.T) {
	s, self, _ := testStore(t, "xc-pc-linux")
	rec := observe.NewRecorder(nil, 0)
	e := NewEngine(s.Dir(), s, self, nil)
	e.Observe = rec

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	if err := e.Publish(core.Service{Name: "demo.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "tcp", Port: port}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	// Publish recorded a service-health ok event; drop it so the
	// counts below only cover the dial.
	rec2 := observe.NewRecorder(nil, 0)
	e.Observe = rec2
	conn, err := e.DialService(context.Background(), "demo.xc-pc-linux.internal", port, "tcp")
	if err != nil {
		t.Fatalf("DialService local: %v", err)
	}
	_ = conn.Close()
	events := rec2.EventsOf("connection")
	if len(events) != 1 {
		t.Fatalf("connection events = %d, want 1", len(events))
	}
	ev := events[0].Event.(observe.ConnectionEvent)
	if ev.Kind != "service" || ev.Direction != "out" || ev.Status != "ok" {
		t.Fatalf("connection event = %+v", ev)
	}
	if ev.Exit != "local" || ev.Service != "demo.xc-pc-linux.internal" {
		t.Fatalf("connection event = %+v, want exit local for a local service", ev)
	}
}
