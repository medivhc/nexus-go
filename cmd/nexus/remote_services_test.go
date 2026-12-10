package main

import (
	"testing"

	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
)

// TestServiceFromProtoKeepsGroup (I5-E, F2): the CLI/daemon mirror of
// the directory service's serviceFromProto must carry the R159 group
// label — it is the only copy that fans out remote services, so
// dropping Group here blanked the GROUP column of `services --all`
// for every remote service (and the console's group cards, which
// read the same fan-out through the daemon's ListAllServices).
func TestServiceFromProtoKeepsGroup(t *testing.T) {
	got := serviceFromProto(&nexusv1.Service{
		Name: "api-xc", Device: "xc-pc-linux", Proto: "http", Port: 18085,
		Health: nexusv1.Health_HEALTH_OK, Group: "dev-stack",
	})
	if got.Group != "dev-stack" {
		t.Fatalf("Group = %q, want %q (name=%s device=%s port=%d)", got.Group, "dev-stack", got.Name, got.Device, got.Port)
	}
	if got.Name != "api-xc" || got.Device != "xc-pc-linux" || got.Proto != "http" || got.Port != 18085 {
		t.Fatalf("other fields lost in conversion: %+v", got)
	}
	// Nil and ungrouped services still convert cleanly.
	if got := serviceFromProto(nil); got.Group != "" || got.Name != "" {
		t.Fatalf("nil service = %+v, want zero value", got)
	}
	if got := serviceFromProto(&nexusv1.Service{Name: "plain", Device: "rk-e4", Proto: "tcp", Port: 22}); got.Group != "" {
		t.Fatalf("ungrouped service Group = %q, want empty", got.Group)
	}
}
