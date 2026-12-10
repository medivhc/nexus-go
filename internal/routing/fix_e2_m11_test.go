package routing

import (
	"strings"
	"testing"
)

// TestEntryControllerCanBeDisabled (I5-E2, m11): the field comment
// promises "" disables the external-controller, and withDefaults
// used to restore the 127.0.0.1:9090 default over it, so the
// controller could not be disabled through NewEntry at all (and the
// ControllerStatus() == nil branch was unreachable). The fix is in
// withDefaults, not the comment: "" now survives as "" — no
// external-controller line is rendered, and ControllerStatus()
// reports nil (not configured).
func TestEntryControllerCanBeDisabled(t *testing.T) {
	cfg := EntryConfig{ExternalController: ""}.withDefaults()
	if cfg.ExternalController != "" {
		t.Fatalf("withDefaults().ExternalController = %q, want \"\" (disabled)", cfg.ExternalController)
	}
	if yaml := renderEntryYAML(cfg, nil); strings.Contains(yaml, "external-controller") {
		t.Fatalf("rendered YAML names a controller for a disabled config:\n%s", yaml)
	}
	// The default is unchanged: DefaultEntryConfig still enables
	// 127.0.0.1:9090, and an explicit address still wins.
	if got := DefaultEntryConfig().ExternalController; got != "127.0.0.1:9090" {
		t.Fatalf("DefaultEntryConfig().ExternalController = %q, want 127.0.0.1:9090", got)
	}
	cfg = EntryConfig{ExternalController: "127.0.0.1:19999"}.withDefaults()
	if cfg.ExternalController != "127.0.0.1:19999" {
		t.Fatalf("withDefaults().ExternalController = %q, want the explicit address", cfg.ExternalController)
	}
}
