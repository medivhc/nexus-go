package mobile

import (
	"sync"
	"testing"
)

// TestNodeConcurrentAccess reproduces the I5 wave B review Major
// (M-1) and acceptance Major (M-A1): mobile.Node had no
// synchronization while the Kotlin side calls one Node from the UI
// thread, a probe thread, WorkManager and the VpnService. Eight
// goroutines hammer the mixed read/write API; under -race the old
// code reports WARNING: DATA RACE (SetPowerMode write-write at
// node.go:101, plus State/Summary torn reads). With the mutex the
// test must pass -race -count=10.
func TestNodeConcurrentAccess(t *testing.T) {
	n := NewNode()
	n.Start()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				switch (i + id) % 8 {
				case 0:
					_ = n.SetPowerMode(i % 3)
				case 1:
					n.OnTransportUp()
				case 2:
					n.OnTransportDown()
				case 3:
					n.RecordProbe(i%2 == 0, int64(i))
				case 4:
					_ = n.State()
					_ = n.StateName()
					_ = n.Summary()
				case 5:
					_ = n.ApplyPolicy(`[{"app":"com.example.browser","action":"via","via_target":"exit:xc-pc-linux","priority":10}]`, int64(1000+i))
				case 6:
					_ = n.SetAppExit("com.example.app", "xc-pc-linux")
					_ = n.AppExitFor("com.example.app", "")
					_ = n.AppExitsJSON()
				case 7:
					n.Stop()
					n.Start()
				}
			}
		}(g)
	}
	wg.Wait()
	// The node must still be usable after the storm: a fresh
	// probe on a live transport reports connected.
	n.Start()
	n.OnTransportUp()
	n.RecordProbe(true, 12)
	if n.State() != VpnConnected {
		t.Fatalf("after concurrent storm state = %s, want connected", n.StateName())
	}
}
