package mobile

// Background keep-alive and battery-optimization guidance (R143).
//
// The Go side owns the numbers (intervals, step text) so the
// behaviour is testable and identical wherever the app is built;
// the Kotlin side owns the Android APIs (ForegroundService,
// WorkManager, the battery-optimization intent), because those
// cannot be expressed from Go. Splitting it this way keeps the
// adapter free of Android framework imports, which gomobile
// cannot bind anyway.
//
// What the Kotlin side must do with these values (see
// android/app/src/main/.../KeepAlive.kt):
//   - run NexusVpnService as a foreground service with a persistent
//     notification (the intervals below are the watchdog cadence);
//   - schedule a WorkManager PeriodicWorkRequest at
//     KeepAliveWorkIntervalMin (15, the platform minimum) that
//     re-checks Node.State() and re-establishes the VPN if the OS
//     killed the service;
//   - on first run, show the battery-optimization guide
//     (BatteryOptimizationSteps) and fire the intent named by
//     BatteryOptimizationIntentAction.

// KeepAliveForegroundIntervalSec is how often the foreground
// service's watchdog re-checks the VPN state (R143).
func (n *Node) KeepAliveForegroundIntervalSec() int { return 60 }

// KeepAliveWorkIntervalMin is the WorkManager periodic interval
// (R143). 15 is the platform minimum; asking for less is silently
// clamped by the OS, so the adapter never pretends otherwise.
func (n *Node) KeepAliveWorkIntervalMin() int { return 15 }

// KeepAliveProbeIntervalSec is how often the foreground service
// re-probes DNS while connected, by power mode (R143/R155).
func (n *Node) KeepAliveProbeIntervalSec() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	switch n.powerMode {
	case PowerPerformance:
		return 10
	case PowerSaver:
		return 60
	default:
		return 30
	}
}

// BatteryOptimizationIntentAction is the Android Settings intent
// the app fires to ask the user to exempt Nexus from battery
// optimization (R143).
func (n *Node) BatteryOptimizationIntentAction() string {
	return "android.settings.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS"
}

// BatteryOptimizationSteps is the numbered guide shown on the
// keep-alive screen (R143). The vendor-specific path differs per
// OEM; the steps name the stock-Android path and warn about it.
func (n *Node) BatteryOptimizationSteps() string {
	return "1. Tap \"Allow background use\" below to open battery settings.\n" +
		"2. Choose \"Unrestricted\" (or \"Don't optimize\") for Nexus.\n" +
		"3. On some phones (Xiaomi, Huawei, Samsung) also allow \"Auto-start\" and lock Nexus in Recents, or the system will still kill the VPN in the background.\n" +
		"4. Come back here: the status below should read \"battery optimization ignored\"."
}

// BatteryOptimizationIgnored is a pure state bit the Kotlin side
// sets from PowerManager.isIgnoringBatteryOptimizations, so the
// UI and the keep-alive watchdog share one source of truth.
func (n *Node) SetBatteryOptimizationIgnored(ignored bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.batteryOptIgnored = ignored
}

// BatteryOptimizationIgnored reports the last value the Kotlin
// side set (false until the app checks).
func (n *Node) BatteryOptimizationIgnored() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.batteryOptIgnored
}
