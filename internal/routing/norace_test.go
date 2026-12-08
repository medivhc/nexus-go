//go:build !race

package routing

// raceDetectorEnabled reports whether this test binary was built with
// -race. See race_test.go for why Entry tests skip under -race.
const raceDetectorEnabled = false
