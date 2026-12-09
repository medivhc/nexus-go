package agent

import (
	"reflect"
	"testing"
)

// TestParseStepsCollapsesRedundantShC (obs 4): a goal line already
// written as `sh -c '<cmd>'` must not be wrapped again — the log
// showed `sh -c sh -c 'sleep 600'`. The collapse is exact: only a
// line tokenising to ["sh", "-c", cmd] loses its wrapper, and the
// inner command reaches the executor verbatim.
func TestParseStepsCollapsesRedundantShC(t *testing.T) {
	tests := []struct {
		name      string
		goal      string
		want      []any // argv for the single step
		wantShell string
	}{
		{
			name:      "single-quoted inner command collapses",
			goal:      "sh -c 'sleep 600'",
			want:      []any{"sh", "-c", "sleep 600"},
			wantShell: "sleep 600",
		},
		{
			name:      "double-quoted inner command collapses",
			goal:      `sh -c "echo hi"`,
			want:      []any{"sh", "-c", "echo hi"},
			wantShell: "echo hi",
		},
		{
			name:      "plain command is wrapped once",
			goal:      "sleep 600",
			want:      []any{"sh", "-c", "sleep 600"},
			wantShell: "sleep 600",
		},
		{
			name:      "sh -c with extra words keeps the wrapper",
			goal:      "sh -c sleep 600",
			want:      []any{"sh", "-c", "sh -c sleep 600"},
			wantShell: "sh -c sleep 600",
		},
		{
			name:      "unterminated quote keeps the wrapper",
			goal:      "sh -c 'sleep 600",
			want:      []any{"sh", "-c", "sh -c 'sleep 600"},
			wantShell: "sh -c 'sleep 600",
		},
		{
			name:      "other shells are not collapsed",
			goal:      "bash -c 'sleep 600'",
			want:      []any{"sh", "-c", "bash -c 'sleep 600'"},
			wantShell: "bash -c 'sleep 600'",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			steps, err := parseSteps(tc.goal)
			if err != nil {
				t.Fatal(err)
			}
			if len(steps) != 1 {
				t.Fatalf("got %d steps, want 1", len(steps))
			}
			if got := steps[0].Args["argv"]; !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("argv %v, want %v", got, tc.want)
			}
			if steps[0].Shell != tc.wantShell {
				t.Fatalf("Shell %q, want %q", steps[0].Shell, tc.wantShell)
			}
			if steps[0].Raw != tc.goal {
				t.Fatalf("Raw %q, want %q (the goal line as written)", steps[0].Raw, tc.goal)
			}
		})
	}
}

func TestSplitShellWords(t *testing.T) {
	tests := []struct {
		in   string
		want []string
		ok   bool
	}{
		{`sleep 600`, []string{"sleep", "600"}, true},
		{`sh -c 'sleep 600'`, []string{"sh", "-c", "sleep 600"}, true},
		{`sh -c "echo hi"`, []string{"sh", "-c", "echo hi"}, true},
		{`echo a\ b`, []string{"echo", "a b"}, true},
		{`echo 'a'"b"`, []string{"echo", "ab"}, true},
		{`echo ""`, []string{"echo", ""}, true},
		{`sh -c 'sleep 600`, nil, false},
		{`echo "unterminated`, nil, false},
		{`echo trailing\`, nil, false},
	}
	for _, tc := range tests {
		got, err := splitShellWords(tc.in)
		if tc.ok && err != nil {
			t.Errorf("%q: unexpected error %v", tc.in, err)
			continue
		}
		if !tc.ok && err == nil {
			t.Errorf("%q: want error, got %v", tc.in, got)
			continue
		}
		if tc.ok && !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%q: got %v, want %v", tc.in, got, tc.want)
		}
	}
}
