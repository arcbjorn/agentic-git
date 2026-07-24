package main

import "testing"

// The status table's labels are what a human reads during an incident, and the
// ordering between NEVER and STALE is load-bearing: a mirror that has never
// succeeded is also stale, so testing staleness first makes NEVER unreachable
// and reports a mirror that never worked as merely out of date.
func TestStatusState(t *testing.T) {
	cases := []struct {
		name string
		line statusLine
		want string
	}{
		{
			name: "never synced",
			line: statusLine{Stale: true},
			want: "NEVER",
		},
		{
			name: "synced once, now aged out",
			line: statusLine{LastSuccess: "2026-07-20T10:00:00Z", Stale: true, Healthy: true},
			want: "STALE",
		},
		{
			name: "fresh",
			line: statusLine{LastSuccess: "2026-07-24T10:00:00Z", Healthy: true},
			want: "ok",
		},
		{
			name: "failing after a past success",
			line: statusLine{LastSuccess: "2026-07-24T09:00:00Z", Failures: 3},
			want: "FAILING",
		},
		{
			name: "native repo present",
			line: statusLine{Native: true, Healthy: true},
			want: "native",
		},
		{
			name: "native repo not created",
			line: statusLine{Native: true},
			want: "MISSING",
		},
		{
			// A native repo never syncs, so staleness must not leak into its
			// label even if the field is set.
			name: "native is never stale",
			line: statusLine{Native: true, Healthy: true, Stale: true},
			want: "native",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := statusState(tc.line); got != tc.want {
				t.Errorf("statusState = %q, want %q", got, tc.want)
			}
		})
	}
}
