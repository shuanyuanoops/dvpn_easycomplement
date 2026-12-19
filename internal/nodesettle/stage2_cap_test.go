package nodesettle_test

import (
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/usage"
)

// A claim above the Grant cap must reject the whole report, never be clamped to
// the cap. The verified volume stays unchanged in the error path.
func TestBuildRejectsClaimAboveGrantCapWholeReport(t *testing.T) {
	cases := []struct {
		name   string
		change func(*buildFixture)
		want   string
	}{
		{
			name: "claim bytes over grant max_bytes",
			change: func(f *buildFixture) {
				f.claim.Bytes = f.grant.MaxBytes + 1
				usage.SignClaim(&f.claim, f.nodeKey.Priv)
			},
			want: "exceeds client grant max_bytes",
		},
		{
			name: "claim packets over grant max_packets",
			change: func(f *buildFixture) {
				f.claim.Packets = f.grant.MaxPackets + 1
				usage.SignClaim(&f.claim, f.nodeKey.Priv)
			},
			want: "exceeds client grant max_packets",
		},
		{
			name: "grant below verified bytes",
			change: func(f *buildFixture) {
				f.grant.MaxBytes = 599
				f.resignGrantAndClaim(t)
			},
			want: "is below verified bytes",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newBuildFixture(t)
			tc.change(f)
			rep, err := f.build(buildBase.Add(time.Hour))
			if err == nil {
				t.Fatalf("Build accepted over-cap report: %+v", rep)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.want)
			}
			if rep.VerifiedBytes != 0 || rep.VerifiedPackets != 0 || len(rep.Links) != 0 {
				t.Fatalf("rejected report returned partial/clamped data: %+v", rep)
			}
		})
	}
}
