package torpath

import (
	"bytes"
	"reflect"
	"testing"
)

func relayInfo(pub byte, as string, stake uint64, maxPaths int) RelayInfo {
	return RelayInfo{
		Pub:      bytes.Repeat([]byte{pub}, 32),
		AS:       as,
		Online:   true,
		Stake:    stake,
		MaxPaths: maxPaths,
	}
}

func testClients(n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		out[i] = bytes.Repeat([]byte{byte(0xc0 + i)}, 32)
	}
	return out
}

func TestConstrainedBuilderASDiversityAndNoDuplicatePub(t *testing.T) {
	relays := []RelayInfo{
		relayInfo(0x11, "AS1", 1000, 4),
		relayInfo(0x12, "AS1", 1000, 4),
		relayInfo(0x13, "AS2", 1000, 4),
		relayInfo(0x14, "AS2", 1000, 4),
		relayInfo(0x15, "AS3", 1000, 4),
		relayInfo(0x16, "AS3", 1000, 4),
	}
	clients := testClients(2)
	n, report, err := BuildMatrixConstrained(clients, relays, [32]byte{1, 2, 3}, SelectionConstraints{
		MinStake: 1000,
		ReuseCap: 2,
	})
	if err != nil {
		t.Fatalf("BuildMatrixConstrained: %v", err)
	}
	if report.Eligible != 6 || report.Candidates != 6 {
		t.Fatalf("report candidates=%d eligible=%d", report.Candidates, report.Eligible)
	}
	asByPub := map[string]string{}
	for _, r := range relays {
		asByPub[string(r.Pub)] = r.AS
	}
	if len(n.Rows) != 2 {
		t.Fatalf("rows=%d", len(n.Rows))
	}
	for ri, row := range n.Rows {
		pubs := [][]byte{row.EntryPub, row.MiddlePub, row.ExitPub}
		seenPub := map[string]bool{}
		seenAS := map[string]bool{}
		for _, pub := range pubs {
			if seenPub[string(pub)] {
				t.Fatalf("row %d has duplicate relay pub %x", ri, pub)
			}
			seenPub[string(pub)] = true
			as := asByPub[string(pub)]
			if as == "" {
				t.Fatalf("row %d has unadmitted relay pub %x", ri, pub)
			}
			if seenAS[as] {
				t.Fatalf("row %d repeats AS %q", ri, as)
			}
			seenAS[as] = true
		}
		if len(seenAS) != 3 {
			t.Fatalf("row %d has %d AS values, want 3", ri, len(seenAS))
		}
	}
}

func TestConstrainedBuilderFiltersOfflineStakeAndCapacity(t *testing.T) {
	offline := relayInfo(0x21, "AS4", 1000, 4)
	offline.Online = false
	lowStake := relayInfo(0x22, "AS5", 10, 4)
	noCapacity := relayInfo(0x23, "AS6", 1000, 0)
	noAS := relayInfo(0x24, "", 1000, 4)
	relays := []RelayInfo{
		relayInfo(0x31, "AS1", 1000, 4),
		relayInfo(0x32, "AS2", 1000, 4),
		relayInfo(0x33, "AS3", 1000, 4),
		offline, lowStake, noCapacity, noAS,
	}
	n, report, err := BuildMatrixConstrained(testClients(1), relays, [32]byte{4, 5, 6}, SelectionConstraints{
		MinStake: 1000,
		ReuseCap: 2,
	})
	if err != nil {
		t.Fatalf("BuildMatrixConstrained: %v", err)
	}
	if report.Eligible != 3 || report.Offline != 1 || report.LowStake != 1 || report.NoCapacity != 1 || report.NoAS != 1 {
		t.Fatalf("report filter counts: %+v", report)
	}
	allowed := map[string]bool{
		string(relays[0].Pub): true,
		string(relays[1].Pub): true,
		string(relays[2].Pub): true,
	}
	for _, pub := range [][]byte{n.Rows[0].EntryPub, n.Rows[0].MiddlePub, n.Rows[0].ExitPub} {
		if !allowed[string(pub)] {
			t.Fatalf("ineligible relay %x was selected", pub)
		}
	}
}

func TestConstrainedBuilderReuseCap(t *testing.T) {
	// Six relays, two rows, cap 1: every relay is used exactly once.
	relays := make([]RelayInfo, 6)
	for i := range relays {
		relays[i] = relayInfo(byte(0x40+i), "AS"+string(rune('1'+i)), 1000, 4)
	}
	n, report, err := BuildMatrixConstrained(testClients(2), relays, [32]byte{7}, SelectionConstraints{
		MinStake: 1000,
		ReuseCap: 1,
	})
	if err != nil {
		t.Fatalf("BuildMatrixConstrained cap=1: %v", err)
	}
	if len(n.Rows) != 2 {
		t.Fatalf("rows=%d", len(n.Rows))
	}
	total := 0
	for _, u := range report.Usage {
		if u.Uses > 1 {
			t.Fatalf("relay %x used %d times with cap 1", u.Pub, u.Uses)
		}
		total += u.Uses
	}
	if total != 6 {
		t.Fatalf("total relay uses=%d, want 6", total)
	}

	// Three relays and four rows need twelve appearances, but cap 2 allows at
	// most six: the builder must return an error instead of exceeding the cap.
	small := relays[:3]
	if _, _, err := BuildMatrixConstrained(testClients(4), small, [32]byte{8}, SelectionConstraints{
		MinStake: 1000,
		ReuseCap: 2,
	}); err == nil {
		t.Fatal("BuildMatrixConstrained succeeded despite an impossible reuse cap")
	}
}

func TestConstrainedBuilderInsufficientCandidates(t *testing.T) {
	for _, tc := range []struct {
		name    string
		relays  []RelayInfo
		reuse   int
		clients int
	}{
		{"two-relays", []RelayInfo{
			relayInfo(0x51, "AS1", 1000, 1),
			relayInfo(0x52, "AS2", 1000, 1),
		}, 2, 1},
		{"two-as", []RelayInfo{
			relayInfo(0x53, "AS1", 1000, 4),
			relayInfo(0x54, "AS1", 1000, 4),
			relayInfo(0x55, "AS2", 1000, 4),
		}, 2, 1},
		{"all-offline", []RelayInfo{
			func() RelayInfo { r := relayInfo(0x56, "AS1", 1000, 4); r.Online = false; return r }(),
			func() RelayInfo { r := relayInfo(0x57, "AS2", 1000, 4); r.Online = false; return r }(),
			func() RelayInfo { r := relayInfo(0x58, "AS3", 1000, 4); r.Online = false; return r }(),
		}, 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := BuildMatrixConstrained(testClients(tc.clients), tc.relays, [32]byte{9}, SelectionConstraints{
				MinStake: 1000,
				ReuseCap: tc.reuse,
			}); err == nil {
				t.Fatalf("%s: expected insufficient-candidate error", tc.name)
			}
		})
	}

	if _, _, err := BuildMatrixConstrained(testClients(1), []RelayInfo{
		relayInfo(0x59, "AS1", 1000, 1),
		relayInfo(0x5a, "AS2", 1000, 1),
		relayInfo(0x5b, "AS3", 1000, 1),
	}, [32]byte{9}, SelectionConstraints{MinStake: 1000, ReuseCap: 0}); err == nil {
		t.Fatal("BuildMatrixConstrained accepted reuse cap 0")
	}
}

func TestConstrainedBuilderDeterministicAndOrderIndependent(t *testing.T) {
	relays := []RelayInfo{
		relayInfo(0x61, "AS1", 1000, 4),
		relayInfo(0x62, "AS2", 1000, 4),
		relayInfo(0x63, "AS3", 1000, 4),
		relayInfo(0x64, "AS1", 1000, 4),
		relayInfo(0x65, "AS2", 1000, 4),
		relayInfo(0x66, "AS3", 1000, 4),
	}
	clients := testClients(2)
	seed := [32]byte{0xde, 0xad, 0xbe, 0xef}
	c := SelectionConstraints{MinStake: 1000, ReuseCap: 2}
	first, _, err := BuildMatrixConstrained(clients, relays, seed, c)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := BuildMatrixConstrained(clients, relays, seed, c)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first.Rows, second.Rows) {
		t.Fatalf("same seed produced different rows:\n%+v\n%+v", first.Rows, second.Rows)
	}

	// Input order must not matter: candidates are sorted by public key.
	reversed := make([]RelayInfo, len(relays))
	for i := range relays {
		reversed[len(relays)-1-i] = relays[i]
	}
	third, _, err := BuildMatrixConstrained(clients, reversed, seed, c)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first.Rows, third.Rows) {
		t.Fatalf("relay input order changed the matrix:\n%+v\n%+v", first.Rows, third.Rows)
	}
}

func TestConstrainedBuilderDuplicateRelayPub(t *testing.T) {
	r := relayInfo(0x70, "AS1", 1000, 4)
	relays := []RelayInfo{
		r,
		relayInfo(0x71, "AS2", 1000, 4),
		relayInfo(0x72, "AS3", 1000, 4),
		r, // identical duplicate submission
	}
	n, report, err := BuildMatrixConstrained(testClients(1), relays, [32]byte{1}, SelectionConstraints{
		MinStake: 1000,
		ReuseCap: 2,
	})
	if err != nil {
		t.Fatalf("BuildMatrixConstrained with identical duplicate: %v", err)
	}
	if report.Candidates != 4 || report.Eligible != 3 {
		t.Fatalf("report candidates=%d eligible=%d", report.Candidates, report.Eligible)
	}
	row := n.Rows[0]
	pubs := [][]byte{row.EntryPub, row.MiddlePub, row.ExitPub}
	if string(pubs[0]) == string(pubs[1]) || string(pubs[0]) == string(pubs[2]) || string(pubs[1]) == string(pubs[2]) {
		t.Fatal("row contains a duplicate relay pub")
	}

	// The same key with different metadata is ambiguous and must be rejected.
	conflict := r
	conflict.Stake = 9999
	if _, _, err := BuildMatrixConstrained(testClients(1), []RelayInfo{
		r, relayInfo(0x71, "AS2", 1000, 4), relayInfo(0x72, "AS3", 1000, 4), conflict,
	}, [32]byte{1}, SelectionConstraints{MinStake: 1000, ReuseCap: 2}); err == nil {
		t.Fatal("BuildMatrixConstrained accepted conflicting metadata for one relay pub")
	}
}

func TestEpochUsageAdmission(t *testing.T) {
	r := RelayInfo{
		Pub:      bytes.Repeat([]byte{0x81}, 32),
		AS:       "AS1",
		Online:   true,
		Stake:    1000,
		MaxPaths: 2,
		MaxBytes: 100,
	}
	u := NewEpochUsage()
	if err := u.Admit(r, 40); err != nil {
		t.Fatalf("Admit 1: %v", err)
	}
	if err := u.Admit(r, 50); err != nil {
		t.Fatalf("Admit 2: %v", err)
	}
	if u.Paths(r.Pub) != 2 || u.Bytes(r.Pub) != 90 {
		t.Fatalf("usage paths=%d bytes=%d", u.Paths(r.Pub), u.Bytes(r.Pub))
	}
	// Both dimensions are exhausted: path count is at max and 20 more bytes
	// would exceed max_bytes.
	if err := u.Admit(r, 20); err == nil {
		t.Fatal("Admit exceeded the relay capacity")
	}
	if u.Paths(r.Pub) != 2 || u.Bytes(r.Pub) != 90 {
		t.Fatalf("failed Admit mutated the ledger: paths=%d bytes=%d", u.Paths(r.Pub), u.Bytes(r.Pub))
	}

	offline := r
	offline.Online = false
	if err := NewEpochUsage().Admit(offline, 1); err != ErrRelayOffline {
		t.Fatalf("offline Admit error=%v, want ErrRelayOffline", err)
	}
	noCap := r
	noCap.MaxPaths, noCap.MaxBytes = 0, 0
	if err := NewEpochUsage().Admit(noCap, 1); err != ErrRelayNoCapacity {
		t.Fatalf("no-capacity Admit error=%v, want ErrRelayNoCapacity", err)
	}
	byteOnly := r
	byteOnly.MaxPaths = 0
	if err := NewEpochUsage().Admit(byteOnly, 100); err != nil {
		t.Fatalf("byte-capacity-only Admit: %v", err)
	}
}

func TestRelayInfoEligible(t *testing.T) {
	base := relayInfo(0x90, "AS1", 1000, 4)
	cases := []struct {
		name string
		mut  func(*RelayInfo)
		want bool
	}{
		{"ok", func(*RelayInfo) {}, true},
		{"offline", func(r *RelayInfo) { r.Online = false }, false},
		{"low-stake", func(r *RelayInfo) { r.Stake = 999 }, false},
		{"no-capacity", func(r *RelayInfo) { r.MaxPaths, r.MaxBytes = 0, 0 }, false},
		{"no-as", func(r *RelayInfo) { r.AS = "" }, false},
		{"short-pub", func(r *RelayInfo) { r.Pub = r.Pub[:31] }, false},
		{"bytes-only", func(r *RelayInfo) { r.MaxPaths = 0; r.MaxBytes = 1 }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := base
			tc.mut(&r)
			if got := r.Eligible(1000); got != tc.want {
				t.Fatalf("Eligible=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestConstrainedBuilderRequiredTier(t *testing.T) {
	relays := []RelayInfo{
		relayInfo(0x21, "AS1", 1000, 4), // empty tier = basic
		relayInfo(0x22, "AS2", 1000, 4),
		relayInfo(0x23, "AS3", 1000, 4),
		relayInfo(0x24, "AS4", 1000, 4),
		relayInfo(0x25, "AS5", 1000, 4),
	}
	relays[1].Tier = "standard"
	relays[2].Tier = "high_assurance"
	relays[3].Tier = "standard"
	relays[4].Tier = "high_assurance"
	n, report, err := BuildMatrixConstrained(testClients(1), relays, [32]byte{1}, SelectionConstraints{
		MinStake: 1000, ReuseCap: 4, RequiredTier: "standard",
	})
	if err != nil {
		t.Fatalf("BuildMatrixConstrained: %v", err)
	}
	if report.BelowTier != 1 || report.Eligible != 4 {
		t.Fatalf("report below_tier=%d eligible=%d", report.BelowTier, report.Eligible)
	}
	for _, row := range n.Rows {
		for _, pub := range [][]byte{row.EntryPub, row.MiddlePub, row.ExitPub} {
			if bytes.Equal(pub, relays[0].Pub) {
				t.Fatalf("basic relay appeared under a standard requirement")
			}
		}
	}
}

func TestAdmitsNewSessionAndFilterByStatus(t *testing.T) {
	if !AdmitsNewSession("") || !AdmitsNewSession("NORMAL") || !AdmitsNewSession("WATCH") {
		t.Fatal("normal/watch/empty must admit")
	}
	for _, s := range []string{"RESTRICTED", "SUSPENDED", "SLASHED", "TYPO"} {
		if AdmitsNewSession(s) {
			t.Fatalf("%s admitted", s)
		}
	}
	relays := []RelayInfo{
		relayInfo(0x31, "AS1", 1000, 4),
		relayInfo(0x32, "AS2", 1000, 4),
		relayInfo(0x33, "AS3", 1000, 4),
	}
	status := map[string]string{
		"3131313131313131313131313131313131313131313131313131313131313131": "NORMAL",
		"3232323232323232323232323232323232323232323232323232323232323232": "WATCH",
		"3333333333333333333333333333333333333333333333333333333333333333": "RESTRICTED",
	}
	got, excluded := FilterRelaysByStatus(relays, status)
	if len(got) != 2 || len(excluded) != 1 {
		t.Fatalf("got=%d excluded=%v", len(got), excluded)
	}
}
