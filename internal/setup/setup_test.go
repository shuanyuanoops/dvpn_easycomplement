package setup

import (
	"testing"

	"dvpn-sim/internal/matrix"
	"dvpn-sim/internal/torpath"
)

func TestDecentralizedSetup(t *testing.T) {
	client, _ := New("c0", "client", "10.99.0.2", "10.99.0.2/24")
	entry, _ := New("entry-0", "entry", "10.200.0.1:18101", "")
	middle, _ := New("middle-0", "middle", "127.0.0.1:18102", "")
	exit, _ := New("exit-0", "exit", "127.0.0.1:18103", "10.99.0.1/24")
	parts := []*Participant{client, entry, middle, exit}
	as, _ := torpath.NewASNodes(3, 2)
	m, err := BuildMatrix(parts, as[:2])
	if err != nil {
		t.Fatal(err)
	}
	tuples, err := BuildTuples(parts, m)
	if err != nil {
		t.Fatal(err)
	}

	cv, err := Resolve(client, m, tuples)
	if err != nil {
		t.Fatal(err)
	}
	cf, ok := cv.(matrix.ClientFile)
	if !ok || cf.Entry == "" || len(cf.Keys) != 3 {
		t.Fatalf("client view %+v", cv)
	}
	ev, err := Resolve(entry, m, tuples)
	if err != nil {
		t.Fatal(err)
	}
	ef, ok := ev.(matrix.RelayFile)
	if !ok || ef.Next == "" || ef.Prev == "" {
		t.Fatalf("entry view %+v", ev)
	}
	xv, err := Resolve(exit, m, tuples)
	if err != nil {
		t.Fatal(err)
	}
	xf, ok := xv.(matrix.RelayFile)
	if !ok || xf.Prev == "" || !xf.Exit {
		t.Fatalf("exit view %+v", xv)
	}
}
