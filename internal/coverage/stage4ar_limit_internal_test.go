package coverage

import "testing"

func TestFailProvenanceLimitMarksReportIncomplete(t *testing.T) {
	rep := Report{
		Version: Version,
		Status:  StatusComplete,
		Overall: Metrics{Status: StatusComplete},
		Cells: []Cell{{
			NodeID: "node", NodePub: "node", Role: "sender", LinkID: "l", Direction: "FORWARD",
			Metrics: Metrics{Status: StatusComplete},
		}},
		Nodes: []NodeCoverage{{
			NodeID:  "node",
			NodePub: "node",
			Role:    "relay",
			Forward: DirectionCoverage{Metrics: Metrics{Status: StatusComplete}},
			Reverse: DirectionCoverage{Metrics: Metrics{Status: StatusComplete}},
		}},
		Provenance: []PairProvenance{{LinkID: "l", Direction: "FORWARD"}},
	}
	failProvenanceLimit(&rep, "provenance size exceeded")
	if rep.Status != StatusIncomplete || rep.Overall.Status != StatusIncomplete {
		t.Fatalf("report status=%s overall=%s, want incomplete", rep.Status, rep.Overall.Status)
	}
	if rep.Provenance != nil {
		t.Fatalf("provenance=%+v, want nil", rep.Provenance)
	}
	if len(rep.Cells) != 1 || rep.Cells[0].Status != StatusIncomplete {
		t.Fatalf("cells=%+v, want incomplete status", rep.Cells)
	}
	if len(rep.Nodes) != 1 || rep.Nodes[0].Forward.Status != StatusIncomplete || rep.Nodes[0].Reverse.Status != StatusIncomplete {
		t.Fatalf("nodes=%+v, want incomplete forward/reverse status", rep.Nodes)
	}
	if len(rep.Notes) == 0 || rep.Notes[len(rep.Notes)-1] != "provenance size exceeded" {
		t.Fatalf("notes=%v", rep.Notes)
	}
}
