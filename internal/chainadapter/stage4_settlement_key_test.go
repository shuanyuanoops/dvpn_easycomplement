package chainadapter_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"dvpn-sim/internal/chainadapter"
	"dvpn-sim/internal/chainstore"
)

func TestLocalAdapterSettlementStatusIncludesLinkQuery(t *testing.T) {
	var gotLink, gotClient string
	var hasLink bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/settlement" {
			http.NotFound(w, r)
			return
		}
		gotLink = r.URL.Query().Get("link")
		gotClient = r.URL.Query().Get("client")
		hasLink = r.URL.Query().Has("link")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true, "found": false, "status": chainstore.SettlementNotFound,
		})
	}))
	defer srv.Close()
	a := chainadapter.NewLocalHTTPAdapter(srv.URL)
	ctx := context.Background()

	key := chainadapter.SettlementKey{
		Client: "client-1", Session: "matrix", Node: "node-1", Epoch: 1,
		Direction: chainstore.DirectionForward, Link: "matrix/1",
	}
	st, err := a.GetSettlementStatus(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if st.Status != chainstore.SettlementNotFound {
		t.Fatalf("status=%q", st.Status)
	}
	if !hasLink || gotLink != key.Link || gotClient != key.Client {
		t.Fatalf("query link=%q hasLink=%v client=%q", gotLink, hasLink, gotClient)
	}

	// Existing callers without Link keep the same query shape (no link param).
	key.Link = ""
	if _, err := a.GetSettlementStatus(ctx, key); err != nil {
		t.Fatal(err)
	}
	if hasLink || gotLink != "" {
		t.Fatalf("unexpected link query for Linkless key: hasLink=%v link=%q", hasLink, gotLink)
	}
}
