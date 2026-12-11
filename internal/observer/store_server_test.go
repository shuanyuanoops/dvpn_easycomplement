package observer_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"dvpn-sim/internal/observer"
)

func TestStorePersistsAndDeduplicates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reports.jsonl")
	store, err := observer.OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	key := testKey(t)
	report := signedTestReport(t, key)

	inserted, err := store.Append(report)
	if err != nil {
		t.Fatal(err)
	}
	if !inserted {
		t.Fatal("first append was treated as duplicate")
	}
	inserted, err = store.Append(report)
	if err != nil {
		t.Fatal(err)
	}
	if inserted {
		t.Fatal("duplicate append was written")
	}
	if store.Len() != 1 {
		t.Fatalf("store len=%d, want 1", store.Len())
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("store mode=%o, want 600", got)
	}

	reopened, err := observer.OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if reopened.Len() != 1 {
		t.Fatalf("reopened store len=%d, want 1", reopened.Len())
	}
	if got := reopened.List(observer.Filter{ObservationPoint: observer.PointExitTUN, Direction: observer.Forward}); len(got) != 1 {
		t.Fatalf("filtered store returned %d reports, want 1", len(got))
	}
	if got := reopened.List(observer.Filter{ObservationPoint: observer.PointExitPublic}); len(got) != 0 {
		t.Fatalf("public filter returned %d reports, want 0", len(got))
	}
	if got := reopened.List(observer.Filter{Since: report.WindowEnd + 1}); len(got) != 0 {
		t.Fatalf("since filter returned %d reports, want 0", len(got))
	}
}

func TestStoreRejectsUnsignedOrTamperedReports(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reports.jsonl")
	store, err := observer.OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	unsigned, err := testSample().BuildReport("obs-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Append(unsigned); err == nil {
		t.Fatal("unsigned report was stored")
	}

	key := testKey(t)
	tampered := signedTestReport(t, key)
	tampered.BytesSeen++
	if _, err := store.Append(tampered); err == nil {
		t.Fatal("tampered report was stored")
	}
}

func TestStoreIgnoresTornFinalLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reports.jsonl")
	key := testKey(t)
	report := signedTestReport(t, key)
	line, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	body := append(line, '\n')
	body = append(body, []byte(`{"version":2,"observer_id":"torn"`)...)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := observer.OpenStore(path)
	if err != nil {
		t.Fatalf("torn final line prevented restart: %v", err)
	}
	defer store.Close()
	if store.Len() != 1 {
		t.Fatalf("store len=%d, want 1", store.Len())
	}
}

func doJSON(t *testing.T, method, url string, body any) (int, map[string]any, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out, raw
}

func TestServerHealthAndReportAPI(t *testing.T) {
	store, err := observer.OpenStore(filepath.Join(t.TempDir(), "reports.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	key := testKey(t)
	server, err := observer.NewServer(observer.ServerConfig{
		ObserverID: "obs-1",
		PublicKey:  key.Public,
		Store:      store,
		LastError:  func() string { return "interface counter read failed" },
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(server.Handler())
	defer ts.Close()

	status, health, _ := doJSON(t, http.MethodGet, ts.URL+"/health", nil)
	if status != http.StatusOK {
		t.Fatalf("health status=%d", status)
	}
	if health["observer_id"] != "obs-1" {
		t.Fatalf("health observer_id=%v", health["observer_id"])
	}
	if health["payload_capture"] != false {
		t.Fatalf("health payload_capture=%v", health["payload_capture"])
	}
	if health["capture_drops"] != "unavailable" {
		t.Fatalf("health capture_drops=%v", health["capture_drops"])
	}
	if health["last_error"] != "interface counter read failed" {
		t.Fatalf("health last_error=%v", health["last_error"])
	}

	report := signedTestReport(t, key)
	status, posted, _ := doJSON(t, http.MethodPost, ts.URL+"/v1/report", report)
	if status != http.StatusCreated {
		t.Fatalf("POST status=%d body=%v", status, posted)
	}
	if posted["duplicate"] != false {
		t.Fatalf("POST duplicate=%v", posted["duplicate"])
	}
	status, posted, _ = doJSON(t, http.MethodPost, ts.URL+"/v1/report", report)
	if status != http.StatusOK || posted["duplicate"] != true {
		t.Fatalf("duplicate POST status=%d duplicate=%v", status, posted["duplicate"])
	}

	status, listed, raw := doJSON(t, http.MethodGet, ts.URL+"/v1/report", nil)
	if status != http.StatusOK {
		t.Fatalf("GET status=%d body=%s", status, raw)
	}
	if listed["count"] != float64(1) {
		t.Fatalf("GET count=%v", listed["count"])
	}
	reports, ok := listed["reports"].([]any)
	if !ok || len(reports) != 1 {
		t.Fatalf("GET reports=%T len=%d", listed["reports"], len(reports))
	}

	status, filtered, _ := doJSON(t, http.MethodGet,
		ts.URL+"/v1/report?observation_point=exit_tun&direction=FORWARD&status=OBSERVED", nil)
	if status != http.StatusOK || filtered["count"] != float64(1) {
		t.Fatalf("filtered GET status=%d count=%v", status, filtered["count"])
	}
	status, filtered, _ = doJSON(t, http.MethodGet,
		ts.URL+"/v1/report?observation_point=exit_public", nil)
	if status != http.StatusOK || filtered["count"] != float64(0) {
		t.Fatalf("public GET status=%d count=%v", status, filtered["count"])
	}

	status, _, _ = doJSON(t, http.MethodGet, ts.URL+"/v1/report?direction=SIDEWAYS", nil)
	if status != http.StatusBadRequest {
		t.Fatalf("bad direction status=%d", status)
	}
	status, _, _ = doJSON(t, http.MethodDelete, ts.URL+"/v1/report", nil)
	if status != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE status=%d", status)
	}
	status, _, _ = doJSON(t, http.MethodPost, ts.URL+"/v1/report", "not-an-object")
	if status != http.StatusBadRequest {
		t.Fatalf("bad JSON status=%d", status)
	}
}

func TestServerRejectsWrongIdentityOrTampering(t *testing.T) {
	store, err := observer.OpenStore(filepath.Join(t.TempDir(), "reports.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	key := testKey(t)
	server, err := observer.NewServer(observer.ServerConfig{
		ObserverID: "obs-1",
		PublicKey:  key.Public,
		Store:      store,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(server.Handler())
	defer ts.Close()

	wrongID := signedTestReport(t, key)
	wrongID.ObserverID = "obs-2"
	if err := wrongID.Sign(key.Private); err != nil {
		t.Fatal(err)
	}
	status, _, _ := doJSON(t, http.MethodPost, ts.URL+"/v1/report", wrongID)
	if status != http.StatusForbidden {
		t.Fatalf("wrong observer_id status=%d", status)
	}

	otherKey := testKey(t)
	wrongKeyReport := signedTestReport(t, otherKey)
	status, _, _ = doJSON(t, http.MethodPost, ts.URL+"/v1/report", wrongKeyReport)
	if status != http.StatusUnauthorized {
		t.Fatalf("wrong key status=%d", status)
	}

	tampered := signedTestReport(t, key)
	tampered.BytesSeen++
	status, _, _ = doJSON(t, http.MethodPost, ts.URL+"/v1/report", tampered)
	if status != http.StatusUnauthorized {
		t.Fatalf("tampered report status=%d", status)
	}

	unsigned, err := testSample().BuildReport("obs-1")
	if err != nil {
		t.Fatal(err)
	}
	status, _, _ = doJSON(t, http.MethodPost, ts.URL+"/v1/report", unsigned)
	if status != http.StatusUnauthorized {
		t.Fatalf("unsigned report status=%d", status)
	}
}
