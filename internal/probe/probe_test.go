package probe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/0x71pp17/mcp-controlplane-scan/internal/reference"
)

// The reference control plane must pass its own scanner. If a check fires
// against it, either the reference regressed or the check is wrong; either way
// it is caught here.
func TestReferenceServerHasNoHighOrMediumFindings(t *testing.T) {
	srv := httptest.NewServer(reference.New("test-token").Handler())
	defer srv.Close()

	findings, inconclusive := Run(context.Background(), Target{BaseURL: srv.URL, Client: srv.Client()})
	for _, f := range findings {
		if f.Severity == SevHigh || f.Severity == SevMedium {
			t.Errorf("reference server tripped %s (%s): %s", f.Check, f.Severity, f.Evidence)
		}
	}
	for _, i := range inconclusive {
		t.Errorf("reference server left %s inconclusive: %s", i.Check, i.Reason)
	}
}

// A deliberately open control plane must trip every check, so the scanner is
// shown to detect and not merely to stay quiet.
func TestOpenServerTripsEveryCheck(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	mux.HandleFunc("/api/execute", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	mux.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"api_key": "sk-abcdef012345"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	findings, inconclusive := Run(context.Background(), Target{BaseURL: srv.URL, Client: srv.Client()})
	for _, i := range inconclusive {
		t.Errorf("open server left %s inconclusive: %s", i.Check, i.Reason)
	}
	want := map[string]bool{
		"host-rebind":                 false,
		"state-changing-get":          false,
		"unauthenticated-mutation":    false,
		"unauthenticated-secret-read": false,
	}
	for _, f := range findings {
		if f.Severity == SevHigh {
			want[f.Check] = true
		}
	}
	for id, tripped := range want {
		if !tripped {
			t.Errorf("check %q did not fire against an open control plane", id)
		}
	}
}

func TestReportRendersAndEmptyCase(t *testing.T) {
	if got := Report(nil); got != "no findings\n" {
		t.Errorf("empty report = %q", got)
	}
	out := Report([]Finding{{Check: "x", Severity: SevHigh, Title: "T", Evidence: "E", Remediation: "F"}})
	for _, want := range []string{"HIGH", "T", "E", "fix: F"} {
		if !contains(out, want) {
			t.Errorf("report missing %q in %q", want, out)
		}
	}
}

func contains(s, sub string) bool { return len(s) >= len(sub) && (indexOf(s, sub) >= 0) }
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestSummarize(t *testing.T) {
	s := Summarize([]Finding{
		{Severity: SevHigh}, {Severity: SevHigh}, {Severity: SevInfo}, {Severity: SevLow},
	})
	if s.High != 2 || s.Low != 1 || s.Info != 1 || s.Medium != 0 {
		t.Errorf("summary = %+v", s)
	}
}

// A target that does not answer must be reported as unreachable, never as a
// control plane with no findings.
func TestReachable(t *testing.T) {
	srv := reference.New(reference.NewToken())
	ts := httptest.NewServer(srv.Handler())
	if err := Reachable(context.Background(), Target{BaseURL: ts.URL}); err != nil {
		t.Fatalf("live server reported unreachable: %v", err)
	}
	addr := ts.URL
	ts.Close()
	if err := Reachable(context.Background(), Target{BaseURL: addr}); err == nil {
		t.Fatal("closed server reported reachable")
	}
}

// inconclusiveIDs runs the scanner and returns the ids of the checks that could
// not observe their control, plus the ids that reported a finding.
func inconclusiveIDs(t *testing.T, h http.Handler) (inc, found map[string]bool) {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	findings, inconclusive := Run(context.Background(), Target{BaseURL: srv.URL, Client: srv.Client()})
	inc, found = map[string]bool{}, map[string]bool{}
	for _, i := range inconclusive {
		if i.Reason == "" {
			t.Errorf("%s is inconclusive with no reason", i.Check)
		}
		inc[i.Check] = true
	}
	for _, f := range findings {
		found[f.Check] = true
	}
	return inc, found
}

// hostChecked answers 200 on "/" for a loopback Host and 403 otherwise, so the
// host-rebind check passes and the routes under test decide everything else.
func hostChecked(mux *http.ServeMux) http.Handler {
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "panel.attacker.example" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// A target that serves none of the probed routes has not been shown to hold
// any of those controls: wrong paths must not read as a clean scan.
func TestMissingRoutesAreInconclusive(t *testing.T) {
	inc, found := inconclusiveIDs(t, hostChecked(http.NewServeMux()))
	for _, id := range []string{"state-changing-get", "unauthenticated-mutation", "unauthenticated-secret-read"} {
		if !inc[id] {
			t.Errorf("%s was not reported inconclusive against a 404 route", id)
		}
	}
	if inc["host-rebind"] || len(found) != 0 {
		t.Errorf("unexpected result: inconclusive=%v findings=%v", inc, found)
	}
}

// A request that never completes observed nothing, so the check that sent it
// is inconclusive.
func TestDroppedConnectionIsInconclusive(t *testing.T) {
	drop := func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = conn.Close()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/execute", drop)
	mux.HandleFunc("/api/config", drop)
	inc, found := inconclusiveIDs(t, hostChecked(mux))
	for _, id := range []string{"state-changing-get", "unauthenticated-mutation", "unauthenticated-secret-read"} {
		if !inc[id] {
			t.Errorf("%s was not reported inconclusive after a dropped connection", id)
		}
	}
	if len(found) != 0 {
		t.Errorf("a dropped connection produced findings: %v", found)
	}
}

// A server error is not a refusal: the control was not observed.
func TestServerErrorIsInconclusive(t *testing.T) {
	mux := http.NewServeMux()
	fail := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) }
	mux.HandleFunc("/api/execute", fail)
	mux.HandleFunc("/api/config", fail)
	inc, _ := inconclusiveIDs(t, hostChecked(mux))
	for _, id := range []string{"state-changing-get", "unauthenticated-mutation", "unauthenticated-secret-read"} {
		if !inc[id] {
			t.Errorf("%s was not reported inconclusive against a 500", id)
		}
	}
}

// A mutation route that rejects the probe body has not shown whether it would
// have rejected the caller.
func TestBodyRejectionIsInconclusive(t *testing.T) {
	for _, code := range []int{http.StatusBadRequest, http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity} {
		mux := http.NewServeMux()
		mux.HandleFunc("/api/execute", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.WriteHeader(code)
		})
		mux.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) })
		inc, found := inconclusiveIDs(t, hostChecked(mux))
		if !inc["unauthenticated-mutation"] || len(inc) != 1 || len(found) != 0 {
			t.Errorf("status %d: inconclusive=%v findings=%v, want only unauthenticated-mutation inconclusive", code, inc, found)
		}
	}
}

// When the read fails under the target's own Host, a rejected foreign Host
// proves nothing about the Host check.
func TestHostRebindNeedsAWorkingRead(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) })
	inc, found := inconclusiveIDs(t, h)
	if !inc["host-rebind"] || found["host-rebind"] {
		t.Errorf("inconclusive=%v findings=%v, want host-rebind inconclusive", inc, found)
	}
	// Refusals on the other routes are observed controls, not gaps.
	if len(inc) != 1 {
		t.Errorf("a 403 on the mutate and secret routes must read as a held control, got inconclusive=%v", inc)
	}
}

func TestReportInconclusive(t *testing.T) {
	if got := ReportInconclusive(nil); got != "" {
		t.Errorf("empty inconclusive report = %q", got)
	}
	out := ReportInconclusive([]Inconclusive{{Check: "host-rebind", Reason: "R"}})
	for _, want := range []string{"INCONCLUSIVE", "host-rebind", "R"} {
		if !contains(out, want) {
			t.Errorf("report missing %q in %q", want, out)
		}
	}
}
