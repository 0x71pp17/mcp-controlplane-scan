package reference

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestReferenceRejectsForeignHostOnRead(t *testing.T) {
	ts := httptest.NewServer(New("t").Handler())
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	req.Host = "panel.attacker.example"
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("foreign Host accepted: %d", resp.StatusCode)
	}
}

func TestReferenceRejectsMutationWithoutToken(t *testing.T) {
	ts := httptest.NewServer(New("t").Handler())
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/execute", nil)
	req.Header.Set("Origin", ts.URL)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("mutation without token accepted: %d", resp.StatusCode)
	}
}

func TestReferenceStateChangingGetIsMethodNotAllowed(t *testing.T) {
	ts := httptest.NewServer(New("t").Handler())
	defer ts.Close()

	resp, err := ts.Client().Get(ts.URL + "/api/execute")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("state-changing GET not rejected: %d", resp.StatusCode)
	}
}

func TestNewTokenIsFreshAndSized(t *testing.T) {
	a, b := NewToken(), NewToken()
	if a == b {
		t.Error("two tokens identical")
	}
	if len(a) != 64 {
		t.Errorf("token length %d, want 64", len(a))
	}
}

func postExecute(t *testing.T, ts *httptest.Server, origin, token string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/execute", nil)
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	req.Header.Set("X-CP-Token", token)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func TestReferenceAcceptsMutationFromItsOwnOriginWithToken(t *testing.T) {
	ts := httptest.NewServer(New("t").Handler())
	defer ts.Close()

	if got := postExecute(t, ts, ts.URL, "t"); got != http.StatusOK {
		t.Errorf("same-origin mutation with the token returned %d", got)
	}
}

// The Origin must match scheme, host, and port. A page on another loopback
// port, or the same authority over another scheme, is a different origin and
// is refused even when it holds the token.
func TestReferenceRejectsOtherLoopbackOrigins(t *testing.T) {
	ts := httptest.NewServer(New("t").Handler())
	defer ts.Close()

	authority := ts.URL[len("http://"):]
	for _, origin := range []string{
		"",
		"http://127.0.0.1:1",
		"http://localhost:3000",
		"http://127.0.0.1",
		"https://" + authority,
		ts.URL + "/",
		ts.URL + ".attacker.example",
		"null",
	} {
		if got := postExecute(t, ts, origin, "t"); got != http.StatusForbidden {
			t.Errorf("Origin %q with a valid token returned %d, want 403", origin, got)
		}
	}
}
