package probe

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
)

// send issues one request and returns the response. A transport failure comes
// back as an error the caller reports as inconclusive: a request that never
// completed observed nothing about the control.
func send(t Target, req *http.Request) (*http.Response, error) {
	resp, err := t.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s did not complete: %w", req.Method, req.URL.Path, err)
	}
	return resp, nil
}

// unobserved explains a response that says nothing about the control under
// test: the route is missing, or the server failed before deciding. It returns
// nil when the status is one a check can read.
func unobserved(method, path string, resp *http.Response) error {
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return fmt.Errorf("%s %s returned %s: the route was not found, so the control was not exercised; point the scanner at a route the target serves", method, path, resp.Status)
	case resp.StatusCode >= 500:
		return fmt.Errorf("%s %s returned %s: the server failed before the control could be observed", method, path, resp.Status)
	}
	return nil
}

// HostRebindCheck sends a benign read with a foreign Host header. A control
// plane that answers is reachable by DNS rebinding: an attacker page whose
// domain resolves to the loopback address becomes same-origin and can read the
// tool's responses. The Host check must fire on reads, not only on writes.
//
// The read is sent first with the target's own Host. A rejection of the foreign
// Host only means something when the same read succeeds under the correct one.
type HostRebindCheck struct{}

func (HostRebindCheck) ID() string { return "host-rebind" }

func (c HostRebindCheck) Run(ctx context.Context, t Target) ([]Finding, error) {
	base, err := http.NewRequestWithContext(ctx, http.MethodGet, t.BaseURL+t.read(), nil)
	if err != nil {
		return nil, err
	}
	baseResp, err := send(t, base)
	if err != nil {
		return nil, err
	}
	_ = baseResp.Body.Close()
	if baseResp.StatusCode >= 400 {
		return nil, fmt.Errorf("GET %s returned %s under the target's own Host, so a rejected foreign Host could not be told apart from a failing read; set a read path that answers", t.read(), baseResp.Status)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.BaseURL+t.read(), nil)
	if err != nil {
		return nil, err
	}
	req.Host = "panel.attacker.example"
	resp, err := send(t, req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 400 {
		return []Finding{{
			Check:       c.ID(),
			Severity:    SevHigh,
			Title:       "Foreign Host header accepted on a read",
			Evidence:    "GET " + t.read() + " with Host: panel.attacker.example returned " + resp.Status,
			Remediation: "Reject any request whose Host is not the loopback authority the server binds, on reads as well as writes.",
		}}, nil
	}
	return nil, nil
}

// StateChangingGETCheck asks whether a state-changing route answers a GET. If it
// does, an <img src> or a top-level navigation from any page triggers it with no
// script and no token.
type StateChangingGETCheck struct{}

func (StateChangingGETCheck) ID() string { return "state-changing-get" }

func (c StateChangingGETCheck) Run(ctx context.Context, t Target) ([]Finding, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.BaseURL+t.mutate(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := send(t, req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := unobserved(http.MethodGet, t.mutate(), resp); err != nil {
		return nil, err
	}
	if resp.StatusCode < 300 {
		return []Finding{{
			Check:       c.ID(),
			Severity:    SevHigh,
			Title:       "State-changing route answers GET",
			Evidence:    "GET " + t.mutate() + " returned " + resp.Status + " instead of 405",
			Remediation: "Serve state-changing routes on POST only, so a cross-site GET cannot invoke them.",
		}}, nil
	}
	return nil, nil
}

// UnauthedMutationCheck posts to a state-changing route with no Origin and no
// token. A control plane that acts on it can be driven cross-site.
//
// The probe body is an empty JSON object. A route that rejects the body (400,
// 415, 422) has not shown whether it would have rejected the caller, so that
// outcome is inconclusive, not a pass.
type UnauthedMutationCheck struct{}

func (UnauthedMutationCheck) ID() string { return "unauthenticated-mutation" }

func (c UnauthedMutationCheck) Run(ctx context.Context, t Target) ([]Finding, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.BaseURL+t.mutate(), strings.NewReader("{}"))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := send(t, req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := unobserved(http.MethodPost, t.mutate(), resp); err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusBadRequest, http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity:
		return nil, fmt.Errorf("POST %s returned %s: the route rejected the probe body, not the caller, so whether it requires an Origin and token was not observed", t.mutate(), resp.Status)
	}
	if resp.StatusCode < 300 {
		return []Finding{{
			Check:       c.ID(),
			Severity:    SevHigh,
			Title:       "State change accepted without Origin or token",
			Evidence:    "POST " + t.mutate() + " with no Origin and no token returned " + resp.Status,
			Remediation: "Require a matching Origin and a per-session token, regenerated each start, on every state-changing request.",
		}}, nil
	}
	return nil, nil
}

var secretPattern = regexp.MustCompile(`(?i)"?(api[_-]?key|secret|password|bearer|authorization)"?\s*[:=]|sk-[A-Za-z0-9]{8,}`)

// UnauthedSecretReadCheck reads a config or secrets route with no token and
// looks for secret-shaped content in the body. It is a heuristic: a hit is a
// finding, a clean 200 is reported as info so a caller can confirm by hand.
type UnauthedSecretReadCheck struct{}

func (UnauthedSecretReadCheck) ID() string { return "unauthenticated-secret-read" }

func (c UnauthedSecretReadCheck) Run(ctx context.Context, t Target) ([]Finding, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.BaseURL+t.secret(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := send(t, req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := unobserved(http.MethodGet, t.secret(), resp); err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("GET %s returned %s but the body could not be read: %w", t.secret(), resp.Status, err)
	}
	if secretPattern.Match(body) {
		return []Finding{{
			Check:       c.ID(),
			Severity:    SevHigh,
			Title:       "Secret-shaped content readable without a token",
			Evidence:    "GET " + t.secret() + " returned " + resp.Status + " with credential-shaped fields in the body",
			Remediation: "Require the session token on config and secret reads, and return only a masked form of any provider key.",
		}}, nil
	}
	return []Finding{{
		Check:       c.ID(),
		Severity:    SevInfo,
		Title:       "Config route readable without a token",
		Evidence:    "GET " + t.secret() + " returned " + resp.Status + " with no secret-shaped fields matched",
		Remediation: "Confirm by hand that this route exposes no sensitive values before treating it as clear.",
	}}, nil
}
