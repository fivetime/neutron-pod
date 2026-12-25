package fip

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gophercloud/gophercloud/v2"
)

type address struct {
	ID          string  `json:"id"`
	Address     string  `json:"floating_ip_address"`
	Description string  `json:"description"`
	PortID      *string `json:"port_id"`
}

// neutron ignores list filters, as a field it does not know would be: what matches
// has to be checked by the caller. An update changes only what its body names, and a
// port that has an address refuses another.
type neutron struct {
	fips   []*address
	writes int
	fail   bool
}

func (n *neutron) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if n.fail {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	id := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/v2.0/floatingips"), "/")
	if id == "" {
		_ = json.NewEncoder(w).Encode(map[string]any{"floatingips": n.fips})
		return
	}
	if r.Method != http.MethodGet {
		n.writes++
	}
	for i, f := range n.fips {
		if f.ID != id {
			continue
		}
		switch r.Method {
		case http.MethodPut:
			var body struct {
				FloatingIP map[string]*string `json:"floatingip"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if port, named := body.FloatingIP["port_id"]; named {
				for _, o := range n.fips {
					if port != nil && o != f && o.PortID != nil && *o.PortID == *port {
						w.WriteHeader(http.StatusConflict)
						return
					}
				}
				f.PortID = port
			}
		case http.MethodDelete:
			n.fips = append(n.fips[:i], n.fips[i+1:]...)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"floatingip": f})
		return
	}
	w.WriteHeader(http.StatusNotFound)
}

func on(port string) *string { return &port }

func fixture(t *testing.T, fips ...*address) (*neutron, *gophercloud.ServiceClient) {
	n := &neutron{fips: fips}
	srv := httptest.NewServer(n)
	t.Cleanup(srv.Close)
	return n, &gophercloud.ServiceClient{ProviderClient: &gophercloud.ProviderClient{},
		Endpoint: srv.URL + "/", ResourceBase: srv.URL + "/v2.0/"}
}

func TestLookups(t *testing.T) {
	ctx := context.Background()
	n, c := fixture(t, &address{ID: "1", Address: "192.0.2.1", Description: "kept", PortID: on("p1")},
		&address{ID: "2", Address: "192.0.2.2", Description: "kept"})
	if f, err := OnPort(ctx, c, "p1"); err != nil || f.ID != "1" {
		t.Error("OnPort", f, err)
	}
	if f, err := ByAddress(ctx, c, "192.0.2.2"); err != nil || f.ID != "2" {
		t.Error("ByAddress", f, err)
	}
	if f, err := Unbound(ctx, c, "kept"); err != nil || f.ID != "2" {
		t.Error("Unbound", f, err)
	}
	misses := func() []error {
		_, a := OnPort(ctx, c, "p9")
		_, b := ByAddress(ctx, c, "192.0.2.9")
		_, d := Unbound(ctx, c, "other")
		return []error{a, b, d}
	}
	_, a := OnPort(ctx, c, "")
	_, b := ByAddress(ctx, c, "")
	_, d := Unbound(ctx, c, "")
	for i, err := range append(misses(), a, b, d) {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("miss %d: %v", i, err)
		}
	}
	// A refused question is not an answer of "none": acting on it would allocate a
	// second address or forget one.
	n.fail = true
	for i, err := range misses() {
		if err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("failure %d reads as not found: %v", i, err)
		}
	}
}

func TestAttach(t *testing.T) {
	ctx := context.Background()
	n, c := fixture(t, &address{ID: "1", Address: "192.0.2.1", PortID: on("p1")}, &address{ID: "2", Address: "192.0.2.2"})
	one, _ := ByAddress(ctx, c, "192.0.2.1")
	two, _ := ByAddress(ctx, c, "192.0.2.2")
	if err := Attach(ctx, c, one, "p1"); err != nil || n.writes != 0 {
		t.Errorf("already bound: %v, %d writes", err, n.writes)
	}
	if err := Attach(ctx, c, two, "p1"); !gophercloud.ResponseCodeIs(err, 409) {
		t.Errorf("a taken port: %v", err)
	}
	if err := Attach(ctx, c, two, "p2"); err != nil || n.fips[1].PortID == nil || *n.fips[1].PortID != "p2" {
		t.Errorf("not bound: %v", err)
	}
	if err := Attach(ctx, c, two, ""); err == nil || n.fips[1].PortID == nil {
		t.Errorf("an empty port unbound the address: %v", err)
	}
}

func TestDetach(t *testing.T) {
	ctx := context.Background()
	n, c := fixture(t, &address{ID: "1", Address: "192.0.2.1", PortID: on("p1")}, &address{ID: "2", Address: "192.0.2.2", PortID: on("moved")})
	if err := Detach(ctx, c, "1", "p1"); err != nil || len(n.fips) != 2 || n.fips[0].PortID != nil {
		t.Errorf("not unbound: %v, %+v", err, n.fips[0])
	}
	if err := Detach(ctx, c, "2", "p1"); err != nil || n.fips[1].PortID == nil {
		t.Errorf("unbound an address its owner moved: %v", err)
	}
	if err := Detach(ctx, c, "gone", "p1"); err != nil {
		t.Errorf("already gone: %v", err)
	}
	n.fail = true
	if err := Detach(ctx, c, "1", "p1"); err == nil {
		t.Error("a refusal passed for done")
	}
}

func TestDelete(t *testing.T) {
	n, c := fixture(t, &address{ID: "1"})
	for range 2 { // the second finds it gone
		if err := Delete(context.Background(), c, "1"); err != nil || len(n.fips) != 0 {
			t.Errorf("%v, %d left", err, len(n.fips))
		}
	}
	n.fail = true
	if err := Delete(context.Background(), c, "1"); err == nil {
		t.Error("a refusal passed for done")
	}
}
