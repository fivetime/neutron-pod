package fip

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/fivetime/neutron-pod/tenantmsg"
	"github.com/gophercloud/gophercloud/v2"
)

// Neutron words a full external network like a full tenant network.
func TestNoPublicAddressLeftIsNamed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"NeutronError": {"type": "IpAddressGenerationFailure", "message": "No more IP addresses available on network ext.", "detail": ""}}`))
			return
		}
		_, _ = w.Write([]byte(`{"floatingips": []}`))
	}))
	defer srv.Close()
	b := &Binding{Client: &gophercloud.ServiceClient{ProviderClient: &gophercloud.ProviderClient{HTTPClient: *srv.Client()}, Endpoint: srv.URL + "/"}, Owner: "lb", Port: "p",
		Networks: func(context.Context) ([]string, error) { return []string{"ext"}, nil }}
	_, err := b.Ensure(context.Background())
	if got := tenantmsg.Reason(err); got != "no free public IP address left" {
		t.Errorf("got %q (%v)", got, err)
	}
}
