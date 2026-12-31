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

type iface struct{ router, owner, ip string }

// topology is one subnet, the router interfaces a tenant sees on it, and the routers
// it may read. A router absent from routers answers 404, as one of another project.
type topology struct {
	gatewayIP string
	ifaces    []iface
	routers   map[string]string // router id -> external network, "" for none
	external  []string          // external networks the tenant sees
	fail      string            // path prefix that answers 503
	reads     int
}

func (tp *topology) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	tp.reads++
	path := strings.TrimPrefix(r.URL.Path, "/v2.0/")
	if tp.fail != "" && strings.HasPrefix(path, tp.fail) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	switch {
	case path == "subnets/sub":
		_ = json.NewEncoder(w).Encode(map[string]any{"subnet": map[string]any{"id": "sub", "network_id": "net", "gateway_ip": tp.gatewayIP}})
	case path == "ports":
		q := r.URL.Query()
		if q.Get("fixed_ips") != "subnet_id=sub" {
			http.Error(w, `{}`, http.StatusBadRequest)
			return
		}
		ports := []map[string]any{}
		for _, i := range tp.ifaces {
			if q.Get("device_owner") != i.owner {
				continue
			}
			ports = append(ports, map[string]any{"id": "port-" + i.router, "device_id": i.router, "device_owner": i.owner,
				"fixed_ips": []map[string]string{{"subnet_id": "other", "ip_address": "198.51.100.1"}, {"subnet_id": "sub", "ip_address": i.ip}}})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ports": ports})
	case path == "ports/pod":
		_ = json.NewEncoder(w).Encode(map[string]any{"port": map[string]any{"id": "pod", "fixed_ips": []map[string]string{
			{"subnet_id": "sub6", "ip_address": "2001:db8::5"}, {"subnet_id": "sub", "ip_address": "192.0.2.5"}}}})
	case strings.HasPrefix(path, "routers/"):
		network, known := tp.routers[strings.TrimPrefix(path, "routers/")]
		if !known {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		router := map[string]any{"id": strings.TrimPrefix(path, "routers/"), "external_gateway_info": nil}
		if network != "" {
			router["external_gateway_info"] = map[string]any{"network_id": network}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"router": router})
	case path == "networks":
		if r.URL.Query().Get("router:external") != "true" {
			http.Error(w, `{}`, http.StatusBadRequest)
			return
		}
		nets := []map[string]any{}
		for _, id := range tp.external {
			nets = append(nets, map[string]any{"id": id, "router:external": true})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"networks": nets})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (tp *topology) client(t *testing.T) *gophercloud.ServiceClient {
	srv := httptest.NewServer(tp)
	t.Cleanup(srv.Close)
	return &gophercloud.ServiceClient{ProviderClient: &gophercloud.ProviderClient{HTTPClient: *srv.Client()}, Endpoint: srv.URL + "/v2.0/"}
}

const plain, distributed, replicated = "network:router_interface", "network:router_interface_distributed", "network:ha_router_replicated_interface"

func TestExternalNetworkIsTheRoutersGateway(t *testing.T) {
	for _, owner := range []string{plain, distributed, replicated} {
		tp := &topology{gatewayIP: "192.0.2.1", ifaces: []iface{{"r1", owner, "192.0.2.1"}}, routers: map[string]string{"r1": "ext"}}
		got, err := ExternalNetwork(context.Background(), tp.client(t), "sub")
		if err != nil || got != "ext" {
			t.Errorf("%s: got %q, %v", owner, got, err)
		}
	}
}

// Neutron itself prefers the router that is the subnet's gateway.
func TestGatewayRouterWinsOverAnother(t *testing.T) {
	tp := &topology{gatewayIP: "192.0.2.1",
		ifaces:  []iface{{"side", plain, "192.0.2.9"}, {"gw", plain, "192.0.2.1"}},
		routers: map[string]string{"side": "ext-b", "gw": "ext-a"}}
	got, err := ExternalNetwork(context.Background(), tp.client(t), "sub")
	if err != nil || got != "ext-a" {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestGatewayRouterWithoutGatewayYieldsToTheOthers(t *testing.T) {
	tp := &topology{gatewayIP: "192.0.2.1",
		ifaces:  []iface{{"gw", plain, "192.0.2.1"}, {"a", plain, "192.0.2.8"}, {"b", plain, "192.0.2.9"}},
		routers: map[string]string{"gw": "", "a": "ext", "b": "ext"}}
	got, err := ExternalNetwork(context.Background(), tp.client(t), "sub")
	if err != nil || got != "ext" {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestRoutersToDifferentNetworksAreAmbiguous(t *testing.T) {
	tp := &topology{gatewayIP: "192.0.2.1",
		ifaces:  []iface{{"a", plain, "192.0.2.8"}, {"b", plain, "192.0.2.9"}},
		routers: map[string]string{"a": "ext-a", "b": "ext-b"}}
	_, err := ExternalNetwork(context.Background(), tp.client(t), "sub")
	if !errors.Is(err, ErrAmbiguous) {
		t.Errorf("got %v", err)
	}
}

func TestRouterWithoutGatewayIsNoExternalNetwork(t *testing.T) {
	tp := &topology{gatewayIP: "192.0.2.1", ifaces: []iface{{"r1", plain, "192.0.2.1"}}, routers: map[string]string{"r1": ""}}
	_, err := ExternalNetwork(context.Background(), tp.client(t), "sub")
	if !errors.Is(err, ErrNoGateway) {
		t.Errorf("got %v", err)
	}
}

// A router of another project answers 404, and a subnet may show no interface at
// all: neither says there is no way out.
func TestUnreadableRouterAndNoInterfaceAreNotVisible(t *testing.T) {
	for name, tp := range map[string]*topology{
		"router of another project": {gatewayIP: "192.0.2.1", ifaces: []iface{{"r1", plain, "192.0.2.1"}}},
		"no interface":              {gatewayIP: "192.0.2.1"},
	} {
		_, err := ExternalNetwork(context.Background(), tp.client(t), "sub")
		if !errors.Is(err, ErrNotVisible) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

// Neutron not answering is none of the above: nothing may be concluded from it.
func TestNeutronFailingIsNotAnAnswer(t *testing.T) {
	for _, fail := range []string{"subnets", "ports", "routers"} {
		tp := &topology{gatewayIP: "192.0.2.1", ifaces: []iface{{"r1", plain, "192.0.2.1"}}, routers: map[string]string{"r1": "ext"}, fail: fail}
		_, err := ExternalNetwork(context.Background(), tp.client(t), "sub")
		if err == nil || errors.Is(err, ErrNotVisible) || errors.Is(err, ErrNoGateway) || errors.Is(err, ErrAmbiguous) {
			t.Errorf("%s failing: got %v", fail, err)
		}
	}
}

// A dual-stack port is on two subnets: the address to be bound says which.
func TestSubnetOfIsThatOfTheAddress(t *testing.T) {
	tp := &topology{}
	c := tp.client(t)
	if got, err := SubnetOf(context.Background(), c, "pod", "192.0.2.5"); err != nil || got != "sub" {
		t.Errorf("got %q, %v", got, err)
	}
	if got, err := SubnetOf(context.Background(), c, "pod", ""); err != nil || got != "sub" {
		t.Errorf("no address given, first IPv4: got %q, %v", got, err)
	}
	if _, err := SubnetOf(context.Background(), c, "pod", "192.0.2.77"); err == nil {
		t.Error("an address the port does not have was accepted")
	}
}

func TestCandidatesAreTheOneFoundOrAllVisible(t *testing.T) {
	found := &topology{gatewayIP: "192.0.2.1", ifaces: []iface{{"r1", plain, "192.0.2.1"}}, routers: map[string]string{"r1": "ext"}, external: []string{"ext", "other"}}
	if got, err := Candidates(context.Background(), found.client(t), "sub"); err != nil || len(got) != 1 || got[0] != "ext" {
		t.Errorf("found: got %v, %v", got, err)
	}
	hidden := &topology{gatewayIP: "192.0.2.1", ifaces: []iface{{"r1", plain, "192.0.2.1"}}, external: []string{"ext", "other"}}
	if got, err := Candidates(context.Background(), hidden.client(t), "sub"); err != nil || len(got) != 2 {
		t.Errorf("hidden: got %v, %v", got, err)
	}
	none := &topology{gatewayIP: "192.0.2.1", ifaces: []iface{{"r1", plain, "192.0.2.1"}}, routers: map[string]string{"r1": ""}, external: []string{"ext"}}
	if _, err := Candidates(context.Background(), none.client(t), "sub"); !errors.Is(err, ErrNoGateway) {
		t.Errorf("no gateway: got %v", err)
	}
}
