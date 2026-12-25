package members

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/pools"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// resolver answers "address on subnet" by pod name; an unknown pod is an error.
type resolver map[string][2]string

func (r resolver) Resolve(_ context.Context, ns string, ep discoveryv1.Endpoint, family corev1.IPFamily) (string, string, error) {
	a, ok := r[ns+"/"+ep.TargetRef.Name+"/"+string(family)]
	if !ok {
		return "", "", errors.New("not known")
	}
	return a[0], a[1], nil
}

func ptr[T any](v T) *T { return &v }

func ep(pod, addr string, ready *bool) discoveryv1.Endpoint {
	return discoveryv1.Endpoint{Addresses: []string{addr}, Conditions: discoveryv1.EndpointConditions{Ready: ready},
		TargetRef: &corev1.ObjectReference{Kind: "Pod", Name: pod}}
}

func slice(family corev1.IPFamily, portName *string, port int32, eps ...discoveryv1.Endpoint) discoveryv1.EndpointSlice {
	return discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Namespace: "ns"}, AddressType: discoveryv1.AddressType(family),
		Ports: []discoveryv1.EndpointPort{{Name: portName, Port: &port}}, Endpoints: eps}
}

func show(ms []pools.BatchUpdateMemberOpts) string {
	var out []string
	for _, m := range ms {
		out = append(out, *m.Name+"="+m.Address+"@"+*m.SubnetID)
	}
	return strings.Join(out, " ")
}

// The resolver's address goes in, not the slice's: a pod whose first interface is on
// another network is listed there under an address the load balancer cannot reach.
func TestBuild(t *testing.T) {
	r := resolver{
		"ns/a/IPv4": {"10.0.0.1", "v4-a"}, "ns/b/IPv4": {"10.0.1.1", "v4-b"},
		"ns/a/IPv6": {"fd00::1", "v6-a"},
	}
	v4, v6 := corev1.IPv4Protocol, corev1.IPv6Protocol
	for name, tc := range map[string]struct {
		slices []discoveryv1.EndpointSlice
		port   corev1.ServicePort
		family corev1.IPFamily
		want   string
	}{
		"address and subnet are the resolver's": {[]discoveryv1.EndpointSlice{slice(v4, nil, 80, ep("a", "192.0.2.1", nil), ep("b", "192.0.2.2", ptr(true)))},
			corev1.ServicePort{}, v4, "a=10.0.0.1@v4-a b=10.0.1.1@v4-b"},
		"only the family asked for": {[]discoveryv1.EndpointSlice{slice(v4, nil, 80, ep("a", "192.0.2.1", nil)), slice(v6, nil, 80, ep("a", "fd00::9", nil))},
			corev1.ServicePort{}, v6, "a=fd00::1@v6-a"},
		"not ready is left out": {[]discoveryv1.EndpointSlice{slice(v4, nil, 80, ep("a", "192.0.2.1", ptr(false)), ep("b", "192.0.2.2", nil))},
			corev1.ServicePort{}, v4, "b=10.0.1.1@v4-b"},
		"a slice without the port is left out": {[]discoveryv1.EndpointSlice{slice(v4, ptr("dns"), 53, ep("a", "192.0.2.1", nil)), slice(v4, ptr("web"), 80, ep("b", "192.0.2.2", nil))},
			corev1.ServicePort{Name: "web"}, v4, "b=10.0.1.1@v4-b"},
		"an endpoint in two slices is one member": {[]discoveryv1.EndpointSlice{slice(v4, nil, 80, ep("a", "192.0.2.1", nil)), slice(v4, nil, 80, ep("a", "192.0.2.1", nil))},
			corev1.ServicePort{}, v4, "a=10.0.0.1@v4-a"},
	} {
		got, err := Build(context.Background(), r, tc.slices, tc.port, tc.family)
		if err != nil || show(got) != tc.want {
			t.Errorf("%s: got %q, %v; want %q", name, show(got), err, tc.want)
		}
	}
}

// Returning the members that did resolve would remove the others from the pool.
func TestAnEndpointThatDoesNotResolveFailsTheSet(t *testing.T) {
	for name, r := range map[string]resolver{
		"unknown":   {"ns/a/IPv4": {"10.0.0.1", "s"}},
		"no subnet": {"ns/a/IPv4": {"10.0.0.1", "s"}, "ns/b/IPv4": {"10.0.0.2", ""}},
	} {
		got, err := Build(context.Background(), r, []discoveryv1.EndpointSlice{
			slice(corev1.IPv4Protocol, nil, 80, ep("a", "192.0.2.1", nil), ep("b", "192.0.2.2", nil))}, corev1.ServicePort{}, corev1.IPv4Protocol)
		if err == nil || got != nil || !strings.Contains(err.Error(), "member b") {
			t.Errorf("%s: got %v, %v", name, got, err)
		}
	}
}

type fakePools struct {
	live   []pools.Member
	err    error
	writes int
}

func (f *fakePools) ListMembers(context.Context, string) ([]pools.Member, error) {
	return f.live, f.err
}
func (f *fakePools) SetMembers(context.Context, string, string, []pools.BatchUpdateMemberOpts) error {
	f.writes++
	return nil
}

func TestSyncWritesOnlyADifference(t *testing.T) {
	live := func(addrs ...string) (out []pools.Member) {
		for _, a := range addrs {
			out = append(out, pools.Member{Address: a, ProtocolPort: 80, SubnetID: "s", Weight: 7})
		}
		return
	}
	want := func(addrs ...string) (out []pools.BatchUpdateMemberOpts) {
		for _, a := range addrs {
			out = append(out, pools.BatchUpdateMemberOpts{Address: a, ProtocolPort: 80, SubnetID: ptr("s")})
		}
		return
	}
	otherPort, otherSubnet := live("a", "b"), live("a", "b")
	otherPort[0].ProtocolPort, otherSubnet[0].SubnetID = 81, "t"
	for name, tc := range map[string]struct {
		pool    fakePools
		desired []pools.BatchUpdateMemberOpts
		writes  int
	}{
		"same, another order":       {fakePools{live: live("b", "a")}, want("a", "b"), 0},
		"same, IPv6 spelled out":    {fakePools{live: live("fd00:0:0::0001")}, want("fd00::1"), 0},
		"both empty":                {fakePools{}, nil, 0},
		"one more":                  {fakePools{live: live("a")}, want("a", "b"), 1},
		"one fewer":                 {fakePools{live: live("a", "b")}, want("a"), 1},
		"last one gone":             {fakePools{live: live("a")}, nil, 1},
		"another port":              {fakePools{live: otherPort}, want("a", "b"), 1},
		"another subnet":            {fakePools{live: otherSubnet}, want("a", "b"), 1},
		"a repeat hides a leftover": {fakePools{live: live("a", "b")}, want("a", "a"), 1},
		"cannot be read":            {fakePools{live: live("a"), err: errors.New("x")}, want("a"), 1},
	} {
		if err := Sync(context.Background(), &tc.pool, "lb", "pool", tc.desired); err != nil || tc.pool.writes != tc.writes {
			t.Errorf("%s: %d writes, %v; want %d", name, tc.pool.writes, err, tc.writes)
		}
	}
}

func TestFamilyOf(t *testing.T) {
	if FamilyOf("10.0.0.1") != corev1.IPv4Protocol || FamilyOf("fd00::1") != corev1.IPv6Protocol {
		t.Error("wrong family")
	}
}
