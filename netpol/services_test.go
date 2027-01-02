package netpol

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
)

const svcVIP = "192.0.2.9"

func svcPod(name, app, ip string) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: name, Labels: map[string]string{"app": app}},
		Status: corev1.PodStatus{PodIP: ip, PodIPs: []corev1.PodIP{{IP: ip}}}}
}

// backendsOf is a Service of one port, 80, in front of port 8080 of the given pods.
func backendsOf(proto corev1.Protocol, name, clusterIP string, pods ...*corev1.Pod) ServiceBackends {
	portName, port := "http", int32(8080)
	slice := &discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Namespace: "ns", Name: name + "-1", Labels: map[string]string{discoveryv1.LabelServiceName: name}},
		AddressType: discoveryv1.AddressTypeIPv4,
		Ports:       []discoveryv1.EndpointPort{{Name: &portName, Protocol: &proto, Port: &port}},
	}
	for _, p := range pods {
		slice.Endpoints = append(slice.Endpoints, discoveryv1.Endpoint{Addresses: []string{p.Status.PodIP},
			TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: p.Namespace, Name: p.Name}})
	}
	return ServiceBackends{
		Service: &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: name},
			Spec: corev1.ServiceSpec{ClusterIP: clusterIP, ClusterIPs: []string{clusterIP},
				Ports: []corev1.ServicePort{{Name: "http", Protocol: proto, Port: 80}}}},
		Slices: []*discoveryv1.EndpointSlice{slice}}
}

func tcp(name, clusterIP string, pods ...*corev1.Pod) ServiceBackends {
	return backendsOf(corev1.ProtocolTCP, name, clusterIP, pods...)
}

func egressTo(to []networkingv1.NetworkPolicyPeer, ports ...int) *networkingv1.NetworkPolicy {
	r := networkingv1.NetworkPolicyEgressRule{To: to}
	for _, p := range ports {
		n := intstr.FromInt32(int32(p))
		r.Ports = append(r.Ports, networkingv1.NetworkPolicyPort{Port: &n})
	}
	return &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "out"},
		Spec: networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Egress: []networkingv1.NetworkPolicyEgressRule{r}}}
}

func labelled(app string) []networkingv1.NetworkPolicyPeer {
	return []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": app}}}}
}

func ipBlock(cidr string) []networkingv1.NetworkPolicyPeer {
	return []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: cidr}}}
}

// An egress rule names the pods behind a Service, and Kubernetes lets the traffic to
// the Service through with them. OVN judges a new connection by the address it was
// opened to, so the Service's own address has to be allowed as well.
func TestServiceRules(t *testing.T) {
	srv1, srv2 := svcPod("srv-1", "srv", "10.0.0.11"), svcPod("srv-2", "srv", "10.0.0.12")
	other := svcPod("other", "other", "10.0.0.13")
	gone := svcPod("gone", "srv", "10.0.0.14")     // in a slice, no longer a pod
	moved := svcPod("srv-1", "srv", "10.0.0.99")   // srv-1 under the address it had before
	ended := svcPod("ended", "other", "10.0.0.15") // still an object, its port gone
	ended.Status.Phase = corev1.PodSucceeded
	live := []*corev1.Pod{srv1, srv2, other, ended}

	ingressOnly := egressTo(labelled("srv"), 8080)
	ingressOnly.Spec.PolicyTypes = []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}
	byHand := tcp("srv", svcVIP, srv1)
	byHand.Slices[0].Endpoints = append(byHand.Slices[0].Endpoints, discoveryv1.Endpoint{Addresses: []string{"203.0.113.7"}})
	two := tcp("srv", svcVIP, srv1)
	two.Service.Spec.ClusterIPs = []string{svcVIP, "fd00::9"}
	unnamed := tcp("srv", svcVIP, srv1)
	unnamed.Service.Spec.Ports[0].Name, unnamed.Slices[0].Ports[0].Name = "", nil

	ports := tcp("srv", svcVIP, srv1)
	metrics, m := "metrics", int32(9090)
	ports.Service.Spec.Ports = append(ports.Service.Spec.Ports, corev1.ServicePort{Name: metrics, Protocol: corev1.ProtocolTCP, Port: 90})
	ports.Slices[0].Ports = append(ports.Slices[0].Ports, discoveryv1.EndpointPort{Name: &metrics, Protocol: ports.Slices[0].Ports[0].Protocol, Port: &m})

	for _, c := range []struct {
		name     string
		policy   *networkingv1.NetworkPolicy
		services []ServiceBackends
		want     []string
		refused  string
	}{
		{"by pod and target port", egressTo(labelled("srv"), 8080), []ServiceBackends{tcp("srv", svcVIP, srv1, srv2)}, []string{svcVIP + "/32 TCP 80"}, ""},
		{"by target port alone", egressTo(nil, 8080), []ServiceBackends{tcp("srv", svcVIP, srv1, other)}, []string{svcVIP + "/32 TCP 80"}, ""},
		{"by pod alone", egressTo(labelled("srv")), []ServiceBackends{tcp("srv", svcVIP, srv1)}, []string{svcVIP + "/32 TCP 80"}, ""},
		{"by the backends' range", egressTo(ipBlock("10.0.0.0/24"), 8080), []ServiceBackends{tcp("srv", svcVIP, srv1)}, []string{svcVIP + "/32 TCP 80"}, ""},
		{"a port without a name", egressTo(labelled("srv"), 8080), []ServiceBackends{unnamed}, []string{svcVIP + "/32 TCP 80"}, ""},
		{"each port by its own target", egressTo(labelled("srv"), 9090), []ServiceBackends{ports}, []string{svcVIP + "/32 TCP 90"}, ""},
		{"a backend already deleted does not count", egressTo(labelled("srv"), 8080), []ServiceBackends{tcp("srv", svcVIP, srv1, gone)}, []string{svcVIP + "/32 TCP 80"}, ""},
		{"an address the pod no longer has does not count", egressTo(labelled("srv"), 8080), []ServiceBackends{tcp("srv", svcVIP, srv2, moved)}, []string{svcVIP + "/32 TCP 80"}, ""},
		{"a backend that has ended does not count", egressTo(labelled("srv"), 8080), []ServiceBackends{tcp("srv", svcVIP, srv1, ended)}, []string{svcVIP + "/32 TCP 80"}, ""},
		{"only the address family the backends have", egressTo(labelled("srv"), 8080), []ServiceBackends{two}, []string{svcVIP + "/32 TCP 80"}, ""},
		{"two Services, in order", egressTo(labelled("srv"), 8080), []ServiceBackends{tcp("zz", "192.0.2.8", srv2), tcp("aa", svcVIP, srv1)},
			[]string{svcVIP + "/32 TCP 80", "192.0.2.8/32 TCP 80"}, ""},
		{"the Service port is not the target port", egressTo(labelled("srv"), 80), []ServiceBackends{tcp("srv", svcVIP, srv1)}, nil, ""},
		{"another protocol", egressTo(labelled("srv"), 8080), []ServiceBackends{backendsOf(corev1.ProtocolUDP, "srv", svcVIP, srv1)}, nil, ""},
		{"a Service of other pods", egressTo(labelled("srv"), 8080), []ServiceBackends{tcp("other", svcVIP, other)}, nil, ""},
		{"only some of the backends", egressTo(labelled("srv"), 8080), []ServiceBackends{tcp("mixed", svcVIP, srv1, other)}, nil, "Service mixed port 80/TCP"},
		{"a backend written by hand is taken at its word", egressTo(labelled("srv"), 8080), []ServiceBackends{byHand}, nil, "Service srv port 80/TCP"},
		{"headless", egressTo(labelled("srv"), 8080), []ServiceBackends{tcp("srv", corev1.ClusterIPNone, srv1)}, nil, ""},
		{"the address is allowed already", egressTo(ipBlock("192.0.2.0/24")), []ServiceBackends{tcp("srv", svcVIP, srv1)}, nil, ""},
		{"everything is allowed already", egressTo(nil), []ServiceBackends{tcp("srv", svcVIP, srv1)}, nil, ""},
		{"egress the policy does not govern", ingressOnly, []ServiceBackends{tcp("srv", svcVIP, srv1)}, nil, ""},
		{"no backend", egressTo(labelled("srv"), 8080), []ServiceBackends{tcp("srv", svcVIP)}, nil, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr, err := Translate(c.policy)
			if err != nil {
				t.Fatal(err)
			}
			addresses := func(_ context.Context, sel PeerSelector) ([]string, error) {
				var out []string
				for _, p := range live {
					if sel.Pods.Matches(labels.Set(p.Labels)) && !PodFinished(p) {
						out = append(out, PodAddresses(p)...)
					}
				}
				return out, nil
			}
			pod := func(_ context.Context, namespace, name string) (*corev1.Pod, error) {
				for _, p := range live {
					if p.Namespace == namespace && p.Name == name {
						return p, nil
					}
				}
				return nil, nil
			}
			rules, refused, err := ServiceRules(context.Background(), tr, addresses, c.services, pod)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, r := range rules {
				if r.Direction != Egress {
					t.Errorf("direction %s", r.Direction)
				}
				for _, p := range r.Peers {
					for _, port := range r.Ports {
						if port.Min != port.Max {
							t.Errorf("a range: %+v", port)
						}
						got = append(got, fmt.Sprintf("%s %s %d", p.CIDR, port.Protocol, port.Min))
					}
				}
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("allowed %v, want %v", got, c.want)
			}
			if said := RefusalMessage(refused); (c.refused == "") != (len(refused) == 0) || !strings.Contains(said, c.refused) {
				t.Errorf("refused %q, want it to name %q", said, c.refused)
			}
		})
	}
}

// A failure to look something up is not "no Service": the rules a policy already has
// would be taken away.
func TestServiceRulesPassesFailuresOn(t *testing.T) {
	srv, other := svcPod("srv-1", "srv", "10.0.0.11"), svcPod("other", "other", "10.0.0.13")
	tr, err := Translate(egressTo(labelled("srv"), 8080))
	if err != nil {
		t.Fatal(err)
	}
	ok := func(context.Context, PeerSelector) ([]string, error) { return []string{"10.0.0.11"}, nil }
	failing := func(context.Context, PeerSelector) ([]string, error) { return nil, fmt.Errorf("no answer") }
	noPod := func(context.Context, string, string) (*corev1.Pod, error) { return nil, fmt.Errorf("no answer") }
	if _, _, err := ServiceRules(context.Background(), tr, failing, []ServiceBackends{tcp("srv", svcVIP, srv)},
		func(context.Context, string, string) (*corev1.Pod, error) { return nil, nil }); err == nil {
		t.Error("the peers could not be read and nothing said so")
	}
	if _, _, err := ServiceRules(context.Background(), tr, ok, []ServiceBackends{tcp("srv", svcVIP, srv, other)}, noPod); err == nil {
		t.Error("a backend could not be read and nothing said so")
	}
}

// What a Service's rules follow from, and nothing else, recomputes the policies: a
// slice is rewritten each time a pod's readiness turns.
func TestSameServiceInputs(t *testing.T) {
	b := tcp("srv", svcVIP, svcPod("srv-1", "srv", "10.0.0.11"))
	slice, svc := b.Slices[0], b.Service
	no := false
	editSlice := func(f func(*discoveryv1.EndpointSlice)) *discoveryv1.EndpointSlice {
		o := slice.DeepCopy()
		f(o)
		return o
	}
	editSvc := func(f func(*corev1.Service)) *corev1.Service { o := svc.DeepCopy(); f(o); return o }
	for name, c := range map[string]struct{ got, same bool }{
		"readiness": {SameBackendInputs(slice, editSlice(func(s *discoveryv1.EndpointSlice) { s.Endpoints[0].Conditions.Ready = &no })), true},
		"address":   {SameBackendInputs(slice, editSlice(func(s *discoveryv1.EndpointSlice) { s.Endpoints[0].Addresses = []string{"10.0.0.12"} })), false},
		"target":    {SameBackendInputs(slice, editSlice(func(s *discoveryv1.EndpointSlice) { *s.Ports[0].Port = 9090 })), false},
		"owner":     {SameBackendInputs(slice, editSlice(func(s *discoveryv1.EndpointSlice) { s.Labels[discoveryv1.LabelServiceName] = "b" })), false},
		"pod":       {SameBackendInputs(slice, editSlice(func(s *discoveryv1.EndpointSlice) { s.Endpoints[0].TargetRef.Name = "b" })), false},
		"status":    {SameServiceInputs(svc, editSvc(func(s *corev1.Service) { s.Annotations = map[string]string{"a": "b"} })), true},
		"port":      {SameServiceInputs(svc, editSvc(func(s *corev1.Service) { s.Spec.Ports[0].Port = 81 })), false},
		"clusterIP": {SameServiceInputs(svc, editSvc(func(s *corev1.Service) { s.Spec.ClusterIPs = []string{"192.0.2.10"} })), false},
	} {
		if c.got != c.same {
			t.Errorf("%s: same=%v, want %v", name, c.got, c.same)
		}
	}
}
