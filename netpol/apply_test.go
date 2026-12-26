package netpol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	th "github.com/gophercloud/gophercloud/v2/testhelper"
	"github.com/gophercloud/gophercloud/v2/testhelper/client"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// applyFixture answers for an empty project and keeps the writes in order.
func applyFixture(t *testing.T) (*Neutron, *[]string) {
	fs := th.SetupHTTP()
	t.Cleanup(fs.Teardown)
	writes := &[]string{}
	made := 0
	fs.Mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"address_groups":[],"security_groups":[],"security_group_rules":[],"address_group":{"addresses":[]}}`))
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		b, _ := json.Marshal(body)
		*writes = append(*writes, r.Method+" "+r.URL.Path+" "+string(b))
		made++
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusCreated)
		}
		_, _ = fmt.Fprintf(w, `{"address_group":{"id":"ag%d"},"security_group":{"id":"sg%d"},"security_group_rules":[]}`, made, made)
	})
	return &Neutron{Naming: testNaming, Client: client.ServiceClient(fs)}, writes
}

func ingressFrom(labels map[string]string) *networkingv1.NetworkPolicy {
	p := &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "p"},
		Spec: networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}}}
	if labels != nil {
		p.Spec.Ingress = []networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{
			{PodSelector: &metav1.LabelSelector{MatchLabels: labels}}}}}
	}
	return p
}

func apply(t *testing.T, n *Neutron, p *networkingv1.NetworkPolicy, f func(context.Context, PeerSelector) ([]string, error)) (string, error) {
	t.Helper()
	tr, err := Translate(p)
	if err != nil {
		t.Fatal(err)
	}
	return n.ApplyPolicy(t.Context(), p.Namespace, p.Name, tr, f)
}

// The rules point at the peers' group, so it has to exist and hold its addresses first.
func TestApplyPolicyWritesPeersThenRules(t *testing.T) {
	n, writes := applyFixture(t)
	id, err := apply(t, n, ingressFrom(map[string]string{"app": "web"}), func(_ context.Context, sel PeerSelector) ([]string, error) {
		if sel.Namespace != "ns" {
			t.Errorf("asked about namespace %q", sel.Namespace)
		}
		return []string{"10.0.0.7"}, nil
	})
	if err != nil || !strings.HasPrefix(id, "sg") {
		t.Fatalf("id %q, %v", id, err)
	}
	all := strings.Join(*writes, "\n")
	last := -1
	for _, want := range []string{"tst-peers-", "10.0.0.7", testNaming.PolicyGroup("ns", "p"), `"remote_address_group_id":"ag1"`} {
		at := strings.Index(all, want)
		if at <= last {
			t.Fatalf("%q is missing or out of order in:\n%s", want, all)
		}
		last = at
	}
}

func TestApplyPolicyThatAllowsNothingMakesNoGroup(t *testing.T) {
	n, writes := applyFixture(t)
	if id, err := apply(t, n, ingressFrom(nil), nil); id != "" || err != nil || len(*writes) != 0 {
		t.Errorf("id %q, %v, wrote %v", id, err, *writes)
	}
}

// An unanswered question is not "no peers": writing that would cut off pods that are
// allowed.
func TestApplyPolicyWritesNothingWhenPeersAreUnknown(t *testing.T) {
	n, writes := applyFixture(t)
	unknown := errors.New("not listed")
	id, err := apply(t, n, ingressFrom(map[string]string{"app": "web"}), func(context.Context, PeerSelector) ([]string, error) { return nil, unknown })
	if id != "" || !errors.Is(err, unknown) || len(*writes) != 0 {
		t.Errorf("id %q, %v, wrote %v", id, err, *writes)
	}
}

func TestPodAddresses(t *testing.T) {
	for name, tc := range map[string]struct {
		status corev1.PodStatus
		want   []string
	}{
		"both stacks": {corev1.PodStatus{PodIP: "10.0.0.1", PodIPs: []corev1.PodIP{{IP: "10.0.0.1"}, {IP: "fd00::1"}}}, []string{"10.0.0.1", "fd00::1"}},
		"first only":  {corev1.PodStatus{PodIP: "10.0.0.1"}, []string{"10.0.0.1"}},
		"none yet":    {corev1.PodStatus{PodIPs: []corev1.PodIP{{}}}, nil},
	} {
		if got := PodAddresses(&corev1.Pod{Status: tc.status}); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

// Both controllers already have groups under these names in clusters with an id.
func TestClusterNamesAreKept(t *testing.T) {
	zun, tron := Naming{Prefix: "knp", Product: "kubezun"}, Naming{Prefix: "ktn", Product: "kubetron"}
	if zun.ForCluster("") != zun || ClusterTag("") != "" {
		t.Error("no id must change nothing")
	}
	if got, want := zun.ForCluster("east"), (Naming{Prefix: "knp-6bdb262b", Product: "kubezun:east"}); got != want {
		t.Errorf("%+v, want %+v", got, want)
	}
	if got, want := tron.ForCluster("east"), (Naming{Prefix: "ktn-6bdb262b", Product: "kubetron:east"}); got != want {
		t.Errorf("%+v, want %+v", got, want)
	}
	if a, b := zun.ForCluster("east").peerPrefix(), zun.ForCluster("east-2").peerPrefix(); strings.HasPrefix(b, a) || strings.HasPrefix(a, b) {
		t.Errorf("%q and %q overlap", a, b)
	}
}

func TestSamePolicyInputs(t *testing.T) {
	pod := func(change func(*corev1.Pod)) *corev1.Pod {
		p := &corev1.Pod{}
		p.Labels = map[string]string{"app": "web"}
		p.Status.PodIP, p.Status.PodIPs = "10.0.0.1", []corev1.PodIP{{IP: "10.0.0.1"}}
		change(p)
		return p
	}
	base := pod(func(*corev1.Pod) {})
	for name, tc := range map[string]struct {
		change func(*corev1.Pod)
		same   bool
	}{
		"status churn": {func(p *corev1.Pod) { p.Status.Phase = corev1.PodRunning; p.Status.Message = "x" }, true},
		"annotation":   {func(p *corev1.Pod) { p.Annotations = map[string]string{"a": "b"} }, true},
		"label":        {func(p *corev1.Pod) { p.Labels["app"] = "db" }, false},
		"address":      {func(p *corev1.Pod) { p.Status.PodIPs = append(p.Status.PodIPs, corev1.PodIP{IP: "fd00::1"}) }, false},
		"finished":     {func(p *corev1.Pod) { p.Status.Phase = corev1.PodSucceeded }, false},
	} {
		if got := SamePolicyInputs(base, pod(tc.change)); got != tc.same {
			t.Errorf("%s: %v", name, got)
		}
	}
}
