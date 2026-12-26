package tenantmsg

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/gophercloud/gophercloud/v2"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

func answer(method, path string, code int, body string) error {
	return fmt.Errorf("creating x (vip-subnet=8c1f0e5e-0000-4000-8000-000000000001): %w", gophercloud.ErrUnexpectedResponseCode{
		Method: method, URL: "http://10.32.32.130" + path, Expected: []int{201}, Actual: code, Body: []byte(body),
	})
}

type unprovisioned struct{}

func (unprovisioned) Error() string { return "no profile kubezoo-tenants/x" }
func (unprovisioned) TenantMessage() string {
	return "this tenant is not provisioned for it in this region"
}

func TestReason(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"octavia load balancer quota", answer("POST", "/load-balancer/v2.0/lbaas/loadbalancers", http.StatusForbidden,
			`{"faultcode": "Client", "faultstring": "Quota has been met for resources: Load Balancer", "debuginfo": null}`),
			"exceeded quota: project quota, requested: loadbalancers=1"},
		{"octavia health monitor quota", answer("POST", "/load-balancer/v2.0/lbaas/healthmonitors", http.StatusForbidden,
			`{"faultstring": "Quota has been met for resources: Health Monitor"}`),
			"exceeded quota: project quota, requested: healthmonitors=1"},
		// One request carries the whole member set, so the number is not 1.
		{"octavia member quota", answer("PUT", "/load-balancer/v2.0/lbaas/pools/p/members", http.StatusForbidden,
			`{"faultstring": "Quota has been met for resources: Member"}`),
			"exceeded quota: project quota, requested: members"},
		{"neutron port quota", answer("POST", "/networking/v2.0/ports", http.StatusConflict,
			`{"NeutronError": {"type": "OverQuota", "message": "Quota exceeded for resources: ['port'].", "detail": ""}}`),
			"exceeded quota: project quota, requested: ports=1"},
		{"neutron floating IP quota", answer("POST", "/networking/v2.0/floatingips", http.StatusConflict,
			`{"NeutronError": {"type": "OverQuota", "message": "Quota exceeded for resources: ['floatingip'].", "detail": ""}}`),
			"exceeded quota: project quota, requested: floatingips=1"},
		{"neutron security group quota", answer("POST", "/networking/v2.0/security-groups", http.StatusConflict,
			`{"NeutronError": {"type": "OverQuota", "message": "Quota exceeded for resources: ['security_group']."}}`),
			"exceeded quota: project quota, requested: securitygroups=1"},
		{"a quota that names no resource", answer("POST", "/key-manager/v1/secrets", http.StatusForbidden,
			`{"code": 403, "title": "Forbidden", "description": "Creation not allowed because a quota has been reached"}`),
			"exceeded quota: project quota"},
		{"no address left", answer("POST", "/networking/v2.0/ports", http.StatusConflict,
			`{"NeutronError": {"type": "IpAddressGenerationFailure", "message": "No more IP addresses available on network 8c1f."}}`),
			"no free IP address left on the tenant network"},
		{"no public address left", answer("POST", "/networking/v2.0/floatingips", http.StatusBadRequest,
			`{"NeutronError": {"type": "ExternalIpAddressExhausted", "message": "x"}}`),
			"no free public IP address left"},
		{"forbidden", answer("POST", "/networking/v2.0/ports", http.StatusForbidden, `{"NeutronError": {"type": "PolicyNotAuthorized"}}`),
			"not permitted by the platform; contact the platform operator"},
		// Not the 403 sentence: a tenant would look for it in their own RBAC.
		{"unauthorized", answer("GET", "/networking/v2.0/ports", http.StatusUnauthorized, ``),
			"the platform's credential for this project was not accepted; contact the platform operator"},
		{"bad request", answer("POST", "/networking/v2.0/ports", http.StatusBadRequest, `{"NeutronError": {"type": "InvalidInput", "message": "network 8c1f"}}`),
			"the platform refused the request"},
		{"not found", answer("GET", "/networking/v2.0/ports/8c1f", http.StatusNotFound, ``), "the platform refused the request"},
		{"rate limited", answer("POST", "/networking/v2.0/ports", http.StatusTooManyRequests, ``),
			"the platform could not complete it; it will be retried"},
		{"server error", answer("POST", "/networking/v2.0/ports", http.StatusInternalServerError, ``),
			"the platform could not complete it; it will be retried"},
		{"an error type with its own words", fmt.Errorf("resolving: %w", unprovisioned{}),
			"this tenant is not provisioned for it in this region"},
		{"load balancer busy", answer("PUT", "/load-balancer/v2.0/lbaas/pools/p", http.StatusConflict,
			`{"faultcode": "Client", "faultstring": "Pool 8c1f0e5e-0000-4000-8000-000000000001 is immutable and cannot be updated."}`),
			"an earlier change to the load balancer is still being applied; it will be retried"},
		// Slow is not failed: openstackutil.WaitActiveAndGetLoadBalancer gave up waiting.
		{"load balancer still building", errors.New("timeout waiting for the loadbalancer 8c1f0e5e-0000-4000-8000-000000000001 ACTIVE"),
			"the load balancer is not ready yet; it will be checked again"},
		{"load balancer in error", errors.New("loadbalancer 8c1f0e5e-0000-4000-8000-000000000001 has gone into ERROR state"),
			"the load balancer is in an error state; contact the platform operator"},
		{"anything else", errors.New("Post http://10.32.32.130/x: connection refused"),
			"the platform could not complete it; it will be retried"},
		{"said at the source", fmt.Errorf("outer 10.32.32.130: %w", With(errors.New("no floatingNetworkID"), "public addresses are not enabled by the platform")),
			"public addresses are not enabled by the platform"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Reason(tc.err)
			if got != tc.want {
				t.Fatalf("got  %q\nwant %q", got, tc.want)
			}
			for _, secret := range []string{"10.32.32.130", "http", "8c1f", "kubezoo-tenants"} {
				if strings.Contains(got, secret) {
					t.Fatalf("%q leaks %q", got, secret)
				}
			}
		})
	}
}

// The log and errors.Is must keep seeing the original.
func TestWithKeepsTheError(t *testing.T) {
	base := errors.New("base")
	err := With(fmt.Errorf("detail: %w", base), "public")
	if !errors.Is(err, base) || err.Error() != "detail: base" {
		t.Fatalf("got %v", err)
	}
	if With(nil, "public") != nil {
		t.Fatal("no error must stay no error")
	}
}

type recorded []string

func (r *recorded) Event(_ runtime.Object, eventtype, reason, message string) {
	*r = append(*r, eventtype+" "+reason+" "+message)
}

// Reasons and sentences are Kubernetes' own, so tools and people that know them from
// a cloud provider and from kubelet recognise them here.
func TestEventsReadLikeKubernetes(t *testing.T) {
	quota := answer("POST", "/ports", http.StatusConflict, `{"NeutronError": {"type": "OverQuota", "message": "Quota exceeded for resources: ['port']."}}`)
	var got recorded
	LoadBalancerFailed(&got, &corev1.Service{}, quota)
	LoadBalancerFailed(&got, &networkingv1.Ingress{}, quota)
	PodNetworkFailed(&got, &corev1.Pod{}, quota)
	want := []string{
		"Warning SyncLoadBalancerFailed Error syncing load balancer: exceeded quota: project quota, requested: ports=1",
		"Warning SyncLoadBalancerFailed Error syncing load balancer: exceeded quota: project quota, requested: ports=1",
		"Warning FailedCreatePodSandBox Failed to create pod sandbox: exceeded quota: project quota, requested: ports=1",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s", strings.Join(got, "\n"))
	}
}

func TestWhatIsNoFailureToTheTenantIsNotReported(t *testing.T) {
	var got recorded
	for _, err := range []error{
		nil,
		fmt.Errorf("writing: %w", apierrors.NewConflict(schema.GroupResource{Resource: "services"}, "web", errors.New("changed"))),
		fmt.Errorf("listing: %w", context.Canceled),
	} {
		LoadBalancerFailed(&got, &corev1.Service{}, err)
		PodNetworkFailed(&got, &corev1.Pod{}, err)
	}
	if len(got) != 0 {
		t.Fatalf("events %q", got)
	}
	LoadBalancerFailed(nil, &corev1.Service{}, errors.New("x")) // no recorder: no panic
}

func TestQuotaExceeded(t *testing.T) {
	if got, want := QuotaExceeded("pods=1", "memory"), "exceeded quota: project quota, requested: pods=1,memory"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
