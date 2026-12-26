// Package tenantmsg turns an error into what a tenant may read about it.
//
// A tenant has the Kubernetes API and nothing else, so a refusal by Neutron or
// Octavia has to appear on the tenant's own object, as an Event. The error itself
// cannot go there: it carries internal endpoints and IDs. The full error stays in
// the controller's log.
//
// The wording follows Kubernetes: the Event reasons are the cloud provider's and
// kubelet's own, and a quota refusal reads like the ResourceQuota admission's
// "exceeded quota: <name>, requested: <resource>=<n>, used: ..., limited: ...".
// used and limited are left out: OpenStack does not say them.
package tenantmsg

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/gophercloud/gophercloud/v2"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
)

const (
	// SyncLoadBalancerFailed is the reason k8s.io/cloud-provider's service
	// controller reports a failed load balancer under.
	SyncLoadBalancerFailed = "SyncLoadBalancerFailed"
	// FailedCreatePodSandBox is the reason kubelet reports a pod whose network
	// cannot be set up under.
	FailedCreatePodSandBox = "FailedCreatePodSandBox"
)

// Recorder is the part of client-go's record.EventRecorder used here. It is declared
// here so that this module does not depend on client-go.
type Recorder interface {
	Event(object runtime.Object, eventtype, reason, message string)
}

// Worded is an error type that says itself what a tenant may read about it.
type Worded interface {
	error
	TenantMessage() string
}

// publicError carries wording its author vouches is safe for a tenant.
type publicError struct {
	error
	public string
}

func (e *publicError) Unwrap() error         { return e.error }
func (e *publicError) TenantMessage() string { return e.public }

// With attaches the wording a tenant gets to an error, where the code raising it
// knows better than Reason could tell from the outside. public must not name
// internal endpoints or IDs. The error itself reads and unwraps as before.
func With(err error, public string) error {
	if err == nil {
		return nil
	}
	return &publicError{error: err, public: public}
}

// The two services word a quota refusal differently, and each names the resource:
// neutron_lib OverQuota, octavia QuotaException. Matched on the text because one can
// arrive inside the other's answer (a VIP port refused while creating an LB).
var (
	neutronQuota = regexp.MustCompile(`Quota exceeded for resources: \[([^\]]*)\]`)
	octaviaQuota = regexp.MustCompile(`Quota has been met for resources: ([A-Za-z0-9 ]+)`)
	notLetters   = regexp.MustCompile(`[^a-z0-9]`)
)

// Reason says what a tenant can act on, without internal endpoints or IDs.
func Reason(err error) string {
	if err == nil {
		return ""
	}
	var worded Worded
	if errors.As(err, &worded) {
		return worded.TenantMessage()
	}
	text := err.Error()
	for _, re := range []*regexp.Regexp{neutronQuota, octaviaQuota} {
		if m := re.FindStringSubmatch(text); m != nil {
			return quotaReason(m[1])
		}
	}
	forbidden := gophercloud.ResponseCodeIs(err, http.StatusForbidden)
	switch {
	case strings.Contains(text, "OverQuota"),
		forbidden && strings.Contains(text, "a quota has been reached"): // Barbican
		return quotaReason("")
	case strings.Contains(text, "ExternalIpAddressExhausted"):
		return "no free public IP address left"
	case strings.Contains(text, "IpAddressGenerationFailure"):
		return "no free IP address left on the tenant network"
	case gophercloud.ResponseCodeIs(err, http.StatusConflict) && strings.Contains(text, "is immutable and cannot be updated"):
		// Octavia refuses every change to an object while an earlier one is still being
		// applied. Busy, not refusing.
		return "an earlier change to the load balancer is still being applied; it will be retried"
	case strings.Contains(text, "timeout waiting for the loadbalancer"):
		// cloud-provider-openstack's openstackutil, which controllers copy, gave up
		// waiting for ACTIVE. Slow, not refused.
		return "the load balancer is not ready yet; it will be checked again"
	case strings.Contains(text, "has gone into ERROR state"):
		// The same helper. Octavia does not leave ERROR by being asked again.
		return "the load balancer is in an error state; contact the platform operator"
	case forbidden:
		return "not permitted by the platform; contact the platform operator"
	case gophercloud.ResponseCodeIs(err, http.StatusUnauthorized):
		// The client renews tokens itself, so what still fails is the credential. Not
		// "not permitted": a tenant would look for that in their own RBAC.
		return "the platform's credential for this project was not accepted; contact the platform operator"
	case gophercloud.ResponseCodeIs(err, http.StatusBadRequest),
		gophercloud.ResponseCodeIs(err, http.StatusNotFound),
		gophercloud.ResponseCodeIs(err, http.StatusUnprocessableEntity):
		// Asking again gets the same answer: do not promise otherwise.
		return "the platform refused the request"
	}
	return "the platform could not complete it; it will be retried"
}

// quotaReason words a refusal of the listed resources ("'port', 'subnet'").
func quotaReason(resources string) string {
	var asked []string
	for _, res := range strings.Split(resources, ",") {
		switch res = notLetters.ReplaceAllString(strings.ToLower(res), ""); res {
		case "":
		case "member":
			// Members are written as one full set: how many is not known here.
			asked = append(asked, "members")
		case "l7policy":
			asked = append(asked, "l7policies=1")
		default:
			asked = append(asked, res+"s=1")
		}
	}
	return QuotaExceeded(asked...)
}

// QuotaExceeded words a used-up quota of the tenant's project. "project quota" stands
// where Kubernetes names a ResourceQuota, so nobody looks for one; it does not name
// OpenStack, which a tenant has no business knowing. Exported for a caller
// that knows the resources by other names than Neutron's and Octavia's. requested is
// "<resource>=<n>", or only the resource when the number is not known.
func QuotaExceeded(requested ...string) string {
	const quota = "exceeded quota: project quota"
	if len(requested) == 0 {
		return quota
	}
	return quota + ", requested: " + strings.Join(requested, ",")
}

// LoadBalancerFailed reports on a Service or an Ingress that its load balancer
// could not be brought in line with it. No-op without an error.
func LoadBalancerFailed(rec Recorder, obj runtime.Object, err error) {
	if !worthTelling(rec, err) {
		return
	}
	rec.Event(obj, corev1.EventTypeWarning, SyncLoadBalancerFailed, "Error syncing load balancer: "+Reason(err))
}

// PodNetworkFailed reports on a pod that the port it waits for could not be made.
func PodNetworkFailed(rec Recorder, pod *corev1.Pod, err error) {
	if !worthTelling(rec, err) {
		return
	}
	rec.Event(pod, corev1.EventTypeWarning, FailedCreatePodSandBox, "Failed to create pod sandbox: "+Reason(err))
}

// worthTelling leaves out what is not a failure to the tenant: a lost write race,
// which the next attempt settles, and a controller that is shutting down.
func worthTelling(rec Recorder, err error) bool {
	return rec != nil && err != nil && !apierrors.IsConflict(err) && !errors.Is(err, context.Canceled)
}
