package netpol

import (
	"errors"
	"strings"
	"testing"
)

// A full RULE quota used to be reported as a full group quota.
func TestNotPreparedNamesTheQuotaThatIsFull(t *testing.T) {
	err := errors.New(`creating rule: got 409 instead: {"NeutronError": {"type": "OverQuota", "message": "Quota exceeded for resources: ['security_group_rule']."}}`)
	got := NotPreparedMessage(err, "")
	if !strings.HasSuffix(got, "; exceeded quota: project quota, requested: securitygrouprules=1") ||
		!strings.Contains(got, "pods already running keep their current access until it does") {
		t.Fatalf("%q", got)
	}
}
