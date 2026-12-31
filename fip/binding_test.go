package fip

import (
	"context"
	"errors"
	"testing"

	"github.com/fivetime/neutron-pod/tenantmsg"
	"github.com/gophercloud/gophercloud/v2"
)

var ctx = context.Background()

// bound is a Binding whose record is kept in memory, as an object's annotation is.
func bound(c *gophercloud.ServiceClient, networks ...string) *Binding {
	b := &Binding{Client: c, Owner: "app_c1_ns_web", Port: "p1",
		Words: Words{NoNetwork: "no public network", NoSuchAddress: "no such address",
			HandBound: func(a string) string { return a + " was bound by hand" },
			InUse:     func(a string) string { return a + " is in use" }}}
	b.Record = func(_ context.Context, v string) error { return nil }
	b.Networks = func(context.Context) ([]string, error) { return networks, nil }
	return b
}

func TestEnsureAllocatesFromTheNetworkAndMarksIt(t *testing.T) {
	n, c := fixture(t)
	n.reach = []string{"ext"}
	b := bound(c, "ext")
	got, err := b.Ensure(ctx)
	if err != nil || len(n.fips) != 1 || n.fips[0].Address != got || n.fips[0].Description != b.Owner || b.Recorded != own {
		t.Fatalf("got %q, %v, %+v, recorded %q", got, err, n.fips, b.Recorded)
	}
	writes := n.writes
	if again, err := b.Ensure(ctx); err != nil || again != got || n.writes != writes {
		t.Errorf("settled: %q, %v, %d writes", again, err, n.writes-writes)
	}
}

// The networks are asked for only when an address has to be allocated.
func TestNetworksAreNotAskedForWhenNothingIsAllocated(t *testing.T) {
	_, c := fixture(t, &address{ID: "1", Address: "192.0.2.1", Description: "app_c1_ns_web", PortID: on("p1")})
	b := bound(c)
	b.Networks = func(context.Context) ([]string, error) { t.Error("asked"); return nil, nil }
	if got, err := b.Ensure(ctx); err != nil || got != "192.0.2.1" {
		t.Errorf("%q, %v", got, err)
	}
}

// Where the router cannot be read, each visible network is tried: Neutron refuses
// those out of reach, and the record is written once, before the first.
func TestEachCandidateIsTriedUntilOneIsInReach(t *testing.T) {
	n, c := fixture(t)
	n.reach, n.full = []string{"c"}, []string{"b"}
	b := bound(c, "a", "b", "c")
	records := 0
	b.Record = func(context.Context, string) error { records++; return nil }
	got, err := b.Ensure(ctx)
	if err != nil || got == "" || len(n.fips) != 1 || n.fips[0].Network != "c" || records != 1 {
		t.Errorf("%q, %v, %+v, %d records, tried %v", got, err, n.fips, records, n.creates)
	}
}

func TestNoCandidateInReachIsNoNetwork(t *testing.T) {
	n, c := fixture(t)
	b := bound(c, "a", "b")
	_, err := b.Ensure(ctx)
	if got := tenantmsg.Reason(err); got != "no public network" || len(n.creates) != 2 {
		t.Errorf("%q (%v), tried %v", got, err, n.creates)
	}
	for name, answer := range map[string]error{"none": nil, "no gateway": ErrNoGateway, "ambiguous": ErrAmbiguous} {
		b := bound(c)
		b.Networks = func(context.Context) ([]string, error) { return nil, answer }
		_, err := b.Ensure(ctx)
		if got := tenantmsg.Reason(err); got != "no public network" {
			t.Errorf("%s: %q (%v)", name, got, err)
		}
	}
}

func TestAFullNetworkInReachIsNamedSo(t *testing.T) {
	n, c := fixture(t)
	n.reach, n.full = []string{"ext"}, []string{"ext"}
	_, err := bound(c, "other", "ext").Ensure(ctx)
	if got := tenantmsg.Reason(err); got != "no free public IP address left" {
		t.Errorf("%q (%v)", got, err)
	}
}

func TestNetworksNotAnsweringIsNotNoNetwork(t *testing.T) {
	n, c := fixture(t)
	b := bound(c)
	b.Networks = func(context.Context) ([]string, error) { return nil, errors.New("503") }
	_, err := b.Ensure(ctx)
	if err == nil || tenantmsg.Reason(err) == "no public network" || n.writes != 0 || b.Recorded != "" {
		t.Errorf("%v, %d writes, recorded %q", err, n.writes, b.Recorded)
	}
}

// A port with several addresses may have a floating IP on each.
func TestFixedIPTellsTheAddressesOfAPortApart(t *testing.T) {
	n, c := fixture(t, &address{ID: "1", Address: "192.0.2.1", Description: "hand", PortID: on("p1"), FixedIP: "10.0.0.5"})
	n.reach = []string{"ext"}
	b := bound(c, "ext")
	b.FixedIP = "10.0.0.6"
	got, err := b.Ensure(ctx)
	if err != nil || len(n.fips) != 2 || n.fips[1].Address != got || n.fips[1].FixedIP != "10.0.0.6" {
		t.Fatalf("%q, %v, %+v", got, err, n.fips)
	}
	if err := b.Release(ctx); err != nil || len(n.fips) != 1 || n.fips[0].PortID == nil {
		t.Errorf("release: %v, %+v", err, n.fips)
	}
}

func TestNamedAddressIsBoundAndRecorded(t *testing.T) {
	n, c := fixture(t, &address{ID: "1", Address: "192.0.2.1"})
	b := bound(c)
	b.Named, b.FixedIP = "192.0.2.1", "10.0.0.5"
	got, err := b.Ensure(ctx)
	if err != nil || got != "192.0.2.1" || n.fips[0].PortID == nil || n.fips[0].FixedIP != "10.0.0.5" || b.Recorded != "1" {
		t.Errorf("%q, %v, %+v, recorded %q", got, err, n.fips[0], b.Recorded)
	}
	// No longer named: unbound, never deleted.
	b.Named = ""
	b.Networks = func(context.Context) ([]string, error) { return nil, nil }
	_, _ = b.Ensure(ctx)
	if len(n.fips) != 1 || n.fips[0].PortID != nil {
		t.Errorf("after unnaming: %+v", n.fips[0])
	}
}

func TestUnknownNamedAddressChangesNothing(t *testing.T) {
	n, c := fixture(t, &address{ID: "1", Address: "192.0.2.1", Description: "app_c1_ns_web", PortID: on("p1")})
	b := bound(c)
	b.Named, b.Recorded = "192.0.2.9", own
	_, err := b.Ensure(ctx)
	if tenantmsg.Reason(err) != "no such address" || n.writes != 0 {
		t.Errorf("%v, %d writes", err, n.writes)
	}
}

// A named address of another project is not the tenant's to bind.
func TestNamedAddressOfAnotherProjectIsRefused(t *testing.T) {
	n, c := fixture(t, &address{ID: "1", Address: "192.0.2.1", Project: "theirs"})
	b := bound(c)
	b.Named, b.Project = "192.0.2.1", "mine"
	_, err := b.Ensure(ctx)
	if tenantmsg.Reason(err) != "no such address" || n.writes != 0 {
		t.Errorf("%v, %d writes", err, n.writes)
	}
}

// A named address on another port is taken, which is what naming it asks for, unless
// the caller serves replicas that would take it from one another.
func TestNamedAddressInUseIsTakenUnlessToldNotTo(t *testing.T) {
	n, c := fixture(t, &address{ID: "1", Address: "192.0.2.1", PortID: on("other")})
	b := bound(c)
	b.Named, b.NoTake = "192.0.2.1", true
	_, err := b.Ensure(ctx)
	if tenantmsg.Reason(err) != "192.0.2.1 is in use" || n.writes != 0 || b.Recorded != "" {
		t.Errorf("refusing: %v, %d writes, recorded %q", err, n.writes, b.Recorded)
	}
	b.NoTake = false
	if _, err := b.Ensure(ctx); err != nil || *n.fips[0].PortID != "p1" {
		t.Errorf("taking: %v, %+v", err, n.fips[0])
	}
}

func TestHandBoundAddressIsUsedAndBlocksNaming(t *testing.T) {
	n, c := fixture(t, &address{ID: "1", Address: "192.0.2.1", Description: "theirs", PortID: on("p1")}, &address{ID: "2", Address: "192.0.2.2"})
	b := bound(c)
	if got, err := b.Ensure(ctx); err != nil || got != "192.0.2.1" || n.writes != 0 || b.Recorded != "" {
		t.Errorf("%q, %v, %d writes", got, err, n.writes)
	}
	b.Named = "192.0.2.2"
	_, err := b.Ensure(ctx)
	if tenantmsg.Reason(err) != "192.0.2.1 was bound by hand" || n.fips[1].PortID != nil {
		t.Errorf("%v, %+v", err, n.fips[1])
	}
}

func TestReleaseDeletesOrKeeps(t *testing.T) {
	for _, keep := range []bool{false, true} {
		n, c := fixture(t, &address{ID: "1", Address: "192.0.2.1", Description: "app_c1_ns_web", PortID: on("p1")})
		b := bound(c)
		b.Recorded, b.Keep = own, keep
		if err := b.Release(ctx); err != nil || b.Recorded != "" {
			t.Fatalf("keep=%v: %v, recorded %q", keep, err, b.Recorded)
		}
		switch {
		case !keep && len(n.fips) != 0:
			t.Errorf("not deleted: %+v", n.fips)
		case keep && (len(n.fips) != 1 || n.fips[0].PortID != nil || n.fips[0].Description != KeptName(b.Owner)):
			t.Errorf("not kept: %+v", n.fips)
		}
	}
}

// The port may be gone before the release: Neutron unbinds its addresses with it.
func TestReleaseAfterThePortIsGone(t *testing.T) {
	for _, keep := range []bool{false, true} {
		n, c := fixture(t, &address{ID: "1", Address: "192.0.2.1", Description: "app_c1_ns_web"})
		b := bound(c)
		b.Port, b.Recorded, b.Keep = "", own, keep
		if err := b.Release(ctx); err != nil {
			t.Fatal(err)
		}
		if keep != (len(n.fips) == 1) || keep && n.fips[0].Description != KeptName(b.Owner) {
			t.Errorf("keep=%v: %+v", keep, n.fips)
		}
	}
}

// With the port gone, an address still bound is somewhere the tenant put it.
func TestReleaseLeavesAnAddressBoundElsewhere(t *testing.T) {
	n, c := fixture(t, &address{ID: "1", Address: "192.0.2.1", Description: "app_c1_ns_web", PortID: on("moved")})
	b := bound(c)
	b.Recorded = own
	if err := b.Release(ctx); err != nil || len(n.fips) != 1 || n.fips[0].PortID == nil {
		t.Errorf("%v, %+v", err, n.fips)
	}
}

func TestKeptAddressIsFoundAgain(t *testing.T) {
	n, c := fixture(t, &address{ID: "1", Address: "192.0.2.1", Description: "app_c1_ns_web_keep"})
	b := bound(c)
	b.Port, b.Keep = "p2", true
	b.Networks = func(context.Context) ([]string, error) { t.Error("asked"); return nil, nil }
	if got, err := b.Ensure(ctx); err != nil || got != "192.0.2.1" || *n.fips[0].PortID != "p2" {
		t.Errorf("%q, %v, %+v", got, err, n.fips[0])
	}
}

func TestKeepChangingIsWrittenToTheAddress(t *testing.T) {
	n, c := fixture(t, &address{ID: "1", Address: "192.0.2.1", Description: "app_c1_ns_web", PortID: on("p1")})
	b := bound(c)
	b.Keep = true
	if _, err := b.Ensure(ctx); err != nil || n.fips[0].Description != KeptName(b.Owner) {
		t.Errorf("%v, %q", err, n.fips[0].Description)
	}
}

func TestNothingRecordedAsksNothing(t *testing.T) {
	n, c := fixture(t)
	n.fail = true
	if err := bound(c).Release(ctx); err != nil {
		t.Error(err)
	}
}

func TestReleaseFailingKeepsTheRecord(t *testing.T) {
	n, c := fixture(t)
	n.fail = true
	b := bound(c)
	b.Recorded = own
	if err := b.Release(ctx); err == nil || b.Recorded != own {
		t.Errorf("%v, recorded %q", err, b.Recorded)
	}
}

func TestParseKeep(t *testing.T) {
	for _, tc := range []struct {
		value     string
		def, want bool
		bad       bool
	}{{"", false, false, false}, {"", true, true, false}, {"true", false, true, false}, {"false", true, false, false}, {"yes", true, true, true}, {"yes", false, false, true}} {
		got, err := ParseKeep(tc.value, tc.def)
		if got != tc.want || (err != nil) != tc.bad {
			t.Errorf("%q default %v: %v, %v", tc.value, tc.def, got, err)
		}
	}
}

// An address the tenant moved to another fixed address of the same port is in use
// there, not here.
func TestReleaseLeavesAnAddressOnAnotherFixedAddress(t *testing.T) {
	n, c := fixture(t, &address{ID: "1", Address: "192.0.2.1", Description: "app_c1_ns_web", PortID: on("p1"), FixedIP: "10.0.0.5"})
	b := bound(c)
	b.FixedIP, b.Recorded = "10.0.0.6", own
	if err := b.Release(ctx); err != nil || len(n.fips) != 1 || n.fips[0].PortID == nil {
		t.Errorf("%v, %+v", err, n.fips)
	}
}

// Naming the address that was allocated here makes it the tenant's: it has put the
// address somewhere, a DNS record say, and must find it again after it stops asking.
func TestNamingTheAllocatedAddressMakesItTheTenants(t *testing.T) {
	n, c := fixture(t)
	n.reach = []string{"ext"}
	b := bound(c, "ext")
	address, err := b.Ensure(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b.Named = address
	if got, err := b.Ensure(ctx); err != nil || got != address {
		t.Fatalf("naming it: %q, %v", got, err)
	}
	b.Named = ""
	if err := b.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if len(n.fips) != 1 || n.fips[0].PortID != nil || n.fips[0].Description != KeptName(b.Owner) {
		t.Errorf("after the tenant stopped asking: %+v", n.fips)
	}
}

// An address marked as kept is not deleted on release, even if Keep has been turned
// off since and no Ensure got to write that down: keeping one too many costs quota,
// deleting one too many cannot be undone.
func TestReleaseNeverDeletesAnAddressMarkedAsKept(t *testing.T) {
	n, c := fixture(t, &address{ID: "1", Address: "192.0.2.1", Description: "app_c1_ns_web_keep", PortID: on("p1")})
	b := bound(c)
	b.Recorded = own
	if err := b.Release(ctx); err != nil || len(n.fips) != 1 || n.fips[0].PortID != nil {
		t.Errorf("%v, %+v", err, n.fips)
	}
}
