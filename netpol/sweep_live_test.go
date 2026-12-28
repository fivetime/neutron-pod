package netpol

import (
	"errors"
	"testing"
)

func noPolicies(string) (bool, error) { return false, nil }

func everyNamespace(string) bool { return true }

// sweepBothWays runs a case with groups deleted and with groups released: the two
// are separate branches, and either could forget to ask.
func sweepBothWays(t *testing.T, run func(t *testing.T, f *fakeNeutron, n *Neutron)) {
	for name, pool := range map[string]bool{"delete": false, "release": true} {
		t.Run(name, func(t *testing.T) {
			f, n := poolFixture(t)
			n.Pool = pool
			run(t, f, n)
		})
	}
}

// A policy made while the sweep runs has a group and no port yet, which is what a
// group nothing needs looks like. Only asking again right before tells them apart.
func TestSweepAsksAgainBeforeItActs(t *testing.T) {
	sweepBothWays(t, func(t *testing.T, f *fakeNeutron, n *Neutron) {
		g := f.add("tst-policy-a", "test: what NetworkPolicy ns/a allows", 2, 0)
		asked := 0
		removed, err := n.Sweep(t.Context(), func(ref string) (bool, error) {
			if ref != "ns/a" {
				t.Errorf("asked about %q", ref)
			}
			asked++
			return asked > 1, nil // gone when listed, back when it counts
		}, everyNamespace)
		if err != nil {
			t.Fatal(err)
		}
		if got := f.byID(g.ID); got == nil || got.Name != "tst-policy-a" || f.ruleDeletes != 0 || removed != 0 {
			t.Fatalf("a live policy's group was taken: %+v, %d rules deleted, %d removed", got, f.ruleDeletes, removed)
		}
	})
}

// A group kept after all still points at its peer set. Without that the group
// would stay and its rule would admit nobody.
func TestSweepKeepsThePeersOfAGroupItSpared(t *testing.T) {
	sweepBothWays(t, func(t *testing.T, f *fakeNeutron, n *Neutron) {
		spared := f.add("tst-policy-a", "test: what NetworkPolicy ns/a allows", 0, 0)
		gone := f.add("tst-policy-b", "test: what NetworkPolicy ns/b allows", 0, 0)
		f.peers["peer-a"], f.remote[spared.ID] = testNaming.peerPrefix()+"a", "peer-a"
		f.peers["peer-b"], f.remote[gone.ID] = testNaming.peerPrefix()+"b", "peer-b"

		asked := 0
		if _, err := n.Sweep(t.Context(), func(ref string) (bool, error) {
			if ref == "ns/b" {
				return false, nil
			}
			asked++
			return asked > 1, nil
		}, everyNamespace); err != nil {
			t.Fatal(err)
		}
		if _, ok := f.peers["peer-a"]; !ok {
			t.Error("the peer set of a group that was kept is gone")
		}
		if _, ok := f.peers["peer-b"]; ok {
			t.Error("the peer set only a removed group used was kept")
		}
	})
}

// Not being able to tell is not an answer: the group stays, the rest of the sweep
// goes on, and the caller hears of it.
func TestSweepKeepsWhatItCannotAskAbout(t *testing.T) {
	sweepBothWays(t, func(t *testing.T, f *fakeNeutron, n *Neutron) {
		unsure := f.add("tst-policy-a", "test: what NetworkPolicy ns/a allows", 1, 0)
		gone := f.add("tst-policy-b", "test: what NetworkPolicy ns/b allows", 0, 0)
		boom := errors.New("the API server did not answer")

		removed, err := n.Sweep(t.Context(), func(ref string) (bool, error) {
			if ref == "ns/a" {
				return false, boom
			}
			return false, nil
		}, everyNamespace)
		if !errors.Is(err, boom) {
			t.Errorf("err = %v, want the lookup's", err)
		}
		if g := f.byID(unsure.ID); g == nil || g.Name != "tst-policy-a" || f.ruleDeletes != 0 {
			t.Errorf("a group was taken without knowing its policy is gone: %+v", g)
		}
		if g := f.byID(gone.ID); g != nil && g.Name == "tst-policy-b" {
			t.Error("one failed lookup kept the sweep from a group known to be unneeded")
		}
		if removed != 1 {
			t.Errorf("removed %d, want 1", removed)
		}
	})
}
