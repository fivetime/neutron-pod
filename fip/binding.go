package fip

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/fivetime/neutron-pod/tenantmsg"
	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/layer3/floatingips"
)

// own is what is recorded while an address allocated here may exist. Otherwise the
// record is the id of the tenant's own floating IP that was bound here.
const own = "allocated"

// Binding is the public address of one owner: a load balancer, or a pod.
//
// Whose a floating IP is, its description says: the owner's name on one allocated
// here, with keepSuffix when it is to outlive the owner. That survives the
// Kubernetes object, and it is all a sweep has to go by once the object is gone.
// Anything else is the tenant's: bound and unbound when it asks for that, never
// deleted, and left alone where the tenant bound it.
type Binding struct {
	Client *gophercloud.ServiceClient
	// Owner names what the address is for, and has to outlive the port for a kept
	// address to be found again. Port is the port, empty once it is gone.
	Owner, Port string
	// FixedIP is the address of the port to bind. It may be empty for a port that has
	// one address, and then everything here behaves as it did before there was one.
	FixedIP string
	// Named is an address of the tenant's own to use instead of a new one.
	Named string
	// NoTake refuses a Named address that is bound to another port, where the default
	// is to take it: replicas naming one address would take it from one another.
	NoTake bool
	// Project, when set, is the project a Named address has to belong to. A
	// credential that sees other projects' addresses must not bind them.
	Project string
	// Keep preserves an allocated address, unbound, when it is no longer used here.
	Keep bool
	// Recorded is what Record last stored on the object. Empty means there is nothing
	// to release, without asking Neutron. It is stored before anything is changed.
	Recorded string
	Record   func(ctx context.Context, value string) error
	// Networks lists the external networks to ask for a new address, in order. It is
	// called only when one has to be allocated. Candidates is the usual one.
	Networks func(ctx context.Context) ([]string, error)
	Words    Words
}

// Words is what the tenant is told. A pod and a load balancer are not spoken of alike,
// so the caller words it.
type Words struct {
	// NoNetwork says there is no external network to take a public address from.
	NoNetwork string
	// NoSuchAddress says Named does not exist.
	NoSuchAddress string
	// HandBound says another address is bound here by hand and has to be unbound
	// before one is named. InUse says Named is bound elsewhere, under NoTake.
	HandBound, InUse func(address string) string
}

func word(f func(string) string, address string) string {
	if f == nil {
		return ""
	}
	return f(address)
}

const keepSuffix = "_keep"

// KeptName is the longest description given to an owner's address. Neutron holds 255
// characters: the caller refuses an owner whose KeptName is longer, before anything
// is changed. A cut name could be another owner's.
func KeptName(owner string) string { return owner + keepSuffix }

// ParseKeep reads what an object says about keeping its address: "true" or "false",
// or nothing, which leaves it to the operator's default. Anything else is an error,
// and the default applies.
func ParseKeep(value string, operatorDefault bool) (bool, error) {
	switch value {
	case "":
		return operatorDefault, nil
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return operatorDefault, fmt.Errorf("%q is neither true nor false", value)
}

// here tells whether a floating IP is bound to the address this Binding is for.
func (b *Binding) here(f *floatingips.FloatingIP) bool {
	return b.Port != "" && f.PortID == b.Port && (b.FixedIP == "" || f.FixedIP == b.FixedIP)
}

func (b *Binding) mark() string {
	if b.Keep {
		return KeptName(b.Owner)
	}
	return b.Owner
}

func (b *Binding) record(ctx context.Context, value string) error {
	if b.Recorded == value || b.Record == nil {
		return nil
	}
	if err := b.Record(ctx, value); err != nil {
		return err
	}
	b.Recorded = value
	return nil
}

// Ensure gives the owner its public address and returns it.
func (b *Binding) Ensure(ctx context.Context) (string, error) {
	if b.Named != "" {
		return b.useNamed(ctx)
	}
	f, err := At(ctx, b.Client, b.Port, b.FixedIP)
	switch {
	case errors.Is(err, ErrNotFound):
	case err != nil:
		return "", err
	case f.Description == b.Owner || f.Description == KeptName(b.Owner):
		if err := b.record(ctx, own); err != nil {
			return "", err
		}
		return f.FloatingIP, b.remark(ctx, f)
	case f.ID != b.Recorded:
		return f.FloatingIP, nil // the tenant bound it by hand
	default: // bound here because the tenant named it, which it no longer does
		if err := DetachFrom(ctx, b.Client, f.ID, b.Port, b.FixedIP); err != nil {
			return "", err
		}
	}
	return b.allocate(ctx)
}

func (b *Binding) useNamed(ctx context.Context) (string, error) {
	// Looked up before anything is released, so a mistyped address costs nothing.
	f, err := ByAddress(ctx, b.Client, b.Named)
	if err == nil && b.Project != "" && f.ProjectID != b.Project {
		err = fmt.Errorf("it belongs to project %s: %w", f.ProjectID, ErrNotFound)
	}
	if errors.Is(err, ErrNotFound) {
		return "", tenantmsg.With(fmt.Errorf("floating IP %s: %w", b.Named, err), b.Words.NoSuchAddress)
	}
	if err != nil {
		return b.Named, err
	}
	if b.here(f) {
		// Bound here already. If it was allocated here, naming it makes it the
		// tenant's from now on: marked as kept, it is unbound and never deleted.
		if f.Description == b.Owner {
			kept := Binding{Client: b.Client, Owner: b.Owner, Keep: true}
			return b.Named, kept.remark(ctx, f)
		}
		return b.Named, nil
	}
	if b.NoTake && f.PortID != "" {
		return "", tenantmsg.With(fmt.Errorf("floating IP %s is bound to port %s", b.Named, f.PortID), word(b.Words.InUse, b.Named))
	}
	if err := b.release(ctx, f.ID); err != nil {
		return "", err
	}
	if other, err := At(ctx, b.Client, b.Port, b.FixedIP); err == nil {
		return "", tenantmsg.With(fmt.Errorf("floating IP %s is on the port already", other.FloatingIP), word(b.Words.HandBound, other.FloatingIP))
	} else if !errors.Is(err, ErrNotFound) {
		return "", err
	}
	if err := b.record(ctx, f.ID); err != nil {
		return "", err
	}
	return f.FloatingIP, AttachTo(ctx, b.Client, f, b.Port, b.FixedIP)
}

func (b *Binding) allocate(ctx context.Context) (string, error) {
	// One kept from before, or left by an attempt that did not finish.
	for _, description := range []string{KeptName(b.Owner), b.Owner} {
		f, err := Unbound(ctx, b.Client, description)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return "", err
		}
		if err := b.record(ctx, own); err != nil {
			return "", err
		}
		if err := AttachTo(ctx, b.Client, f, b.Port, b.FixedIP); err != nil {
			return "", err
		}
		return f.FloatingIP, b.remark(ctx, f)
	}
	var networks []string
	var err error
	if b.Networks != nil {
		networks, err = b.Networks(ctx)
	}
	switch {
	case errors.Is(err, ErrNoGateway), errors.Is(err, ErrAmbiguous):
		return "", tenantmsg.With(err, b.Words.NoNetwork)
	case err != nil:
		return "", err
	}
	// Recorded once, before the first attempt: any of them may leave an address.
	if len(networks) > 0 {
		if err := b.record(ctx, own); err != nil {
			return "", err
		}
	}
	// Neutron allocates the address before it looks for a router, so a network out of
	// reach may answer that it is full. Either answer moves on to the next network,
	// and "full" is reported only if no network took the address.
	var full error
	for _, network := range networks {
		f, err := floatingips.Create(ctx, b.Client, floatingips.CreateOpts{
			FloatingNetworkID: network, PortID: b.Port, FixedIP: b.FixedIP, Description: b.mark(),
		}).Extract()
		switch {
		case err == nil:
			return f.FloatingIP, nil
		case strings.Contains(err.Error(), "IpAddressGenerationFailure"): // the same error as of a full tenant network
			full = fmt.Errorf("allocating a floating IP on network %s: %w", network, err)
		case strings.Contains(err.Error(), "ExternalGatewayForFloatingIPNotFound"):
		default:
			return "", fmt.Errorf("allocating a floating IP on network %s: %w", network, err)
		}
	}
	if full != nil {
		return "", tenantmsg.With(full, "no free public IP address left")
	}
	return "", tenantmsg.With(errors.New("a public address is asked for and no external network is in reach of the port"), b.Words.NoNetwork)
}

// remark brings the description in line with Keep, which may have changed.
func (b *Binding) remark(ctx context.Context, f *floatingips.FloatingIP) error {
	want := b.mark()
	if f.Description == want {
		return nil
	}
	if err := floatingips.Update(ctx, b.Client, f.ID, floatingips.UpdateOpts{Description: &want}).Err; err != nil {
		return fmt.Errorf("marking floating IP %s: %w", f.FloatingIP, err)
	}
	return nil
}

// Release gives up the public address, if there may be one. Call it while the port
// still tells what is bound here where that is possible. Once the port is gone
// Neutron has unbound its addresses: Port is then empty, and what is still bound
// under this owner's name is somewhere the tenant put it.
func (b *Binding) Release(ctx context.Context) error {
	if b.Recorded == "" {
		return nil
	}
	if err := b.release(ctx, ""); err != nil {
		return err
	}
	return b.record(ctx, "")
}

// release gives up everything of this owner's except one floating IP.
func (b *Binding) release(ctx context.Context, except string) error {
	if b.Recorded == "" {
		return nil
	}
	if b.Recorded != own && b.Recorded != except {
		if err := DetachFrom(ctx, b.Client, b.Recorded, b.Port, b.FixedIP); err != nil {
			return err
		}
	}
	for _, description := range []string{b.Owner, KeptName(b.Owner)} {
		list, err := describedAs(ctx, b.Client, description)
		if err != nil {
			return err
		}
		for i := range list {
			f := &list[i]
			switch {
			case f.ID == except, f.PortID != "" && !b.here(f):
				// In use here, or moved elsewhere by the tenant.
			case f.PortID == "" && description != b.Owner:
				// Kept already.
			case description != b.Owner:
				// Marked as kept and still bound here: unbound, never deleted, even
				// if Keep was turned off and no Ensure has written that down since.
				if err := DetachFrom(ctx, b.Client, f.ID, b.Port, b.FixedIP); err != nil {
					return err
				}
			case b.Keep, f.FloatingIP == b.Named: // naming it makes it the tenant's
				kept := Binding{Client: b.Client, Owner: b.Owner, Keep: true}
				if err := kept.remark(ctx, f); err != nil {
					return err
				}
				if err := DetachFrom(ctx, b.Client, f.ID, b.Port, b.FixedIP); err != nil {
					return err
				}
			default:
				if err := Delete(ctx, b.Client, f.ID); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
