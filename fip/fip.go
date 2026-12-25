// Package fip finds, binds and gives back Neutron floating IPs.
//
// Only the operations. Whose an address is, and so whether to Detach or Delete it,
// is the controller's to record and decide.
package fip

import (
	"context"
	"errors"
	"fmt"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/layer3/floatingips"
)

// ErrNotFound is returned when no floating IP matches. Any other error means the
// question was not answered, and nothing may be concluded from it.
var ErrNotFound = errors.New("floating IP not found")

// OnPort finds the floating IP bound to a port.
func OnPort(ctx context.Context, c *gophercloud.ServiceClient, portID string) (*floatingips.FloatingIP, error) {
	if portID == "" {
		// An empty filter is no filter: it would match any address of the project.
		return nil, ErrNotFound
	}
	return first(ctx, c, floatingips.ListOpts{PortID: portID}, func(f *floatingips.FloatingIP) bool { return f.PortID == portID })
}

// ByAddress finds a floating IP by its public address.
func ByAddress(ctx context.Context, c *gophercloud.ServiceClient, address string) (*floatingips.FloatingIP, error) {
	if address == "" {
		return nil, ErrNotFound
	}
	return first(ctx, c, floatingips.ListOpts{FloatingIP: address}, func(f *floatingips.FloatingIP) bool { return f.FloatingIP == address })
}

// Unbound finds a floating IP with this description that is bound to nothing.
func Unbound(ctx context.Context, c *gophercloud.ServiceClient, description string) (*floatingips.FloatingIP, error) {
	if description == "" {
		return nil, ErrNotFound
	}
	return first(ctx, c, floatingips.ListOpts{Description: description}, func(f *floatingips.FloatingIP) bool {
		return f.Description == description && f.PortID == ""
	})
}

func first(ctx context.Context, c *gophercloud.ServiceClient, opts floatingips.ListOpts, match func(*floatingips.FloatingIP) bool) (*floatingips.FloatingIP, error) {
	pages, err := floatingips.List(c, opts).AllPages(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing floating IPs: %w", err)
	}
	all, err := floatingips.ExtractFloatingIPs(pages)
	if err != nil {
		return nil, fmt.Errorf("listing floating IPs: %w", err)
	}
	for i := range all {
		if match(&all[i]) {
			return &all[i], nil
		}
	}
	return nil, ErrNotFound
}

// Attach binds a floating IP to a port, taking it from any port it is on. A port
// takes one per external network: what it has must be detached or deleted first, or
// Neutron answers 409.
func Attach(ctx context.Context, c *gophercloud.ServiceClient, f *floatingips.FloatingIP, portID string) error {
	if portID == "" {
		return errors.New("binding a floating IP: no port given") // would unbind it
	}
	if f.PortID == portID {
		return nil
	}
	if err := floatingips.Update(ctx, c, f.ID, floatingips.UpdateOpts{PortID: &portID}).Err; err != nil {
		return fmt.Errorf("binding floating IP %s: %w", f.FloatingIP, err)
	}
	f.PortID = portID
	return nil
}

// Detach unbinds a floating IP and leaves it in the project. It does so only while
// the address is on the port given: its owner may have moved it since, and whatever
// it serves now is not the caller's.
func Detach(ctx context.Context, c *gophercloud.ServiceClient, id, portID string) error {
	f, err := floatingips.Get(ctx, c, id).Extract()
	if gophercloud.ResponseCodeIs(err, 404) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading floating IP %s: %w", id, err)
	}
	if f.PortID == "" || f.PortID != portID {
		return nil
	}
	// An empty string is what becomes null. A nil PortID is left out of the request,
	// which then changes nothing and succeeds.
	none := ""
	err = floatingips.Update(ctx, c, id, floatingips.UpdateOpts{PortID: &none}).Err
	if err != nil && !gophercloud.ResponseCodeIs(err, 404) {
		return fmt.Errorf("unbinding floating IP %s: %w", f.FloatingIP, err)
	}
	return nil
}

// Delete gives a floating IP back to the external network. One already gone is done.
func Delete(ctx context.Context, c *gophercloud.ServiceClient, id string) error {
	if err := floatingips.Delete(ctx, c, id).ExtractErr(); err != nil && !gophercloud.ResponseCodeIs(err, 404) {
		return fmt.Errorf("deleting floating IP %s: %w", id, err)
	}
	return nil
}
