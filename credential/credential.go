// Package credential checks that an OpenStack credential is the one a tenant was
// meant to have.
package credential

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/tokens"
)

// v3Result is what an Identity v3 authentication can be asked.
type v3Result interface {
	ExtractProject() (*tokens.Project, error)
	ExtractServiceCatalog() (*tokens.ServiceCatalog, error)
}

// Verify reads which project a credential authenticated as, and refuses it when that
// is not expectProject or when its catalog has nothing in region. An empty argument
// is not checked.
//
// A credential replaced by one of another project is otherwise silent: every call
// succeeds, in the wrong project. A wrong region fails one service at a time, each
// when first used and each in its own words.
//
// What was asked for and cannot be read is a refusal too. With nothing asked for, a
// result that is not Identity v3 gives an empty project.
func Verify(result gophercloud.AuthResult, expectProject, region string) (projectID string, err error) {
	r, ok := result.(v3Result)
	if !ok {
		if expectProject != "" || region != "" {
			return "", fmt.Errorf("cannot read the project and catalog of this credential (%T is not an Identity v3 result): refusing it", result)
		}
		return "", nil
	}
	project, err := r.ExtractProject()
	if err != nil {
		return "", fmt.Errorf("reading the project this credential authenticates as: %w", err)
	}
	if project == nil || project.ID == "" {
		return "", errors.New("this credential is not scoped to a project")
	}
	if expectProject != "" && project.ID != expectProject {
		return "", fmt.Errorf("this credential authenticates as project %s, not %s: refusing it", project.ID, expectProject)
	}
	if region != "" {
		catalog, err := r.ExtractServiceCatalog()
		if err != nil {
			return "", fmt.Errorf("reading this credential's service catalog: %w", err)
		}
		if err := inCatalog(catalog, region); err != nil {
			return "", err
		}
	}
	return project.ID, nil
}

func inCatalog(catalog *tokens.ServiceCatalog, region string) error {
	seen := map[string]bool{}
	if catalog != nil {
		for _, entry := range catalog.Entries {
			for _, ep := range entry.Endpoints {
				// Some deployments set only the id, some only the name.
				seen[ep.Region], seen[ep.RegionID] = true, true
			}
		}
	}
	if seen[region] {
		return nil
	}
	delete(seen, "")
	known := make([]string, 0, len(seen))
	for r := range seen {
		known = append(known, r)
	}
	sort.Strings(known)
	return fmt.Errorf("region %q is not in this credential's service catalog (it has: %s): refusing it", region, strings.Join(known, ", "))
}
