package credential

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/tokens"
)

// token is a Keystone answer read the way gophercloud reads a real one.
func token(t *testing.T, project, catalog string) gophercloud.AuthResult {
	t.Helper()
	body := `{"token":{"catalog":` + catalog + `}}`
	if project != "" {
		body = `{"token":{"project":{"id":"` + project + `","name":"n"},"catalog":` + catalog + `}}`
	}
	var r tokens.CreateResult
	if err := json.Unmarshal([]byte(body), &r.Body); err != nil {
		t.Fatal(err)
	}
	return r
}

type notV3 struct{}

func (notV3) ExtractTokenID() (string, error) { return "x", nil }

func TestVerify(t *testing.T) {
	const catalog = `[{"type":"compute","endpoints":[{"region":"One","region_id":"One"},{"region_id":"ById"},{"region":"ByName"}]}]`
	for name, tc := range map[string]struct {
		result          gophercloud.AuthResult
		project, region string
		want            string
		refusal         string
	}{
		"as expected":                   {token(t, "p1", catalog), "p1", "One", "p1", ""},
		"nothing asked for":             {token(t, "p1", catalog), "", "", "p1", ""},
		"region known by id":            {token(t, "p1", catalog), "", "ById", "p1", ""},
		"region known by name":          {token(t, "p1", catalog), "", "ByName", "p1", ""},
		"another project":               {token(t, "p2", catalog), "p1", "One", "", "project p2, not p1"},
		"another region":                {token(t, "p1", catalog), "p1", "Two", "", `"Two" is not in this credential's service catalog (it has: ById, ByName, One)`},
		"an empty catalog":              {token(t, "p1", `[]`), "", "One", "", "is not in"},
		"no project scope":              {token(t, "", catalog), "", "", "", "not scoped"},
		"not v3, nothing asked for":     {notV3{}, "", "", "", ""},
		"not v3, a project was asked":   {notV3{}, "p1", "", "", "refusing"},
		"not v3, a region was asked":    {notV3{}, "", "One", "", "refusing"},
		"no result, a project expected": {nil, "p1", "", "", "refusing"},
	} {
		got, err := Verify(tc.result, tc.project, tc.region)
		if got != tc.want || (err == nil) != (tc.refusal == "") || (err != nil && !strings.Contains(err.Error(), tc.refusal)) {
			t.Errorf("%s: %q, %v; want %q, refusal %q", name, got, err, tc.want, tc.refusal)
		}
	}
}
