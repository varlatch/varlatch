// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/apiclient"
	"github.com/varlatch/varlatch/go/cmd/varlatch/internal/jsval"
)

// environmentNamesWait bounds the request sayEnvironments makes: it only
// explains a failure the person already has.
const environmentNamesWait = 5 * time.Second

// sayEnvironments follows a RESOURCE_NOT_FOUND with the names of the
// project's environments, when the one the command used is not among them.
// It says nothing when it cannot read them (the project may be what is
// missing, or this identity may not see it).
func (r *Run) sayEnvironments(err error) {
	var api *apiclient.APIError
	if !errors.As(err, &api) || !api.CodeIs("RESOURCE_NOT_FOUND") || r.used == nil {
		return
	}
	used, ok := r.used.Environment.(string)
	server, serverErr := serverString(r.used.Server)
	if !ok || serverErr != nil {
		return
	}
	token, err := r.loadToken(server)
	if err != nil || token == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), environmentNamesWait)
	defer cancel()
	answer, err := r.plainClient(server, token).ListEnvironments(ctx, r.used.Organization, r.used.Project)
	if err != nil {
		return
	}
	found, _ := jsval.Get(answer, "items")
	items, _ := found.([]any)
	var names []string
	exists := false
	for _, item := range items {
		if name, ok := jsval.Get(item, "name"); ok {
			if s, ok := name.(string); ok {
				names = append(names, Printable(s))
				exists = exists || s == used
			}
		}
		// The server takes an environment's ID too.
		if id, ok := jsval.Get(item, "id"); ok && id == any(used) {
			exists = true
		}
	}
	if len(names) == 0 || exists {
		return
	}
	text := "This project has no environment " + Printable(used) + ". It has: " + strings.Join(names, ", ")
	r.next = &nextStep{who: agentDoes, do: text + ". Run the command again with the one that was meant; ask when that is not clear."}
	_ = r.warn(text)
}
