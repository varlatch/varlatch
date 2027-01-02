// SPDX-License-Identifier: Apache-2.0

package remoterenewal

import "github.com/varlatch/varlatch/go/cmd/varlatch/internal/clientctx"

func clientctxLoad(server string, env clientctx.Env) (any, error) {
	return clientctx.LoadCredential(server, env)
}
