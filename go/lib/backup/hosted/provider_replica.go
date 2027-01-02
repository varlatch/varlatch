// SPDX-License-Identifier: Apache-2.0

package hosted

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/varlatch/varlatch/go/lib/replica"
)

const (
	maxReplicaSequence = 9_999_999_999
	// Fourteen days of minute ticks alone can produce over 20,000
	// entries. Allow room for base objects and overlapping versions.
	maxProviderReplicaVersions = 100_000
)

var replicaObject = regexp.MustCompile(`^([0-9a-f]{32})/(b|[0-9]{10})\.vltrep$`)

// ReplicaVersion identifies one stored version of a base or segment. Zero
// sequence denotes the base. Multiple versions of an object can be present.
type ReplicaVersion struct {
	ChainID   replica.ChainID
	Seq       uint64
	VersionID string
	Size      int64
}

// ListReplicaVersions reads only the pinned slot's replica namespace. These
// objects have no retention lock. Their identity and contents must be checked
// by rebuilding the chain under the operator's backup key.
func (p *Provider) ListReplicaVersions(ctx context.Context) ([]ReplicaVersion, error) {
	prefix := p.prefix + "r/"
	var out []ReplicaVersion
	err := p.visitVersions(ctx, prefix, func(v types.ObjectVersion) error {
		name, ok := strings.CutPrefix(aws.ToString(v.Key), prefix)
		if !ok {
			return nil
		}
		m := replicaObject.FindStringSubmatch(name)
		if m == nil {
			return nil
		}
		chain, err := replica.ParseChainID(m[1])
		if err != nil || chain.IsZero() {
			return nil
		}
		var seq uint64
		if m[2] != "b" {
			seq, _ = strconv.ParseUint(m[2], 10, 64)
			if seq == 0 {
				return nil
			}
		}
		if len(out) >= maxProviderReplicaVersions {
			return &ProviderError{Step: "the version listing", Reason: ReasonMalformed + " (too many versions)"}
		}
		out = append(out, ReplicaVersion{ChainID: chain, Seq: seq, VersionID: aws.ToString(v.VersionId), Size: aws.ToInt64(v.Size)})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// FetchReplica writes the exact listed version to a new file within the
// transfer bounds. The Archive Read Key carries no digest, so this ciphertext
// is only a restore candidate until the replica rebuild authenticates it.
func (p *Provider) FetchReplica(ctx context.Context, v ReplicaVersion, out string) error {
	const step = "the replica object read"
	if v.ChainID.IsZero() || v.Seq > maxReplicaSequence || v.VersionID == "" || v.VersionID == "null" {
		return &ProviderError{Step: step, Reason: ReasonMalformed + " (invalid object version)"}
	}
	if v.Size < 1 || v.Size > replica.MaxObjectBytes || (v.Seq > 0 && v.Size > replica.MaxSegmentObjectBytes) {
		return &ProviderError{Step: step, Reason: ReasonMalformed + " (invalid object size)"}
	}
	name := p.prefix + "r/" + v.ChainID.String() + "/b.vltrep"
	if v.Seq > 0 {
		name = fmt.Sprintf("%sr/%s/%010d.vltrep", p.prefix, v.ChainID, v.Seq)
	}
	_, err := p.fetchVersion(ctx, name, v.VersionID, Expect{Size: v.Size}, out, step)
	return err
}
