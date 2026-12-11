// SPDX-License-Identifier: AGPL-3.0-or-later

package doctor

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"

	"github.com/varlatch/varlatch/go/lib/backup"
	"github.com/varlatch/varlatch/go/lib/backup/hosted"
	"github.com/varlatch/varlatch/go/lib/clouddir"
	"github.com/varlatch/varlatch/go/server/replication"
)

func replicationCheck(in Inputs) Check {
	c := Check{ID: "replication", Title: "Client-side replication", Class: Advisory}
	var st replication.Status
	running := in.Live != nil && in.Live.Replication != nil
	if running {
		st = *in.Live.Replication
	} else {
		st = replication.OfflineStatus(clouddir.Dir(filepath.Dir(in.ConfigPath)), in.Config.DataDir)
	}
	if !st.Enabled {
		c.Status, c.Detail = Pass, "off: replication is disabled"
		return c
	}
	if !running {
		c.Status, c.Detail = Unknown, notRunning
		if in.Live == nil {
			c.Remedy = startIt
		}
		return c
	}
	c.Detail = fmt.Sprintf("capture=%s shipping=%s spool=%d objects (%d B) captureCount=%d maxCaptureUs=%d",
		st.Capture, st.Shipping, st.SpoolObjects, st.SpoolBytes, st.CaptureDuration.Count, st.CaptureDuration.MaxNs/1000)
	if st.Reason != "" {
		c.Detail += fmt.Sprintf(" reason=%s (%s)", st.Reason, st.ReasonText)
	}
	if st.LagSec > 0 {
		c.Detail += fmt.Sprintf(" lagSec=%d", st.LagSec)
	}
	if st.SelfCheck != nil {
		c.Detail += fmt.Sprintf(" self-check=%s", st.SelfCheck.Status)
	}
	if st.ForkWarning {
		c.Detail += " fork_warning"
	}
	c.Status = Fail
	switch {
	case st.SelfCheck != nil && st.SelfCheck.Status == "failed":
		c.Remedy = "Check that the replacement chain is shipping, then run sudo varlatch admin replication self-check."
	case slices.Contains(st.Degraded, "base_mismatch"):
		c.Detail += " base_mismatch"
		c.Remedy = "Run sudo varlatch admin replication self-check to verify the replacement chain."
	case st.ForkWarning || st.Reason == replication.ReasonNotEntitled || st.Reason == replication.ReasonReplicationDisabledCloud:
		c.Remedy = "Check this installation's replication status in the cloud portal."
	case st.Reason == replication.ReasonDecommissioned:
		c.Remedy = "Pair this installation again with sudo varlatch admin backup pair."
	case st.Reason == replication.ReasonBaseTooLarge || st.Reason == replication.ReasonReplicaQuota || st.Reason == replication.ReasonReplicaQuotaBase:
		c.Remedy = "Check the replica size and storage limits in the cloud portal."
	case st.Reason == replication.ReasonWALHookUnavailable || st.Reason == "replication_unavailable" || st.Broken || st.Lagging():
		c.Remedy = "Run sudo varlatch admin replication status for details."
	default:
		c.Status = Pass
	}
	return c
}

func replicationCredentialCheck(in Inputs) Check {
	c := Check{ID: "replication.credential", Title: "Replication Credential file", Class: Advisory}
	const repair = "Run sudo varlatch admin replication enable."
	const readAsRoot = "Run sudo varlatch doctor."
	var liveReason string
	if in.Live != nil && in.Live.Replication != nil {
		st := in.Live.Replication
		liveReason = st.Reason
		switch {
		case st.CredentialAdvisory != "":
			c.Status, c.Detail, c.Remedy = Fail, "The running daemon has a Replication Credential in memory that needs to be saved.", repair
			return c
		case st.Reason == replication.ReasonCredentialRevoked:
			c.Status, c.Detail, c.Remedy = Fail, "The cloud revoked the running daemon's Replication Credential.", repair
			return c
		}
	}

	configDir := clouddir.Dir(filepath.Dir(in.ConfigPath))
	cfg, _, err := replication.LoadConfig(configDir)
	if err != nil {
		c.Status, c.Detail = Unknown, "The replication settings could not be read."
		if errors.Is(err, fs.ErrPermission) {
			c.Remedy = readAsRoot
		}
		return c
	}
	if !cfg.Enabled {
		c.Status, c.Detail = Pass, "off: replication is disabled"
		return c
	}
	gid := -1
	if info, err := in.Stat(in.Config.DataDir); err == nil {
		if g, ok := backup.FileGID(info); ok {
			gid = g
		}
	}
	path := filepath.Join(configDir, replication.CredentialFileName)
	cred, modeProblem, err := replication.ReadCredentialFile(path, in.Config.DataDir, gid)
	switch {
	case errors.Is(err, fs.ErrPermission):
		c.Status, c.Detail, c.Remedy = Unknown, path+" cannot be read by this user.", readAsRoot
	case errors.Is(err, replication.ErrCredentialMissing):
		c.Status, c.Detail, c.Remedy = Fail, path+" is missing.", repair
	case errors.Is(err, replication.ErrCredentialMode) || modeProblem != "":
		c.Status, c.Detail, c.Remedy = Fail, path+" has unsafe permissions.", "Set the credential file to mode 0640 and group ownership to the daemon's group."
	case err != nil:
		c.Status, c.Detail, c.Remedy = Fail, path+" could not be read as a valid root-owned credential file.", repair
	default:
		destinations := in.Config.BackupDestinationsFile
		if destinations == "" {
			destinations = filepath.Join(configDir, "backup-destinations.json")
		}
		dest, err := replication.SelectHostedDestination(destinations, cfg.Destination)
		if err != nil {
			c.Status, c.Detail, c.Remedy = Fail, "The paired hosted destination could not be found.", repair
			return c
		}
		delivery, err := hosted.ReadCredentialFile(dest.CredentialPath(destinations))
		switch {
		case errors.Is(err, fs.ErrPermission):
			c.Status, c.Detail, c.Remedy = Unknown, "The paired Delivery Credential could not be read by this user.", readAsRoot
		case err != nil || delivery.BoundTo(dest) != nil:
			c.Status, c.Detail, c.Remedy = Fail, "The paired Delivery Credential could not be verified.", repair
		case cred.BoundTo(dest.Origin(), dest.InstallationRef, delivery.Generation) != nil:
			c.Status, c.Detail, c.Remedy = Fail, path+" belongs to a different destination or backup generation.", repair
		case liveReason == replication.ReasonCredentialInvalid:
			c.Status, c.Detail, c.Remedy = Fail, "The running daemon reports that its Replication Credential was rejected.", repair
		default:
			c.Status, c.Detail = Pass, fmt.Sprintf("%s matches backup generation %d.", path, delivery.Generation)
			if info, err := in.Stat(path); err == nil {
				c.Detail = fmt.Sprintf("%s (mode %04o) matches backup generation %d.", path, info.Mode().Perm(), delivery.Generation)
			}
		}
	}
	return c
}
