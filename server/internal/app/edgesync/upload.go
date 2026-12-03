package edgesync

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"

	"github.com/openctemio/contract/syncfeed"

	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/edgelink"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// MaxUploadBytes bounds one uploaded object (a sealed sync-feed object).
const MaxUploadBytes = syncfeed.MaxObject

// Upload is one object the relay sensor sends for its open job.
type Upload struct {
	Sensor    *sensordom.Sensor
	KeyBound  bool
	CommandID string
	Kind      string
	Seq       string
	Body      io.Reader
	Size      int64
	// Digest is the request's sha-256 Content-Digest, lower-case hex.
	Digest string
}

// Receive spools one sealed object for the relay's open edge_sync job. The
// sensor must be an organization sensor that signed the request with its
// registered key; the job must be its own, open (acknowledged or running),
// of tool edge_sync, and the open job of one of the organization's links
// relayed by this sensor. The object is opaque here: it is opened and
// verified only when the job completes.
func (s *Service) Receive(ctx context.Context, u Upload) error {
	tenantID, cmdID, l, err := s.ownJob(ctx, u)
	if err != nil {
		return err
	}
	seq, err := checkSlot(l, u.Kind, u.Seq)
	if err != nil {
		return err
	}
	if u.Size <= 0 || u.Size > MaxUploadBytes {
		return ErrObjectTooBig
	}
	var buf bytes.Buffer
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(&buf, h), io.LimitReader(u.Body, u.Size+1))
	if err != nil || n != u.Size || hex.EncodeToString(h.Sum(nil)) != u.Digest {
		return fmt.Errorf("%w: body does not match its length or digest", ErrObject)
	}
	err = s.links.PutObject(ctx, tenantID, l.ID, cmdID, edgelink.Object{Kind: u.Kind, Seq: seq, Data: buf.Bytes()}, MaxObjectsPerCommand)
	if errors.Is(err, edgelink.ErrJobClosed) {
		return ErrNotOpen
	}
	if errors.Is(err, edgelink.ErrObjectExists) {
		// A retried upload, or the job's bound: the first object stands.
		return nil
	}
	return err
}

// ownJob finds the link whose open job the uploading sensor holds: an
// organization sensor that signed with its registered key, a job of its own
// tenant assigned to it, open, of tool edge_sync, relayed by that sensor.
func (s *Service) ownJob(ctx context.Context, u Upload) (shared.ID, shared.ID, *edgelink.Link, error) {
	var none shared.ID
	sn := u.Sensor
	if sn == nil || sn.IsShared() || sn.TenantID == nil || !u.KeyBound {
		return none, none, nil, ErrNotOpen
	}
	tenantID := *sn.TenantID
	cmdID, err := shared.IDFromString(u.CommandID)
	if err != nil {
		return none, none, nil, ErrNotOpen
	}
	cmd, err := s.commands.GetByTenantAndID(ctx, tenantID, cmdID)
	if err != nil || cmd == nil || !cmd.TenantID.Equals(tenantID) {
		return none, none, nil, ErrNotOpen
	}
	live := cmd.Status == command.CommandStatusAcknowledged || cmd.Status == command.CommandStatusRunning
	if !live || cmd.SensorID == nil || !cmd.SensorID.Equals(sn.ID) || cmd.IsExpired() ||
		cmd.Type != command.CommandTypeConnectorSync || command.PayloadTool(cmd.Payload) != ToolName {
		return none, none, nil, ErrNotOpen
	}
	l, err := s.links.GetByOpenCommand(ctx, tenantID, cmdID)
	if err != nil || l.RelaySensorID == nil || !l.RelaySensorID.Equals(sn.ID) {
		return none, none, nil, ErrNotOpen
	}
	return tenantID, cmdID, l, nil
}

// checkSlot checks the kind and sequence against the link's state: a page
// only inside the job's window after the cursor, an index or hello only at
// sequence 1 and in its status.
func checkSlot(l *edgelink.Link, kind, seqText string) (uint64, error) {
	seq, err := strconv.ParseUint(seqText, 10, 64)
	if err != nil || seq == 0 {
		return 0, fmt.Errorf("%w: sequence", ErrObject)
	}
	switch kind {
	case edgelink.ObjectHello:
		if l.Status != edgelink.StatusPairing || seq != 1 {
			return 0, fmt.Errorf("%w: no hello is expected", ErrObject)
		}
	case edgelink.ObjectIndex:
		if l.Status != edgelink.StatusActive || seq != 1 {
			return 0, fmt.Errorf("%w: no index is expected", ErrObject)
		}
	case edgelink.ObjectPage:
		if l.Status != edgelink.StatusActive || seq <= l.PageSeq || seq > l.PageSeq+MaxPagesPerSync {
			return 0, fmt.Errorf("%w: page outside the job's window", ErrObject)
		}
	default:
		return 0, fmt.Errorf("%w: kind", ErrObject)
	}
	return seq, nil
}
