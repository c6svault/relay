package relay

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"time"
)

var crockford = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

// NewIdentifier returns a prefix and 128 random bits in Crockford Base32.
func NewIdentifier(prefix string) (string, error) {
	var entropy [16]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return "", fmt.Errorf("read identifier entropy: %w", err)
	}
	return prefix + crockford.EncodeToString(entropy[:]), nil
}

// Activity is one value-free event in an organization's hash chain.
type Activity struct {
	Type             string
	Result           string
	ActorDeviceID    *string
	SourceDeviceID   *string
	ApproverDeviceID *string
	RequestID        *string
	ItemID           *string
	FieldID          *string
	Revision         *int64
}

// ActivityHash links one event to the hash before it.
func ActivityHash(organizationID, eventID string, sequence int64, value Activity, occurredAt time.Time, previousHash []byte) [32]byte {
	payload := []byte("c6s.activity.event.v1\x00")
	payload = appendString(payload, organizationID)
	payload = appendString(payload, eventID)
	payload = binary.BigEndian.AppendUint64(payload, uint64(sequence))
	payload = appendString(payload, value.Type)
	payload = appendString(payload, value.Result)
	for _, field := range []*string{value.ActorDeviceID, value.SourceDeviceID, value.ApproverDeviceID, value.RequestID, value.ItemID, value.FieldID} {
		if field == nil {
			payload = appendString(payload, "")
		} else {
			payload = appendString(payload, *field)
		}
	}
	if value.Revision == nil {
		payload = binary.BigEndian.AppendUint64(payload, 0)
	} else {
		payload = binary.BigEndian.AppendUint64(payload, uint64(*value.Revision))
	}
	payload = binary.BigEndian.AppendUint64(payload, uint64(occurredAt.UTC().UnixNano()))
	payload = append(payload, previousHash...)
	return sha256.Sum256(payload)
}
