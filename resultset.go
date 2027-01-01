package relay

import (
	"bytes"
	"regexp"
	"time"
)

// Result sets follow protocol RFC 0020. The server checks framing and release
// timing only; the sealed result and packets stay opaque.
const (
	resultSetDomain      = "c6s.request.result-set.v1\x00"
	MaximumResultSet     = 1 << 20
	maximumResultSources = 32
	maximumResultStreams = 32
	maximumItemChanges   = 8
	minimumOTPPeriod     = 15
	maximumOTPPeriod     = 300
	minimumSealedResult  = 6 + 4 + 65 + 4 + 16
	minimumOTPPacket     = 6 + 16
	maximumOTPPacket     = 8 + 16
)

var resultItemID = regexp.MustCompile(`^itm_[0-9A-HJKMNP-TV-Z]{26}$`)

type ResultMode byte

const (
	ResultOneExecution ResultMode = 1
	ResultOTPSession   ResultMode = 2
	// ResultItemChanges reports items the approver has already written (RFC 0023).
	// It carries nothing to release, so its approval creates no grant.
	ResultItemChanges ResultMode = 3
)

type ResultSource struct {
	ItemID   string
	Revision int64
}

type otpStream struct {
	binding   string
	period    int64
	firstSlot int64
	packets   [][]byte
}

type ResultSet struct {
	Mode    ResultMode
	Sealed  []byte
	Sources []ResultSource
	streams []otpStream
}

// OTPPacket is one period's ciphertext. Only the current slot is ever released.
type OTPPacket struct {
	Binding   string
	SlotStart time.Time
	SlotEnd   time.Time
	Packet    []byte
}

type resultReader struct {
	rest   []byte
	failed bool
}

func (r *resultReader) take(count int) []byte {
	if r.failed || count < 0 || count > len(r.rest) {
		r.failed = true
		return nil
	}
	value := r.rest[:count]
	r.rest = r.rest[count:]
	return value
}

func (r *resultReader) number(width int) uint64 {
	var value uint64
	for _, b := range r.take(width) {
		value = value<<8 | uint64(b)
	}
	return value
}

func (r *resultReader) prefixed(minimum, maximum int) []byte {
	length := r.number(4)
	if length < uint64(minimum) || length > uint64(maximum) {
		r.failed = true
		return nil
	}
	return r.take(int(length))
}

// ParseResultSet accepts only canonical framing.
func ParseResultSet(value []byte) (ResultSet, error) {
	if len(value) > MaximumResultSet || !bytes.HasPrefix(value, []byte(resultSetDomain)) {
		return ResultSet{}, ErrInvalid
	}
	r := &resultReader{rest: value[len(resultSetDomain):]}
	set := ResultSet{Mode: ResultMode(r.number(1))}
	if set.Mode == ResultItemChanges {
		r.prefixed(0, 0)
	} else if set.Sealed = r.prefixed(minimumSealedResult, MaximumResultSet); !validSealedResult(set.Sealed) {
		return ResultSet{}, ErrInvalid
	}
	sources := int(r.number(2))
	if sources > maximumResultSources {
		return ResultSet{}, ErrInvalid
	}
	for range sources {
		id, revision := string(r.prefixed(30, 30)), r.number(8)
		if r.failed || !resultItemID.MatchString(id) || revision == 0 || revision > 1<<63-1 ||
			(len(set.Sources) > 0 && set.Sources[len(set.Sources)-1].ItemID >= id) {
			return ResultSet{}, ErrInvalid
		}
		set.Sources = append(set.Sources, ResultSource{ItemID: id, Revision: int64(revision)})
	}
	streams := int(r.number(2))
	if streams > maximumResultStreams {
		return ResultSet{}, ErrInvalid
	}
	for range streams {
		stream := otpStream{binding: string(r.prefixed(1, 128)), period: int64(r.number(4)), firstSlot: int64(r.number(8))}
		count := int64(r.number(4))
		if r.failed || stream.period < minimumOTPPeriod || stream.period > maximumOTPPeriod ||
			stream.firstSlot < 0 || stream.firstSlot%stream.period != 0 || count < 1 ||
			(len(set.streams) > 0 && set.streams[len(set.streams)-1].binding >= stream.binding) {
			return ResultSet{}, ErrInvalid
		}
		for range count {
			stream.packets = append(stream.packets, r.prefixed(minimumOTPPacket, maximumOTPPacket))
			if r.failed {
				return ResultSet{}, ErrInvalid
			}
		}
		set.streams = append(set.streams, stream)
	}
	if r.failed || len(r.rest) != 0 ||
		(set.Mode != ResultOneExecution && set.Mode != ResultOTPSession && set.Mode != ResultItemChanges) ||
		(set.Mode == ResultItemChanges && (len(set.Sources) < 1 || len(set.Sources) > maximumItemChanges || len(set.streams) != 0)) ||
		(set.Mode == ResultOneExecution && len(set.streams) > 0 && len(set.Sources) == 0) ||
		(set.Mode == ResultOTPSession && (len(set.Sources) != 1 || len(set.streams) != 1)) {
		return ResultSet{}, ErrInvalid
	}
	return set, nil
}

// CoversWindow requires every stream to hold exactly the slots that intersect
// the signed [issuedAt, expiresAt) decision window.
func (s ResultSet) CoversWindow(issuedAt, expiresAt time.Time) bool {
	if issuedAt.Unix() < 0 || !expiresAt.After(issuedAt) {
		return false
	}
	for _, stream := range s.streams {
		first := issuedAt.Unix() / stream.period * stream.period
		last := (expiresAt.Unix() - 1) / stream.period * stream.period
		if stream.firstSlot != first || int64(len(stream.packets)) != (last-first)/stream.period+1 {
			return false
		}
	}
	return true
}

// encapsulationBytes lists the HPKE KEMs a result may use: DHKEM(P-256) and X-Wing.
var encapsulationBytes = map[uint64]int{0x0010: 65, 0x647a: 1120}

func validSealedResult(value []byte) bool {
	r := &resultReader{rest: value}
	kem, kdf, aead := r.number(2), r.number(2), r.number(2)
	enc, known := encapsulationBytes[uint64(kem)]
	if !known || kdf != 0x0001 || aead != 0x0002 {
		return false
	}
	r.prefixed(enc, enc)
	r.prefixed(16, MaximumResultSet)
	return !r.failed && len(r.rest) == 0
}

// CurrentPackets selects each stream's slot containing now.
func (s ResultSet) CurrentPackets(now time.Time) ([]OTPPacket, error) {
	packets := make([]OTPPacket, 0, len(s.streams))
	for _, stream := range s.streams {
		if now.Unix() < stream.firstSlot {
			return nil, ErrExpired
		}
		index := (now.Unix() - stream.firstSlot) / stream.period
		if index >= int64(len(stream.packets)) {
			return nil, ErrExpired
		}
		start := stream.firstSlot + index*stream.period
		packets = append(packets, OTPPacket{Binding: stream.binding, SlotStart: time.Unix(start, 0).UTC(),
			SlotEnd: time.Unix(start+stream.period, 0).UTC(), Packet: bytes.Clone(stream.packets[index])})
	}
	return packets, nil
}
