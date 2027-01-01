package relay

import (
	"encoding/binary"
	"fmt"
	"testing"
)

// executionResult is the smallest result set that approves one execution: a sealed
// result without sources or streams.
func executionResult() []byte {
	sealed := append([]byte{0x00, 0x10, 0x00, 0x01, 0x00, 0x02}, binary.BigEndian.AppendUint32(nil, 65)...)
	sealed = append(sealed, make([]byte, 65)...)
	sealed = append(binary.BigEndian.AppendUint32(sealed, 16), make([]byte, 16)...)
	set := append([]byte(resultSetDomain), byte(ResultOneExecution))
	set = append(binary.BigEndian.AppendUint32(set, uint32(len(sealed))), sealed...)
	return append(set, 0, 0, 0, 0)
}

func TestItemChangeResultSetIsOnlyRevisions(t *testing.T) {
	build := func(sealed []byte, items int, streams uint16) []byte {
		set := append([]byte(resultSetDomain), byte(ResultItemChanges))
		set = append(binary.BigEndian.AppendUint32(set, uint32(len(sealed))), sealed...)
		set = binary.BigEndian.AppendUint16(set, uint16(items))
		for index := range items {
			id := fmt.Sprintf("itm_%026d", index)
			set = append(binary.BigEndian.AppendUint32(set, uint32(len(id))), id...)
			set = binary.BigEndian.AppendUint64(set, 1)
		}
		return binary.BigEndian.AppendUint16(set, streams)
	}
	for _, items := range []int{1, 8} {
		set, err := ParseResultSet(build(nil, items, 0))
		if err != nil || len(set.Sources) != items || set.Sealed != nil {
			t.Fatal("valid item change result refused", items, err)
		}
		if !(Decision{Decision: Approved, ResultSet: build(nil, items, 0)}).ReportsItemChanges() {
			t.Fatal("item change approval not recognized")
		}
	}
	for name, value := range map[string][]byte{
		"no items": build(nil, 0, 0), "too many items": build(nil, 9, 0),
		"sealed bytes": build([]byte{0}, 1, 0), "a stream": build(nil, 1, 1),
		"trailing bytes": append(build(nil, 1, 0), 0),
	} {
		if _, err := ParseResultSet(value); err == nil {
			t.Fatal("accepted item change result with", name)
		}
	}
}
