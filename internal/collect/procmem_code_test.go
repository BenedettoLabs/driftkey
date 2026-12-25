package collect

import "testing"

func TestParseProcessMemoryCode(t *testing.T) {
	list, err := ParseProcessMemory([]byte("code\t12\trx\t64\ncode\t12\trx\t0\ncode\t12\trx\tmany\ncode\t-1\trx\t4\ncode\t13\trw\x1bx,hollow\t4\ncode\t14\trx\n#END\n"))
	if err != nil || len(list) != 2 || list[0] != (ProcAnomaly{PID: 12, Kind: "code", Flags: "rx", Value: "64"}) || list[1].PID != 13 {
		t.Errorf("%v %+v", err, list)
	}
}
