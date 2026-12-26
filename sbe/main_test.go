package sbe

import (
	"encoding/hex"
	"strings"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(strings.Join(strings.Fields(s), ""), " ", ""))
	if err != nil {
		t.Fatalf("unhex: %v", err)
	}
	return b
}

func TestDecodeGUID(t *testing.T) {
	// little-endian mixed GUID for "My Computer"
	b := unhex(t, "e04fd020ea3a6910a2d808002b30309d")
	if got := decodeGUID(b); got != "20d04fe0-3aea-1069-a2d8-08002b30309d" {
		t.Errorf("decodeGUID = %q", got)
	}
}

func TestDecodeShellItem_GUIDFolder(t *testing.T) {
	// real 0x1F "My Computer" item from a UsrClass.dat BagMRU
	item := unhex(t, "14001f50e04fd020ea3a6910a2d808002b30309d0000")
	name, th := decodeShellItem(item)
	if name != "My Computer" || th != "0x1F" {
		t.Errorf("decodeShellItem(0x1F) = %q, %q", name, th)
	}
}

func TestDecodeShellItem_Volume(t *testing.T) {
	// size(2) + type 0x2F + "C:\\\0"
	item := unhex(t, "07002f433a5c00")
	name, th := decodeShellItem(item)
	if name != `C:\` || th != "0x2F" {
		t.Errorf("decodeShellItem(0x2F) = %q, %q", name, th)
	}
}

func TestDecodeShellItem_FileEntry_BEEFLongName(t *testing.T) {
	// a real 0x31 directory item from a live UsrClass.dat BagMRU: an ANSI short
	// name ("patcher") at offset 14 plus a BEEF0004 version-9 extension block
	// whose UTF-16LE long name sits at block+46. Verbatim hive bytes.
	item := unhex(t, "5600310000000000585a651c1000706174636865720040"+
		"0009000400efbe585abc1b585adc1c2e000000679901000000010000000000"+
		"000000000000000000000ff29e007000610074006300680065007200000016000000")
	name, th := decodeShellItem(item)
	if th != "0x31" {
		t.Fatalf("shell type = %q, want 0x31", th)
	}
	if name != "patcher" {
		t.Errorf("file-entry long name = %q, want patcher", name)
	}
}

func TestDecodeShellItem_UndecodedTypeNoInventedName(t *testing.T) {
	// a property/delegate item (0x00): emit the type, never a made-up name
	item := unhex(t, "0800000abcdef012")
	name, th := decodeShellItem(item)
	if name != "" {
		t.Errorf("undecoded item name = %q, want empty", name)
	}
	if th != "0x00" {
		t.Errorf("undecoded item type = %q", th)
	}
}

// Real directory items, one of each layout the extension block had before.
func TestDecodeShellItem_FileEntry_OlderWindows(t *testing.T) {
	for _, c := range []struct{ windows, item, want string }{
		{"XP, version 3", "5c00310000000000043b8c791000444f43554d457e310000440003000400efbe4b37f86a043b8c7914000000" +
			"44006f00630075006d0065006e0074007300200061006e0064002000530065007400740069006e0067007300000018000000",
			"Documents and Settings"},
		{"Vista, version 7", "4e00310000000000e738a245100057696e646f777300380007000400efbe33381b4de738a245260000004d4f0400" +
			"0000310000000000000000000000570069006e0064006f007700730000001600", "Windows"},
		{"7, version 8", "8800310000000000fa40ca39110050524f4752417e310000700008000400efbefa40c02cfa40ca392a0000003d00" +
			"0000000001000000000000000000460000000000500072006f006700720061006d002000460069006c0065007300" +
			"000040007300680065006c006c00330032002e0064006c006c002c002d003200310037003800310000001800", "Program Files"},
	} {
		if name, th := decodeShellItem(unhex(t, c.item)); name != c.want || th != "0x31" {
			t.Errorf("Windows %s: %q, %q, want %q", c.windows, name, th, c.want)
		}
	}
}

func TestSlotOf(t *testing.T) {
	for name, want := range map[string]int{"0": 0, "42": 42, "2147483647": 2147483647} {
		if got, ok := slotOf(name); !ok || got != want {
			t.Errorf("slotOf(%q) = %d, %v", name, got, ok)
		}
	}
	for _, name := range []string{"", "1a", "-1", "+1", "007", "2147483648", "99999999999999999999", "MRUListEx"} {
		if got, ok := slotOf(name); ok {
			t.Errorf("slotOf(%q) = %d, want none", name, got)
		}
	}
}
