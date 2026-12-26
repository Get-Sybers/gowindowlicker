package origin

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	batch "github.com/Get-Sybers/gopinfo/framework"
	"github.com/Get-Sybers/gopinfo/record"

	"github.com/Get-Sybers/gowindowlicker/internal/fuzzfile"
	"github.com/Get-Sybers/gowindowlicker/internal/hive"
)

// checkName holds an asset id to what a file name has to be, on every system.
func checkName(t *testing.T, id string) {
	t.Helper()
	bad := strings.IndexFunc(id, func(r rune) bool {
		return !strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-_", r)
	})
	if id == "" || bad >= 0 || strings.Trim(id, "._") != id || len(id+".jsonl") > 255 {
		t.Errorf("asset id %q of %d bytes", id, len(id))
	}
	if again := SanitizeName(id); again != id {
		t.Errorf("asset id %q becomes %q", id, again)
	}
}

// FuzzSanitizeName: every name becomes one safe path component, and stays it.
func FuzzSanitizeName(f *testing.F) {
	for _, s := range []string{"WD-WX11A", `a b\c/d`, "{11111111-2222}", "../../etc", "", "...", "Диск"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) { checkName(t, SanitizeName(s)) })
}

// FuzzManifest: whatever lies in the input root under the name of the stage
// manifest, a row is stamped with something it can write, or with nothing, and
// the asset id names a file.
func FuzzManifest(f *testing.F) {
	f.Add([]byte(`{"path":"","image":"disk.E01","disk_serial":"WD-WX11A","image_sha256":"a1b2"}` + "\n" +
		`{"path":"/x/$I1.txt","volume":"p2","volume_guid":"{VG}","part_offset":1048576,"inode":55}` + "\n"))
	f.Add([]byte(`{"path":"","volume_guid":"{VOL-GUID-02}"}`))
	f.Add([]byte(`{"path":"","disk_serial":"` + strings.Repeat("0123456789", 30) + `"}`))
	f.Fuzz(func(t *testing.T, manifest []byte) {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, record.ManifestName), manifest, 0o644); err != nil {
			t.Fatal(err)
		}
		checkName(t, AssetID(root, "disk.E01"))
		st := Hook(&batch.Config{InputDir: root}, filepath.Join(root, "x", "$I1.txt"), "")
		if st.Host != nil {
			t.Errorf("host %+v without a hive", st.Host)
		}
		var id Identity
		id.Set(st)
		fuzzfile.CheckJSON(t, &id)
	})
}

// FuzzGUIDIn: a SOFTWARE hive damaged in any way gives a machine id without
// padding and terminator, or none.
func FuzzGUIDIn(f *testing.F) {
	const bins = 0x1000 // where the cells of a hive begin
	base := buildSoftwareHive("11111111-2222-3333-4444-555555555555")
	base = base[:(len(bytes.TrimRight(base, "\x00"))+15)&^7] // up to the end of its last cell
	f.Add([]byte(nil))
	f.Fuzz(func(t *testing.T, changes []byte) {
		data := slices.Concat(base[:bins], fuzzfile.Patch(base[bins:], changes))
		h, err := hive.Open(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		guid := guidIn(h)
		if strings.TrimSpace(guid) != guid || strings.ContainsRune(guid, 0) {
			t.Errorf("machine id %q", guid)
		}
		if len(changes) == 0 && guid != "11111111-2222-3333-4444-555555555555" {
			t.Errorf("machine id %q out of a sound hive", guid)
		}
	})
}
