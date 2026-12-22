package appdeploybundle

import (
	"archive/zip"
	"bytes"
	"fmt"
	"math"
	"strings"
	"testing"
)

func TestParseZIPStripsSingleWrapperDirectory(t *testing.T) {
	raw := testZip(t, map[string]string{
		"release/public/index.php": "<?php echo 'ok';",
		"release/config/app.php":   "<?php return [];",
	})

	parsed, err := ParseZIP(raw)
	if err != nil {
		t.Fatalf("ParseZIP: %v", err)
	}
	got := []string{}
	for _, file := range parsed.Files {
		got = append(got, file.Path)
	}
	want := []string{"config/app.php", "public/index.php"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("paths=%v want %v", got, want)
	}
	if parsed.FileCount != 2 {
		t.Fatalf("file_count=%d want 2", parsed.FileCount)
	}
	if ValidateRevision(parsed.Revision) == "" || parsed.Revision != parsed.PackageHash {
		t.Fatalf("invalid revision/hash revision=%q hash=%q", parsed.Revision, parsed.PackageHash)
	}
}

func TestParseZIPKeepsMeaningfulTopLevelFiles(t *testing.T) {
	raw := testZip(t, map[string]string{
		"tukuyomi.conf":           "Include rules/*.conf",
		"rules/example.conf":      "SecRuleEngine On",
		"_tukuyomi/metadata.json": "{}",
	})

	parsed, err := ParseZIP(raw)
	if err != nil {
		t.Fatalf("ParseZIP: %v", err)
	}
	got := []string{}
	for _, file := range parsed.Files {
		got = append(got, file.Path)
	}
	want := []string{"_tukuyomi/metadata.json", "rules/example.conf", "tukuyomi.conf"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("paths=%v want %v", got, want)
	}
}

func TestParseZIPRejectsLongPath(t *testing.T) {
	raw := testZip(t, map[string]string{
		strings.Repeat("a", MaxPathBytes+1): "too long",
	})

	if _, err := ParseZIP(raw); err == nil {
		t.Fatal("ParseZIP accepted a path longer than MaxPathBytes")
	}
}

func TestParseZIPPreservePathsKeepsSingleRootPrefix(t *testing.T) {
	raw := testZip(t, map[string]string{
		"public/index.php": "<?php echo 'ok';",
	})

	parsed, err := ParseZIPPreservePaths(raw)
	if err != nil {
		t.Fatalf("ParseZIPPreservePaths: %v", err)
	}
	if len(parsed.Files) != 1 || parsed.Files[0].Path != "public/index.php" {
		t.Fatalf("paths=%v want public/index.php", parsed.Files)
	}
}

func TestParseZIPRejectsUnsafePath(t *testing.T) {
	raw := testZip(t, map[string]string{
		"../escape.php": "bad",
	})

	if _, err := ParseZIP(raw); err == nil {
		t.Fatal("ParseZIP succeeded for unsafe path")
	}
}

func TestParseZIPRejectsDuplicateCleanPath(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range []string{"app/index.php", "app/./index.php"} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("create zip entry: %v", err)
		}
		if _, err := w.Write([]byte("body")); err != nil {
			t.Fatalf("write zip entry: %v", err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}

	if _, err := ParseZIP(buf.Bytes()); err == nil {
		t.Fatal("ParseZIP succeeded for duplicate clean path")
	}
}

// The total of the declared sizes is judged before any entry is read: the
// entries here hold one byte whatever they declare, so reading one fails.
func TestParseZIPJudgesTotalSizeBeforeReading(t *testing.T) {
	atLimit := make([]uint64, MaxUncompressedBytes/MaxFileBytes)
	for i := range atLimit {
		atLimit[i] = MaxFileBytes
	}
	overLimit := fmt.Sprintf("exceeds %d uncompressed bytes", MaxUncompressedBytes)
	for _, tc := range []struct {
		name  string
		sizes []uint64
		want  string
	}{
		{"at the limit", atLimit, "unexpected EOF"},
		{"over the limit", append(atLimit[:len(atLimit):len(atLimit)], 1), overLimit},
		{"sum that wraps around", []uint64{1, math.MaxUint64}, overLimit},
	} {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for i, size := range tc.sizes {
			w, err := zw.CreateRaw(&zip.FileHeader{Name: fmt.Sprintf("file-%d", i), Method: zip.Store, CompressedSize64: 1, UncompressedSize64: size})
			if err != nil {
				t.Fatalf("%s: create zip entry: %v", tc.name, err)
			}
			if _, err := w.Write([]byte("x")); err != nil {
				t.Fatalf("%s: write zip entry: %v", tc.name, err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatalf("%s: close zip: %v", tc.name, err)
		}
		if _, err := ParseZIP(buf.Bytes()); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: ParseZIP err=%v, want %q", tc.name, err, tc.want)
		}
	}
}

func testZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("create zip entry %s: %v", name, err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatalf("write zip entry %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}
