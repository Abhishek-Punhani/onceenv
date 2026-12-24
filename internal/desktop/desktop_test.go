package desktop

import (
	"bytes"
	"encoding/xml"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const nasty = `/tmp/a b/it's "$(touch hacked)" ` + "`x`" + ` 100% \ <&>/onceenv`

// The path to the program goes into a script. A strange one must stay a path.
func TestMacScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	dir := t.TempDir()
	f := macFiles(nasty, nasty+"/home")
	s := string(f["Contents/MacOS/onceenv"].data)
	s = strings.Replace(s, "exec ", `sh -c 'printf "%s|%s" "$0" "$ONCEENV_HOME"' `, 1)
	c := exec.Command("sh", "-c", s)
	c.Dir = dir
	out, err := c.Output()
	if err != nil || string(out) != nasty+"|"+nasty+"/home" {
		t.Errorf("%v\n%s", err, out)
	}
	if es, _ := os.ReadDir(dir); len(es) != 0 {
		t.Error("the path was run")
	}
	d := xml.NewDecoder(bytes.NewReader(f["Contents/Info.plist"].data))
	for {
		if _, err := d.Token(); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if b := f["Contents/Resources/onceenv.icns"].data; string(b[:4]) != "icns" || string(b[8:12]) != "ic09" {
		t.Error("the icon")
	}
}

func TestLinuxEntry(t *testing.T) {
	s := string(linuxFiles("/home/a b/$x%/onceenv", "")["applications/"+id+".desktop"].data)
	if !strings.Contains(s, "\nExec=\"/home/a b/\\\\$x%%/onceenv\" app\n") {
		t.Error(s)
	}
}

func TestInstallAndRemove(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip()
	}
	h := t.TempDir()
	t.Setenv("HOME", h)
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("ONCEENV_HOME", "")
	other := filepath.Join(h, ".local", "share", "applications", "other.desktop")
	os.MkdirAll(filepath.Dir(other), 0o755)
	os.WriteFile(other, nil, 0o644)
	for range 2 {
		if p, err := Install(h); err != nil {
			t.Fatal(err)
		} else if _, err := os.Stat(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := Uninstall(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Error("it removed something else")
	}
	if runtime.GOOS == "darwin" { // someone else's app of this name stays
		p := filepath.Join(macApp(h), "Contents")
		os.MkdirAll(p, 0o755)
		os.WriteFile(filepath.Join(p, "Info.plist"), []byte("<string>com.example.other</string>"), 0o644)
		if _, err := Install(h); err == nil {
			t.Error("it wrote over another app")
		}
		if Uninstall() == nil {
			t.Error("it removed another app")
		}
	}
}
