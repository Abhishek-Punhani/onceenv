// Package desktop adds an icon that opens the UI in a window of its own: to
// Applications on a Mac, and to the app menu on Linux. Nothing of it needs
// administrator rights, and it holds no code but the command to start onceenv.
package desktop

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Abhishek-Punhani/onceenv/internal/fsx"
)

//go:embed icon.png
var icon []byte

const id = "dev.onceenv.app"

// binary is the path to start: the name in PATH if it is this program, since a
// package manager keeps that one the same over updates.
func program() (string, error) {
	me, err := os.Executable()
	if err != nil {
		return "", err
	}
	if p, err := exec.LookPath("onceenv"); err == nil {
		if p, err = filepath.Abs(p); err == nil {
			a, e1 := os.Stat(p)
			b, e2 := os.Stat(me)
			if e1 == nil && e2 == nil && os.SameFile(a, b) {
				return p, nil
			}
		}
	}
	return me, nil
}

// Install adds the icon and says where. home is set if the vault is not in its
// usual place.
func Install(home string) (string, error) {
	bin, err := program()
	if err != nil {
		return "", err
	}
	if strings.ContainsAny(bin+home, "\n\r") {
		return "", errors.New("a line break in a path")
	}
	if os.Getenv("ONCEENV_HOME") == "" {
		home = ""
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	switch runtime.GOOS {
	case "darwin":
		dir := macApp(h)
		if err := ours(dir); err != nil {
			return "", err
		}
		return dir, write(dir, macFiles(bin, home))
	case "linux":
		data := dataDir(h)
		f := filepath.Join(data, "applications", id+".desktop")
		if err := write(data, linuxFiles(bin, home)); err != nil {
			return "", err
		}
		exec.Command("update-desktop-database", filepath.Dir(f)).Run() // where there is one
		return f, nil
	}
	return "", errors.New("onceenv can add an icon on a Mac and on Linux. Here, start it with: onceenv app")
}

// Uninstall removes what Install wrote, and nothing else.
func Uninstall() error {
	h, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	switch runtime.GOOS {
	case "darwin":
		dir := macApp(h)
		if err := ours(dir); err != nil {
			return err
		}
		return os.RemoveAll(dir)
	case "linux":
		for f := range linuxFiles("", "") {
			if err := os.Remove(filepath.Join(dataDir(h), f)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		return nil
	}
	return errors.New("there is no icon to remove")
}

func macApp(h string) string { return filepath.Join(h, "Applications", "onceenv.app") }

func dataDir(h string) string {
	if d := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(d) {
		return d
	}
	return filepath.Join(h, ".local", "share")
}

// ours refuses to touch an app of the same name that this program did not make.
func ours(dir string) error {
	b, err := os.ReadFile(filepath.Join(dir, "Contents", "Info.plist"))
	if errors.Is(err, os.ErrNotExist) {
		if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
			return nil
		}
	}
	if err != nil || !bytes.Contains(b, []byte("<string>"+id+"</string>")) {
		return fmt.Errorf("%s is there already, and onceenv did not make it", dir)
	}
	return nil
}

type file struct {
	data []byte
	mode os.FileMode
}

func write(dir string, files map[string]file) error {
	for n, f := range files {
		p := filepath.Join(dir, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := fsx.WriteAtomic(p, f.data, f.mode); err != nil {
			return err
		}
	}
	return nil
}

func shell(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func macFiles(bin, home string) map[string]file {
	set := ""
	if home != "" {
		set = "ONCEENV_HOME=" + shell(home) + " "
	}
	var p bytes.Buffer
	p.WriteString(xml.Header + `<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>` + id + `</string>
<key>CFBundleName</key><string>onceenv</string>
<key>CFBundleExecutable</key><string>onceenv</string>
<key>CFBundleIconFile</key><string>onceenv</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>LSUIElement</key><true/>
<key>LSArchitecturePriority</key><array><string>arm64</string><string>x86_64</string></array>
</dict></plist>
`)
	return map[string]file{
		"Contents/Info.plist":             {p.Bytes(), 0o644},
		"Contents/MacOS/onceenv":          {[]byte("#!/bin/sh\n" + set + "exec " + shell(bin) + " app --detach\n"), 0o755},
		"Contents/Resources/onceenv.icns": {icns(icon), 0o644},
	}
}

// icns wraps a PNG of 512 by 512 in Apple's icon format.
func icns(png []byte) []byte {
	b := []byte("icns")
	b = binary.BigEndian.AppendUint32(b, uint32(16+len(png)))
	b = append(b, "ic09"...)
	b = binary.BigEndian.AppendUint32(b, uint32(8+len(png)))
	return append(b, png...)
}

// entry quotes an argument for Exec= in a .desktop file: first for the command,
// then for the file.
func entry(s string) string {
	s = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "`", "\\`", `$`, `\$`, `%`, `%%`).Replace(s)
	return `"` + strings.ReplaceAll(s, `\`, `\\`) + `"`
}

func linuxFiles(bin, home string) map[string]file {
	cmd := entry(bin) + " app"
	if home != "" {
		cmd = "env " + entry("ONCEENV_HOME="+home) + " " + cmd
	}
	return map[string]file{
		"applications/" + id + ".desktop": {[]byte(`[Desktop Entry]
Type=Application
Name=onceenv
Comment=Your secrets, in one place
Exec=` + cmd + `
Icon=` + id + `
Terminal=false
Categories=Development;
StartupWMClass=onceenv
`), 0o644},
		"icons/hicolor/512x512/apps/" + id + ".png": {icon, 0o644},
	}
}
