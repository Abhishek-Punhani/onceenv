// Command release builds every file of a release into dist/. The same commit and
// Go version give the same bytes, so anyone can check a release.
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

type target struct{ os, arch, npm, wheel string }

var targets = []target{
	{"darwin", "arm64", "darwin-arm64", "macosx_13_0_arm64"},
	{"darwin", "amd64", "darwin-x64", "macosx_13_0_x86_64"},
	{"linux", "arm64", "linux-arm64", "manylinux_2_17_aarch64.manylinux2014_aarch64.musllinux_1_1_aarch64"},
	{"linux", "amd64", "linux-x64", "manylinux_2_17_x86_64.manylinux2014_x86_64.musllinux_1_1_x86_64"},
	{"windows", "arm64", "win32-arm64", "win_arm64"},
	{"windows", "amd64", "win32-x64", "win_amd64"},
}

const (
	repo    = "https://github.com/Abhishek-Punhani/onceenv"
	summary = "Define a secret once and use it in every project. Local, encrypted, with safe sharing."
)

var epoch = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

type file struct {
	name string
	data []byte
	mode int64
}

func main() {
	log.SetFlags(0)
	version := flag.String("version", "", "for example 0.1.0")
	out := flag.String("out", "dist", "output directory, must not exist")
	flag.Parse()
	if !regexp.MustCompile(`^\d+\.\d+\.\d+(-(alpha|beta|rc)\.\d+)?$`).MatchString(*version) {
		log.Fatal("-version must look like 0.1.0 or 0.1.0-rc.1")
	}
	if _, err := os.Stat(*out); err == nil {
		log.Fatalf("%s exists", *out)
	}
	for _, d := range []string{"npm", "pypi", "github"} {
		check(os.MkdirAll(filepath.Join(*out, d), 0o755))
	}
	license, readme := read("LICENSE"), read("README.md")
	bins, servers, agents := make([][]byte, len(targets)), make([][]byte, len(targets)), make([][]byte, len(targets))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 3)
	for i, t := range targets {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			bins[i] = build(t, *version, *out, "onceenv", "github.com/Abhishek-Punhani/onceenv/internal/cli.Version")
			if t.os != "windows" {
				servers[i] = build(t, *version, *out, "onceenv-server", "main.Version")
			}
			if t.os == "linux" {
				agents[i] = build(t, *version, *out, "onceenv-agent", "main.Version")
			}
		})
	}
	wg.Wait()

	optional := map[string]string{}
	sums := map[string]string{}
	for i, t := range targets {
		exe := "onceenv"
		if t.os == "windows" {
			exe += ".exe"
		}
		files := []file{{exe, bins[i], 0o755}, {"LICENSE", license, 0o644}, {"README.md", readme, 0o644}}
		base := fmt.Sprintf("onceenv_%s_%s_%s", *version, t.os, t.arch)
		if t.os == "windows" {
			base += ".zip"
			write(*out, "github/"+base, zipped(files))
		} else {
			base += ".tar.gz"
			write(*out, "github/"+base, tarball(files))
			write(*out, fmt.Sprintf("github/onceenv-server_%s_%s_%s.tar.gz", *version, t.os, t.arch), tarball([]file{
				{"onceenv-server", servers[i], 0o755}, {"onceenv-server.toml", read("packaging/server/onceenv-server.toml"), 0o644}, {"LICENSE", license, 0o644}}))
		}
		if t.os == "linux" {
			write(*out, fmt.Sprintf("github/onceenv-agent_%s_linux_%s.tar.gz", *version, t.arch), tarball([]file{{"onceenv-agent", agents[i], 0o755}, {"LICENSE", license, 0o644}}))
		}
		sums[t.os+"_"+t.arch] = sum(*out, "github/"+base)

		name := "@onceenv/" + t.npm
		optional[name] = *version
		plat, cpu, _ := strings.Cut(t.npm, "-")
		write(*out, "npm/onceenv-"+t.npm+"-"+*version+".tgz", tarball([]file{
			{"package/package.json", pkg(name, *version, map[string]any{"os": []string{plat}, "cpu": []string{cpu}}), 0o644},
			{"package/bin/" + exe, bins[i], 0o755}, {"package/LICENSE", license, 0o644}}))
		write(*out, "pypi/"+wheelName(*version, t), wheel(*version, t, exe, bins[i], license, readme))
	}
	write(*out, "npm/onceenv-"+*version+".tgz", tarball([]file{
		{"package/package.json", pkg("onceenv", *version, map[string]any{"bin": map[string]string{"onceenv": "onceenv.js"}, "main": "load.js",
			"optionalDependencies": optional, "engines": map[string]string{"node": ">=18"}}), 0o644},
		{"package/onceenv.js", read("packaging/npm/onceenv.js"), 0o755}, {"package/binary.js", read("packaging/npm/binary.js"), 0o644},
		{"package/load.js", read("packaging/npm/load.js"), 0o644}, {"package/LICENSE", license, 0o644}, {"package/README.md", readme, 0o644}}))
	sdks(*out, *version, license)
	write(*out, "github/onceenv.rb", formula(*version, sums))
	write(*out, "github/install.sh", installer(*version, sums))
	for _, c := range []string{"onceenv-hub", "onceenv-agent"} {
		write(*out, "github/"+c+"-"+*version+".tgz", chart(c, *version))
	}

	var list strings.Builder
	for _, d := range []string{"github", "npm", "pypi"} {
		es, err := os.ReadDir(filepath.Join(*out, d))
		check(err)
		for _, e := range es {
			fmt.Fprintf(&list, "%s  %s\n", sum(*out, d+"/"+e.Name()), e.Name())
		}
	}
	write(*out, "github/SHA256SUMS", []byte(list.String()))
	fmt.Print(list.String())
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func read(p string) []byte { b, err := os.ReadFile(p); check(err); return b }

func write(out, name string, b []byte) {
	check(os.WriteFile(filepath.Join(out, filepath.FromSlash(name)), b, 0o644))
}

func sum(out, name string) string {
	return fmt.Sprintf("%x", sha256.Sum256(read(filepath.Join(out, filepath.FromSlash(name)))))
}

func build(t target, version, out, name, variable string) []byte {
	tmp := filepath.Join(out, "build-"+name+"-"+t.os+"-"+t.arch)
	defer os.Remove(tmp)
	c := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w -X "+variable+"="+version, "-o", tmp, "./cmd/"+name)
	c.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+t.os, "GOARCH="+t.arch, "GOFLAGS=-mod=readonly", "GOAMD64=v1", "GOARM64=v8.0")
	if b, err := c.CombinedOutput(); err != nil {
		log.Fatalf("%s/%s: %v\n%s", t.os, t.arch, err, b)
	}
	return read(tmp)
}

func tarball(files []file) []byte {
	var b bytes.Buffer
	g, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
	w := tar.NewWriter(g)
	for _, f := range files {
		check(w.WriteHeader(&tar.Header{Name: f.name, Mode: f.mode, Size: int64(len(f.data)), ModTime: epoch, Format: tar.FormatUSTAR}))
		_, err := w.Write(f.data)
		check(err)
	}
	check(w.Close())
	check(g.Close())
	return b.Bytes()
}

func zipped(files []file) []byte {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, f := range files {
		h := &zip.FileHeader{Name: f.name, Method: zip.Deflate, Modified: epoch}
		h.SetMode(os.FileMode(f.mode))
		e, err := w.CreateHeader(h)
		check(err)
		_, err = e.Write(f.data)
		check(err)
	}
	check(w.Close())
	return b.Bytes()
}

func pkg(name, version string, more map[string]any) []byte {
	m := map[string]any{"name": name, "version": version, "description": summary, "license": "MIT", "homepage": repo,
		"repository": map[string]string{"type": "git", "url": "git+" + repo + ".git"}}
	if name != "onceenv" {
		m["description"] = "The onceenv binary for " + strings.TrimPrefix(name, "@onceenv/") + ". Install onceenv, not this."
	}
	for k, v := range more {
		m[k] = v
	}
	b, err := json.MarshalIndent(m, "", "  ")
	check(err)
	return append(b, '\n')
}

func pyVersion(v string) string {
	return strings.NewReplacer("-alpha.", "a", "-beta.", "b", "-rc.", "rc").Replace(v)
}

func wheelName(version string, t target) string {
	return fmt.Sprintf("onceenv-%s-py3-none-%s.whl", pyVersion(version), t.wheel)
}

// wheel puts the binary where pip installs scripts, so there is no Python in the way.
func wheel(version string, t target, exe string, bin, license, readme []byte) []byte {
	v := pyVersion(version)
	info := "onceenv-" + v + ".dist-info/"
	var tags strings.Builder
	for _, p := range strings.Split(t.wheel, ".") {
		fmt.Fprintf(&tags, "Tag: py3-none-%s\n", p)
	}
	files := []file{
		{"onceenv-" + v + ".data/scripts/" + exe, bin, 0o755},
		{"onceenv.py", read("packaging/pypi/onceenv.py"), 0o644},
		{info + "licenses/LICENSE", license, 0o644},
		{info + "METADATA", []byte("Metadata-Version: 2.4\nName: onceenv\nVersion: " + v + "\nSummary: " + summary + "\nLicense-Expression: MIT\nLicense-File: LICENSE\nProject-URL: Homepage, " + repo +
			"\nRequires-Python: >=3.7\nDescription-Content-Type: text/markdown\n\n" + string(readme)), 0o644},
		{info + "WHEEL", []byte("Wheel-Version: 1.0\nGenerator: onceenv-release\nRoot-Is-Purelib: false\n" + tags.String()), 0o644},
	}
	return recorded(info, files)
}

// recorded adds the list of files with their hashes that every wheel has.
func recorded(info string, files []file) []byte {
	var rec strings.Builder
	for _, f := range files {
		h := sha256.Sum256(f.data)
		fmt.Fprintf(&rec, "%s,sha256=%s,%d\n", f.name, base64.RawURLEncoding.EncodeToString(h[:]), len(f.data))
	}
	fmt.Fprintf(&rec, "%sRECORD,,\n", info)
	return zipped(append(files, file{info + "RECORD", []byte(rec.String()), 0o644}))
}

// sdks writes the packages for programs that follow changes. They need the onceenv
// program, so they ask for the package that contains it.
func sdks(out, version string, license []byte) {
	var p map[string]any
	check(json.Unmarshal(read("sdk/node/package.json"), &p))
	deps := map[string]any{"onceenv": version}
	for k, v := range p["dependencies"].(map[string]any) {
		deps[k] = v
	}
	fs := []file{{"package/package.json", pkg("@onceenv/sdk", version, map[string]any{"description": p["description"], "main": p["main"], "types": p["types"],
		"engines": p["engines"], "dependencies": deps}), 0o644}, {"package/LICENSE", license, 0o644}}
	for _, n := range []string{"index.js", "index.d.ts", "messages.json"} {
		fs = append(fs, file{"package/" + n, read("sdk/node/" + n), 0o644})
	}
	write(out, "npm/onceenv-sdk-"+version+".tgz", tarball(fs))

	v := pyVersion(version)
	info := "onceenv_sdk-" + v + ".dist-info/"
	write(out, "pypi/onceenv_sdk-"+v+"-py3-none-any.whl", recorded(info, []file{
		{"onceenv_sdk/__init__.py", read("sdk/python/onceenv_sdk/__init__.py"), 0o644}, {"onceenv_sdk/_messages.py", read("sdk/python/onceenv_sdk/_messages.py"), 0o644},
		{info + "licenses/LICENSE", license, 0o644},
		{info + "METADATA", []byte("Metadata-Version: 2.4\nName: onceenv-sdk\nVersion: " + v + "\nSummary: Take a program's secrets from a onceenv hub, and follow their changes\nLicense-Expression: MIT\nLicense-File: LICENSE\nProject-URL: Homepage, " + repo +
			"\nRequires-Python: >=3.9\nRequires-Dist: protobuf>=5\nRequires-Dist: onceenv==" + v + "\n"), 0o644},
		{info + "WHEEL", []byte("Wheel-Version: 1.0\nGenerator: onceenv-release\nRoot-Is-Purelib: true\nTag: py3-none-any\n"), 0o644}}))
}

func formula(version string, sums map[string]string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "class Onceenv < Formula\n  desc \"%s\"\n  homepage \"%s\"\n  version \"%s\"\n  license \"MIT\"\n\n", strings.TrimSuffix(summary, "."), repo, version)
	for _, o := range [][2]string{{"macos", "darwin"}, {"linux", "linux"}} {
		fmt.Fprintf(&b, "  on_%s do\n", o[0])
		for _, a := range [][2]string{{"arm", "arm64"}, {"intel", "amd64"}} {
			fmt.Fprintf(&b, "    on_%s do\n      url \"%s/releases/download/v%s/onceenv_%s_%s_%s.tar.gz\"\n      sha256 \"%s\"\n    end\n",
				a[0], repo, version, version, o[1], a[1], sums[o[1]+"_"+a[1]])
		}
		b.WriteString("  end\n\n")
	}
	b.WriteString("  def install\n    bin.install \"onceenv\"\n  end\n\n  test do\n    assert_match version.to_s, shell_output(\"#{bin}/onceenv version\")\n  end\nend\n")
	return []byte(b.String())
}

// installer fills the version and the checksums into install.sh, so the
// script needs no second file that could be swapped apart from it.
func installer(version string, sums map[string]string) []byte {
	var l []string
	for _, t := range targets {
		if t.os != "windows" {
			l = append(l, fmt.Sprintf("%s onceenv_%s_%s_%s.tar.gz", sums[t.os+"_"+t.arch], version, t.os, t.arch))
		}
	}
	s := string(read("install.sh"))
	for _, v := range [][2]string{{"VERSION=''", "VERSION='" + version + "'"}, {"SUMS=''", "SUMS='\n" + strings.Join(l, "\n") + "\n'"}} {
		if strings.Count(s, "\n"+v[0]) != 1 {
			log.Fatalf("install.sh has no single line %s", v[0])
		}
		s = strings.Replace(s, "\n"+v[0], "\n"+v[1], 1)
	}
	return []byte(s)
}

var chartVersion = regexp.MustCompile(`(?m)^(version|appVersion):.*$`)

// chart packs a Helm chart as "helm package" does.
func chart(name, version string) []byte {
	var files []file
	check(filepath.WalkDir(filepath.Join("charts", name), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b := read(p)
		if d.Name() == "Chart.yaml" {
			b = chartVersion.ReplaceAll(b, []byte(`$1: "`+version+`"`))
		}
		n, err := filepath.Rel("charts", p)
		files = append(files, file{filepath.ToSlash(n), b, 0o644})
		return err
	}))
	return tarball(files)
}
