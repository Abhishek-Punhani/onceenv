package vault

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/zalando/go-keyring"
)

func init() {
	keyring.MockInit() // never touch the real keychain here
	SetScryptWorkFactorForTesting(10)
}

func pass(s string) Passphrase { return func(string) (string, error) { return s, nil } }

func set(k, v string) func(*Data) error {
	return func(d *Data) error { d.Globals[k] = &Secret{Value: v}; return nil }
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func each(t *testing.T, fn func(t *testing.T, dir string, open func() (*Store, error))) {
	for _, mode := range []string{ModeKeychain, ModePassphrase} {
		t.Run(mode, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "h")
			s, err := Create(dir, mode, "correct horse", nil)
			must(t, err)
			must(t, s.Update(set("A", "value-one")))
			fn(t, dir, func() (*Store, error) { return Open(dir, pass("correct horse")) })
		})
	}
}

func TestRoundTripAndPermissions(t *testing.T) {
	each(t, func(t *testing.T, dir string, open func() (*Store, error)) {
		s, err := open()
		must(t, err)
		if s.Data().Globals["A"].Value != "value-one" {
			t.Error("lost the value")
		}
		filepath.WalkDir(dir, func(p string, d os.DirEntry, _ error) error {
			fi, _ := d.Info()
			if fi.Mode().Perm()&0o077 != 0 {
				t.Errorf("%s is %v", p, fi.Mode())
			}
			if !d.IsDir() {
				b, _ := os.ReadFile(p)
				if strings.Contains(string(b), "value-one") {
					t.Errorf("plain text in %s", p)
				}
			}
			return nil
		})
	})
}

func TestTamperedVault(t *testing.T) {
	each(t, func(t *testing.T, dir string, open func() (*Store, error)) {
		good, err := os.ReadFile(Path(dir))
		must(t, err)
		parts := strings.SplitN(string(good), "\n", 3)
		for name, bad := range map[string]string{
			"body":         parts[0] + "\n" + parts[1] + "\n" + strings.Replace(parts[2], parts[2][50:54], "AAAA", 1),
			"sequence":     strings.Replace(string(good), `"seq":2`, `"seq":9`, 1),
			"truncated":    string(good[:len(good)-20]),
			"empty":        "",
			"header space": parts[0] + "\n " + parts[1] + "\n" + parts[2],
		} {
			must(t, os.WriteFile(Path(dir), []byte(bad), 0o600))
			if _, err := open(); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
	})
}

func TestRollback(t *testing.T) {
	each(t, func(t *testing.T, dir string, open func() (*Store, error)) {
		old, err := os.ReadFile(Path(dir))
		must(t, err)
		s, err := open()
		must(t, err)
		must(t, s.Update(set("A", "value-two")))
		must(t, os.WriteFile(Path(dir), old, 0o600))
		if _, err := open(); !errors.Is(err, ErrRollback) {
			t.Fatalf("got %v", err)
		}
		_, err = AcceptRollback(dir, pass("correct horse"))
		must(t, err)
		s, err = open()
		must(t, err)
		if s.Data().Globals["A"].Value != "value-one" {
			t.Error("not the old value")
		}
	})
}

// A crash can stop the writer between replacing the file and raising the counter.
func TestCrashBetweenFileAndCounter(t *testing.T) {
	each(t, func(t *testing.T, dir string, open func() (*Store, error)) {
		s, err := open()
		must(t, err)
		if s.Mode() == ModeKeychain {
			must(t, seqPut(s.hdr.VaultID, s.hdr.Seq-1))
		} else {
			must(t, os.WriteFile(filepath.Join(dir, "seq"), []byte("1"), 0o600))
		}
		s, err = open()
		must(t, err)
		must(t, s.Update(set("B", "x")))
	})
}

func TestFailedUpdateChangesNothing(t *testing.T) {
	each(t, func(t *testing.T, dir string, open func() (*Store, error)) {
		s, _ := open()
		before, _ := os.ReadFile(Path(dir))
		err := s.Update(func(d *Data) error { d.Globals["A"].Value = "half done"; return errors.New("no") })
		after, _ := os.ReadFile(Path(dir))
		if err == nil || string(before) != string(after) || s.Data().Globals["A"].Value != "value-one" {
			t.Error("a failed update left a trace")
		}
	})
}

func TestConcurrentWriters(t *testing.T) {
	each(t, func(t *testing.T, _ string, open func() (*Store, error)) {
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Go(func() {
				s, err := open()
				if err == nil {
					err = s.Update(set(string(rune('a'+i)), "x"))
				}
				if err != nil && !errors.Is(err, ErrRollback) {
					t.Error(err)
				} else if err != nil {
					t.Errorf("false rollback alarm for writer %d", i)
				}
			})
		}
		wg.Wait()
		s, err := open()
		must(t, err)
		if n := len(s.Data().Globals); n != 9 {
			t.Errorf("%d values, want 9: a write was lost", n)
		}
	})
}

func TestPassphraseAndRekey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "h")
	s, err := Create(dir, ModePassphrase, "correct horse", nil)
	must(t, err)
	if _, err := Open(dir, pass("wrong horse")); err == nil {
		t.Error("wrong passphrase accepted")
	}
	if _, err := Open(dir, nil); !errors.Is(err, ErrLocked) {
		t.Error(err)
	}
	must(t, s.Rekey(ModeKeychain, ""))
	if _, err := Open(dir, nil); err != nil {
		t.Error(err)
	}
	must(t, s.Rekey(ModePassphrase, "another one"))
	if _, err := Open(dir, pass("another one")); err != nil {
		t.Error(err)
	}
	if _, err := Open(dir, pass("correct horse")); err == nil {
		t.Error("the old passphrase still works")
	}
}

func TestNoKeychain(t *testing.T) {
	keyring.MockInitWithError(errors.New("no keychain here"))
	defer keyring.MockInit()
	if _, err := Create(filepath.Join(t.TempDir(), "h"), ModeKeychain, "", nil); err == nil || !strings.Contains(err.Error(), "not usable") {
		t.Error(err)
	}
}

func FuzzReadHeader(f *testing.F) {
	f.Add(magic + "\n{}\nAAAA")
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, s string) {
		os.WriteFile(Path(dir), []byte(s), 0o600)
		if _, err := Open(dir, pass("whatever1")); err == nil {
			t.Error("opened garbage")
		}
	})
}
