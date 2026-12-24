package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/fsx"
)

// When each checkout was last used, for the order of the list in the app. The
// file is not encrypted, so it holds a hash and not the name of a folder. It is
// only a convenience: errors are ignored, and of two writers the last one wins.

func recentFile(home string) string { return filepath.Join(home, "recent.json") }

func recentKey(dir string) string {
	h := sha256.Sum256([]byte(dir))
	return hex.EncodeToString(h[:12])
}

func recent(home string) map[string]time.Time {
	m := map[string]time.Time{}
	if b, err := os.ReadFile(recentFile(home)); err == nil {
		json.Unmarshal(b, &m)
	}
	if m == nil { // the file says null
		m = map[string]time.Time{}
	}
	return m
}

// Touch notes that a checkout is in use now.
func (a *App) Touch(dir string) {
	m, k := recent(a.Home), recentKey(dir)
	if time.Since(m[k]).Abs() < time.Minute {
		return
	}
	m[k] = time.Now().UTC().Truncate(time.Second)
	for x, t := range m {
		if time.Since(t) > 365*24*time.Hour {
			delete(m, x)
		}
	}
	if b, err := json.Marshal(m); err == nil {
		fsx.WriteAtomic(recentFile(a.Home), b, 0o600)
	}
}

// LastUsed returns when each of the checkouts was last used, or zero.
func (a *App) LastUsed(dirs []string) map[string]time.Time {
	m, out := recent(a.Home), map[string]time.Time{}
	for _, d := range dirs {
		out[d] = m[recentKey(d)]
	}
	return out
}
