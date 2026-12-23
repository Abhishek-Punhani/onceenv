package broker

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html"
	"io"
	"net/url"
	"strings"
)

// Redacted replaces any part of a response that shows the key.
const Redacted = "[onceenv:redacted]"

// minSecret is the shortest value the broker will handle. Anything shorter
// cannot be told apart from ordinary text in a response.
const minSecret = 8

// gram is the length of a run that counts as a leak. Matching runs, and not only
// the full value, also catches a truncated echo.
const gram = 12

// scrubber finds a secret in a stream, as it is or in a common encoding.
type scrubber struct {
	grams    map[string]struct{}
	prefixes map[string]struct{} // every proper prefix of a gram
	n        int
}

func newScrubber(secrets ...string) *scrubber {
	s := &scrubber{grams: map[string]struct{}{}, prefixes: map[string]struct{}{}, n: gram}
	var forms []string
	for _, v := range secrets {
		forms = append(forms, encodings(v)...)
	}
	for _, f := range forms {
		s.n = min(s.n, len(f))
	}
	for _, f := range forms {
		for i := 0; i+s.n <= len(f); i++ {
			g := f[i : i+s.n]
			s.grams[g] = struct{}{}
			for j := 1; j < s.n; j++ {
				s.prefixes[g[:j]] = struct{}{}
			}
		}
	}
	return s
}

func encodings(v string) []string {
	hx := hex.EncodeToString([]byte(v))
	js, _ := json.Marshal(v)
	j := strings.Trim(string(js), `"`)
	out := []string{v, url.QueryEscape(v), url.PathEscape(v), hx, strings.ToUpper(hx), j,
		strings.ReplaceAll(v, "/", `\/`), html.EscapeString(v), strings.ToUpper(v), strings.ToLower(v)}
	// A value inside a longer base64 string can start at any of three offsets.
	// Drop the characters at either end that depend on the bytes around it.
	for off := 0; off < 3; off++ {
		padded := append(make([]byte, off), v...)
		for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			e := enc.EncodeToString(padded)
			start := []int{0, 2, 3}[off]
			end := len(padded) / 3 * 4
			if end > start {
				out = append(out, e[start:end])
			}
		}
	}
	var keep []string
	for _, f := range out {
		if len(f) >= minSecret {
			keep = append(keep, f)
		}
	}
	return keep
}

func (s *scrubber) hit(b string) bool { _, ok := s.grams[b]; return ok }

// text scrubs a complete string.
func (s *scrubber) text(in string) (string, int) {
	var sb strings.Builder
	w := s.writer(&sb)
	io.WriteString(w, in)
	w.Close()
	return sb.String(), w.hits
}

type scrubWriter struct {
	s    *scrubber
	w    io.Writer
	buf  []byte
	mark int // bytes at the start of buf that belong to a match already found
	hits int
	cont bool // the last byte written out was part of a match
}

func (s *scrubber) writer(w io.Writer) *scrubWriter { return &scrubWriter{s: s, w: w} }

// Write forwards everything that can no longer be part of a match. It holds back
// only a tail that could be the start of one, so a value split across two writes
// is still found and an event stream is not delayed.
func (w *scrubWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	return len(p), w.flush(false)
}

// Close writes what is held back.
func (w *scrubWriter) Close() error { return w.flush(true) }

// held returns how many bytes at the end of buf could begin a match.
func (w *scrubWriter) held() int {
	for k := min(w.s.n-1, len(w.buf)); k > 0; k-- {
		if _, ok := w.s.prefixes[string(w.buf[len(w.buf)-k:])]; ok {
			return k
		}
	}
	return 0
}

func (w *scrubWriter) flush(final bool) error {
	n := w.s.n
	limit := len(w.buf)
	if !final {
		limit -= w.held()
	}
	var out []byte
	for i := range limit {
		if i+n <= len(w.buf) && w.s.hit(string(w.buf[i:i+n])) {
			w.mark = i + n
		}
		if i >= w.mark {
			w.cont = false
			out = append(out, w.buf[i])
			continue
		}
		if !w.cont {
			out = append(out, Redacted...)
			w.hits++
			w.cont = true
		}
	}
	w.buf = append(w.buf[:0], w.buf[limit:]...)
	w.mark = max(0, w.mark-limit)
	if len(out) == 0 {
		return nil
	}
	_, err := w.w.Write(out)
	return err
}
