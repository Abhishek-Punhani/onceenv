package broker

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

// Event is one line of the broker's log. It never holds headers, bodies, query
// strings or values.
type Event struct {
	Time     time.Time `json:"time"`
	Project  string    `json:"project"`
	Member   string    `json:"member"`
	MemberID string    `json:"member_id"`
	Key      string    `json:"key"`
	Method   string    `json:"method,omitempty"`
	Host     string    `json:"host,omitempty"`
	Path     string    `json:"path,omitempty"`
	Status   int       `json:"status,omitempty"`
	Bytes    int64     `json:"bytes,omitempty"`
	Redacted int       `json:"redacted,omitempty"` // times the upstream tried to send the key back
	Denied   string    `json:"denied,omitempty"`
}

// Audit writes events as JSON lines.
type Audit struct {
	mu sync.Mutex
	w  io.Writer
}

// NewAudit logs to w.
func NewAudit(w io.Writer) *Audit { return &Audit{w: w} }

func (a *Audit) add(e Event) {
	e.Time = time.Now().UTC()
	b, _ := json.Marshal(e)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.w.Write(append(b, '\n'))
}
