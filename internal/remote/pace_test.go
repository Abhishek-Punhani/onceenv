package remote

import (
	"context"
	"testing"
	"time"
)

// A caller that gives up often, as an agent with a short resync does, must still
// get to ask. The first version of pace failed here.
func TestPaceForgetsWhatWasGivenUp(t *testing.T) {
	c := &pollConn{}
	asked := 0
	for end := time.Now().Add(4 * time.Second); time.Now().Before(end); {
		ctx, stop := context.WithTimeout(t.Context(), 50*time.Millisecond)
		if c.pace(ctx) == nil {
			asked++
		}
		stop()
	}
	if asked < 7 || asked > 10 { // 5 at once, and then one a second
		t.Errorf("asked %d times in 4 seconds", asked)
	}
}
