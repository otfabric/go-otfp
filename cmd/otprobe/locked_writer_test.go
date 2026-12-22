// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"testing"
)

// The engine may call the Logger and OnProbe of --debug at the same time:
// their lines reach stderr whole.
func TestLockedWriterKeepsLinesWhole(t *testing.T) {
	var buf bytes.Buffer
	w := &lockedWriter{w: &buf}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 100 {
				_, _ = fmt.Fprintln(w, "one line")
			}
		})
	}
	wg.Wait()
	if got := strings.Count(buf.String(), "one line\n"); got != 400 {
		t.Errorf("%d whole lines, want 400", got)
	}
}
