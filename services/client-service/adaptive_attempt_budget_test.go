package clientservice

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAdaptiveSplitBudget36PCs(t *testing.T) {
	now := time.Unix(500, 0)
	for pc := 0; pc < 36; pc++ {
		var b adaptiveAttemptBudget
		var admitted atomic.Int32
		var wg sync.WaitGroup
		key := adaptiveAttemptKey{host: "one", stage: adaptiveSplit}
		for i := 0; i < 36; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if b.admit(key, now) {
					admitted.Add(1)
				}
			}()
		}
		wg.Wait()
		if admitted.Load() != 1 {
			t.Fatalf("PC %d duplicate admissions %d", pc, admitted.Load())
		}
		for i := 0; i < 36; i++ {
			if b.admit(adaptiveAttemptKey{host: fmt.Sprint(i)}, now) {
				admitted.Add(1)
			}
		}
		if admitted.Load() != 4 || b.admit(key, now.Add(5*time.Second)) || !b.admit(key, now.Add(11*time.Second)) {
			t.Fatalf("PC %d did not enforce or recover its budget", pc)
		}
	}
}
