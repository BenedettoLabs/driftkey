package scan

import (
	"context"
	"sync"
)

// Parallel is how many hosts a group scan works on at once.
const Parallel = 2

// Each calls fn for every target, as many at once as slots holds, and waits
// for them. Once ctx ends it starts no more and returns the ones left.
func Each(ctx context.Context, slots chan struct{}, targets []string, fn func(string)) []string {
	var wg sync.WaitGroup
	defer wg.Wait()
	for i, target := range targets {
		if ctx.Err() != nil {
			return targets[i:]
		}
		select {
		case <-ctx.Done():
			return targets[i:]
		case slots <- struct{}{}:
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			fn(target)
		}()
	}
	return nil
}
