package app

import "time"

// Settle returns when no goal is led. The program calls it after it ended the context of [New], before it ends itself: a goal
// writes the bundle until then.
func (s *Sitting) Settle() {
	for {
		s.mu.Lock()
		led := s.lead != nil
		s.mu.Unlock()
		if !led {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}
