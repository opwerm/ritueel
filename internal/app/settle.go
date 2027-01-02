package app

import "time"

// Settle returns when no goal is led and nothing asks a server. The program calls it after it ended the context of [New], before
// it ends itself: a goal writes the bundle until then.
func (s *Sitting) Settle() {
	for {
		s.mu.Lock()
		led := s.lead != nil
		s.mu.Unlock()
		if !led {
			s.goals.Wait() // a goal that is gone can still read the disk
			s.work.Wait()
			s.dayPINMemory.Wipe()
			s.rootPINMemory.Wipe()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}
