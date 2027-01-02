package app

import "time"

// Emptying is true while a card is emptied.
func (s *Sitting) Emptying() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.emptying
}

// LateWords is how an emptying ended after the context of [New] had ended, "" when none did. It is read after
// [Sitting.Settle].
func (s *Sitting) LateWords() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lateWords
}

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
