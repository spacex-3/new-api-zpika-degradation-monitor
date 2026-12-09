package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Public Pelican checks use the same daytime cadence for every public group:
// every two hours on weekdays and every four hours on weekends.
const publicMonitorCron = defaultDetectionCron

func separatePublicSchedule(targetName string) bool {
	return targetName == "codex-满血不降智" || targetName == "codex-不降智"
}

// Cron slots use Beijing time. Only scheduler-triggered runs in this slot
// receive public_ IDs; manual runs and remediation rechecks stay internal_.
func publicMonitorSlot(started time.Time) bool {
	if started.IsZero() {
		return false
	}
	local := started.In(time.FixedZone("Asia/Shanghai", 8*3600))
	if local.Hour() < 8 || local.Hour() > 20 || local.Minute() != 0 {
		return false
	}
	if local.Weekday() == time.Saturday || local.Weekday() == time.Sunday {
		return local.Hour()%4 == 0
	}
	return local.Hour()%2 == 0
}

// Existing result IDs and stored JSON remain readable by older images. New ID
// prefixes preserve publication intent across retries/restarts without a schema
// change. Legacy records are classified by their actual start time, not quality.
func (s *Store) resultPublishedLocked(result Result) bool {
	if !separatePublicSchedule(result.TargetName) {
		return true
	}
	if strings.HasPrefix(result.ID, "internal_") {
		return false
	}
	if strings.HasPrefix(result.ID, "public_") {
		return true
	}
	for _, event := range s.state.Remediations {
		if event.RecheckID == result.ID {
			return false
		}
	}
	local := result.StartedAt.In(time.FixedZone("Asia/Shanghai", 8*3600))
	return !result.StartedAt.IsZero() && local.Hour() >= 8 && local.Hour() <= 20 && local.Hour()%2 == 0 && local.Minute() == 0
}

func (s *Store) historyPublishedLocked(entry HistoryEntry) bool {
	for _, result := range s.state.Results {
		if result.ID == entry.ID {
			return s.resultPublishedLocked(result)
		}
	}
	started := entry.FinishedAt.Add(-time.Duration(entry.DurationMS) * time.Millisecond)
	return s.resultPublishedLocked(Result{ID: entry.ID, TargetName: entry.TargetName, StartedAt: started})
}

// Upgrade legacy history once, removing off-schedule checks and filling any
// missing public entries from retained results. New internal checks never evict
// the public timeline. Existing arrays and version stay unchanged.
func (s *Store) normalizePublicHistory() bool {
	history := make([]HistoryEntry, 0, len(s.state.History))
	ids := make(map[string]bool)
	for _, entry := range s.state.History {
		if s.historyPublishedLocked(entry) && !ids[entry.ID] {
			history = append(history, entry)
			ids[entry.ID] = true
		}
	}
	for _, result := range s.state.Results {
		if s.resultPublishedLocked(result) && !ids[result.ID] {
			history = append(history, historyEntry(result))
			ids[result.ID] = true
		}
	}
	slices.SortStableFunc(history, func(a, b HistoryEntry) int { return a.FinishedAt.Compare(b.FinishedAt) })
	if len(history) > maxHistoryEntries {
		history = history[len(history)-maxHistoryEntries:]
	}
	if slices.Equal(history, s.state.History) {
		return false
	}
	s.state.History = history
	return true
}

// One-time configuration change; old results and artifacts remain untouched.
// Subsequent administrator schedule edits survive restarts.
func (s *Store) applyPublicCadence() error {
	marker := filepath.Join(s.dataDir, "public-cadence-weekday-weekend-v2")
	if _, err := os.Stat(marker); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := slices.Clone(s.state.Targets)
	for i := range s.state.Targets {
		target := &s.state.Targets[i]
		target.CronExpression = defaultDetectionCron
		target.IntervalMinutes = 120
		target.NextRunAt, _ = nextCronRun(defaultDetectionCron, time.Now().UTC())
	}
	if err := s.persistLocked(); err != nil {
		s.state.Targets = previous
		return err
	}
	return os.WriteFile(marker, []byte("applied\n"), 0600)
}
