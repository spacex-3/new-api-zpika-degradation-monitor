package main

import (
	"slices"
	"strings"
	"time"
)

const publicMonitorCron = "0 8-20/2 * * *"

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
	return local.Hour() >= 8 && local.Hour() <= 20 && local.Hour()%2 == 0 && local.Minute() == 0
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
	return publicMonitorSlot(result.StartedAt)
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
