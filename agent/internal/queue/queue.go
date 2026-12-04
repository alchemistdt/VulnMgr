// Package queue keeps inventory reports that could not be uploaded (laptop offline,
// server down) and replays them later. Only the newest few are kept: an old inventory
// is superseded by a newer one anyway.
package queue

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const maxItems = 3

type Queue struct{ dir string }

func New(dir string) *Queue { return &Queue{dir: dir} }

func (q *Queue) Push(gz []byte) error {
	if err := os.MkdirAll(q.dir, 0o700); err != nil {
		return err
	}
	name := filepath.Join(q.dir, fmt.Sprintf("%d.json.gz", time.Now().UnixNano()))
	if err := os.WriteFile(name, gz, 0o600); err != nil {
		return err
	}
	q.trim()
	return nil
}

// Items returns queued file paths, oldest first.
func (q *Queue) Items() []string {
	entries, err := os.ReadDir(q.dir)
	if err != nil {
		return nil
	}
	out := []string{}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json.gz") {
			out = append(out, filepath.Join(q.dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out
}

func (q *Queue) Len() int { return len(q.Items()) }

func (q *Queue) trim() {
	items := q.Items()
	for len(items) > maxItems {
		os.Remove(items[0])
		items = items[1:]
	}
}
