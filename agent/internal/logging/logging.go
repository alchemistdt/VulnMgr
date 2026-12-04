// Package logging writes a small size-rotated log file, optionally echoed to the console.
package logging

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const maxSize = 5 << 20 // 5 MiB, one backup kept

type Logger struct {
	mu      sync.Mutex
	path    string
	f       *os.File
	size    int64
	console io.Writer
}

// New opens dir/agent.log. If dir is empty, logs go to the console only.
func New(dir string, console bool) *Logger {
	l := &Logger{}
	if console {
		l.console = os.Stdout
	}
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err == nil {
			l.path = filepath.Join(dir, "agent.log")
			l.open()
		}
	}
	return l
}

func (l *Logger) open() {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	l.f = f
	if st, err := f.Stat(); err == nil {
		l.size = st.Size()
	}
}

func (l *Logger) Printf(format string, args ...interface{}) {
	line := time.Now().UTC().Format("2006-01-02T15:04:05Z") + " " + fmt.Sprintf(format, args...) + "\n"
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.console != nil {
		io.WriteString(l.console, line)
	}
	if l.f == nil {
		return
	}
	if l.size+int64(len(line)) > maxSize {
		l.f.Close()
		os.Remove(l.path + ".1")
		os.Rename(l.path, l.path+".1")
		l.size = 0
		l.open()
		if l.f == nil {
			return
		}
	}
	n, _ := l.f.WriteString(line)
	l.size += int64(n)
}

func (l *Logger) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		l.f.Close()
		l.f = nil
	}
}
