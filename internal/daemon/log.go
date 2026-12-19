package daemon

import (
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// Logger writes events always and details with Verbose. Under systemd
// (JOURNAL_STREAM set) it leaves timestamps to the journal.
type Logger struct {
	Verbose bool
	Out     io.Writer
	mu      sync.Mutex
	noTime  bool
}

func NewLogger(verbose bool, out io.Writer) *Logger {
	return &Logger{Verbose: verbose, Out: out, noTime: os.Getenv("JOURNAL_STREAM") != ""}
}

func (l *Logger) write(msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.noTime {
		fmt.Fprintln(l.Out, msg)
		return
	}
	fmt.Fprintf(l.Out, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"), msg)
}

// Infof logs an event.
func (l *Logger) Infof(format string, args ...any) { l.write(fmt.Sprintf(format, args...)) }

// Debugf logs a detail, only with -v.
func (l *Logger) Debugf(format string, args ...any) {
	if l.Verbose {
		l.write(fmt.Sprintf(format, args...))
	}
}
