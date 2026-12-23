package core

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/robfig/cron/v3"

	"galp/config"
)

// Scheduler manages the built-in cron task and hot-reloads whenever config changes.
type Scheduler struct {
	mu      sync.Mutex
	store   *config.Store
	runner  *Runner
	c       *cron.Cron
	entryID cron.EntryID
	spec    string
}

func NewScheduler(store *config.Store, runner *Runner) *Scheduler {
	return &Scheduler{
		store:  store,
		runner: runner,
	}
}

// ParseCron validates both 6-field (with seconds, e.g. "0 1 0 * * *") and standard 5-field ("1 0 * * *") expressions.
func ParseCron(spec string) (cron.Schedule, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, fmt.Errorf("cron expression is empty")
	}
	fields := strings.Fields(spec)
	var parser cron.Parser
	if len(fields) == 6 {
		parser = cron.NewParser(cron.Second | cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow | cron.Descriptor)
	} else {
		parser = cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow | cron.Descriptor)
	}
	return parser.Parse(spec)
}

func (s *Scheduler) Start() error {
	if err := s.Reload(s.store.Get()); err != nil {
		return err
	}
	s.store.OnReload(func(cfg config.Config) {
		if err := s.Reload(cfg); err != nil {
			log.Printf("[scheduler] reload failed: %v", err)
		}
	})
	return nil
}

func (s *Scheduler) Reload(cfg config.Config) error {
	sched, err := ParseCron(cfg.Tasks.Cron)
	if err != nil {
		return fmt.Errorf("invalid cron %q: %w", cfg.Tasks.Cron, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.c == nil {
		s.c = cron.New(cron.WithLocation(time.Local))
		s.c.Start()
	}
	if s.entryID != 0 {
		s.c.Remove(s.entryID)
	}
	s.spec = cfg.Tasks.Cron
	s.entryID = s.c.Schedule(sched, cron.FuncJob(func() {
		log.Printf("[scheduler] triggered scheduled rotation (%s)", s.spec)
		_, err := s.runner.Run(context.Background(), RunOptions{
			SendNotify: true,
			Scheduled:  true,
		}, func(line string) {
			log.Println(line)
		})
		if err != nil {
			log.Printf("[scheduler] finished with errors: %v", err)
		}
	}))
	return nil
}

func (s *Scheduler) NextRun() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.c == nil || s.entryID == 0 {
		return time.Time{}
	}
	return s.c.Entry(s.entryID).Next
}

func (s *Scheduler) Stop() {
	s.mu.Lock()
	c := s.c
	s.c = nil
	s.entryID = 0
	s.mu.Unlock()
	if c != nil {
		ctx := c.Stop()
		<-ctx.Done()
	}
}
