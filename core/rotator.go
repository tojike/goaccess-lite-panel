package core

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"galp/config"
)

var ErrAlreadyRunning = errors.New("a rotation task is already running")

// NotifyFunc dispatches summary notifications for a completed site report.
type NotifyFunc func(ctx context.Context, cfg config.Config, sum Summary) []error

// RunOptions controls a single execution of the rotation pipeline.
type RunOptions struct {
	SiteFilter string    // optional: only process this site name
	SendNotify bool      // whether to send email/webhook notifications
	TargetDate time.Time // date label for report & archive; defaults to now
	Scheduled  bool      // if true and running during 00:00..00:59, labels yesterday's date
}

// RunState exposes live or latest task execution logs to the Web UI.
type RunState struct {
	Running  bool      `json:"running"`
	LastRun  time.Time `json:"last_run,omitempty"`
	LastErr  string    `json:"last_err,omitempty"`
	Logs     []string  `json:"logs"`
}

// Runner orchestrates atomic log rotation, GoAccess analysis, gzip archiving, cleanup, and notifications.
type Runner struct {
	store    *config.Store
	notifyFn NotifyFunc
	running  atomic.Bool

	mu      sync.RWMutex
	lastRun time.Time
	lastErr string
	logs    []string
}

func NewRunner(store *config.Store, notifyFn NotifyFunc) *Runner {
	return &Runner{
		store:    store,
		notifyFn: notifyFn,
	}
}

func (r *Runner) IsRunning() bool {
	return r.running.Load()
}

func (r *Runner) State() RunState {
	r.mu.RLock()
	defer r.mu.RUnlock()
	logsCopy := make([]string, len(r.logs))
	copy(logsCopy, r.logs)
	return RunState{
		Running: r.running.Load(),
		LastRun: r.lastRun,
		LastErr: r.lastErr,
		Logs:    logsCopy,
	}
}

func (r *Runner) resetLogs() {
	r.mu.Lock()
	r.logs = r.logs[:0]
	r.lastErr = ""
	r.mu.Unlock()
}

func (r *Runner) appendLog(external func(string), format string, args ...any) {
	line := fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
	r.mu.Lock()
	// Cap in-memory log buffer at 500 lines
	if len(r.logs) >= 500 {
		r.logs = r.logs[len(r.logs)-499:]
	}
	r.logs = append(r.logs, line)
	r.mu.Unlock()
	if external != nil {
		external(line)
	}
}

// Run executes the full rotation + analysis + archive + cleanup workflow.
func (r *Runner) Run(ctx context.Context, opts RunOptions, logCb func(string)) ([]Summary, error) {
	if !r.running.CompareAndSwap(false, true) {
		return nil, ErrAlreadyRunning
	}
	defer r.running.Store(false)

	r.resetLogs()
	startAll := time.Now()
	cfg := r.store.Get()

	targetDate := opts.TargetDate
	if targetDate.IsZero() {
		targetDate = time.Now()
		// Midnight scheduled jobs (00:00–00:59) normally rotate yesterday's traffic.
		if opts.Scheduled && targetDate.Hour() == 0 {
			targetDate = targetDate.AddDate(0, 0, -1)
		}
	}
	dateStr := targetDate.Format("2006-01-02")
	ymStr := targetDate.Format("2006-01")

	r.appendLog(logCb, "开始执行日志切割与分析任务 (归属日期: %s)", dateStr)

	type stagedSite struct {
		site       config.SiteConfig
		stagedPath string
	}

	var staged []stagedSite
	var runErrs []string

	// Phase 1: Atomic same-directory rename for every enabled target site.
	ts := time.Now().Format("20060102150405")
	for _, site := range cfg.Tasks.Sites {
		if !site.Enabled {
			continue
		}
		if opts.SiteFilter != "" && site.Name != opts.SiteFilter {
			continue
		}
		fi, err := os.Stat(site.LogPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				r.appendLog(logCb, "[%s] 跳过: 日志文件不存在 (%s)", site.Name, site.LogPath)
				continue
			}
			msg := fmt.Sprintf("[%s] 检查日志失败: %v", site.Name, err)
			r.appendLog(logCb, "%s", msg)
			runErrs = append(runErrs, msg)
			continue
		}
		if fi.Size() == 0 {
			r.appendLog(logCb, "[%s] 跳过: 日志文件为空 (%s)", site.Name, site.LogPath)
			continue
		}

		stagedPath := fmt.Sprintf("%s.galp-rot-%s", site.LogPath, ts)
		if err := os.Rename(site.LogPath, stagedPath); err != nil {
			msg := fmt.Sprintf("[%s] 原子重命名失败: %v", site.Name, err)
			r.appendLog(logCb, "%s", msg)
			runErrs = append(runErrs, msg)
			continue
		}
		r.appendLog(logCb, "[%s] 已暂存切割日志 (%s, %s)", site.Name, filepath.Base(stagedPath), FormatBytes(fi.Size()))
		staged = append(staged, stagedSite{site: site, stagedPath: stagedPath})
	}

	// Phase 2: Signal Nginx once so workers reopen fresh log files immediately.
	if len(staged) > 0 {
		if err := reopenNginxLogs(ctx, cfg.Tasks); err != nil {
			r.appendLog(logCb, "警告: 通知 Nginx 重载日志句柄失败 (%v)，将继续分析已切割文件", err)
		} else {
			r.appendLog(logCb, "已通知 Nginx 重新打开日志文件，等待写入缓冲落盘...")
			select {
			case <-time.After(1 * time.Second):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	} else {
		r.appendLog(logCb, "本次没有需要切割的非空日志文件")
	}

	// Phase 3: Analyze with GoAccess, stream-compress to .log.gz, and notify.
	var summaries []Summary
	for _, item := range staged {
		siteStart := time.Now()
		reportRel := filepath.ToSlash(filepath.Join(item.site.Name, ymStr, dateStr+".html"))
		reportPath := filepath.Join(cfg.Tasks.ReportDir, item.site.Name, ymStr, dateStr+".html")
		archivePath := uniqueArchivePath(filepath.Join(cfg.Tasks.ArchiveDir, item.site.Name, ymStr), dateStr)

		r.appendLog(logCb, "[%s] 正在调用 GoAccess 生成报告...", item.site.Name)
		gaCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
		err := GenerateReport(gaCtx, cfg.GoAccess, item.site.LogFormat, item.stagedPath, reportPath)
		cancel()
		if err != nil {
			msg := fmt.Sprintf("[%s] GoAccess 生成失败: %v", item.site.Name, err)
			r.appendLog(logCb, "%s", msg)
			runErrs = append(runErrs, msg)
			// Still compress & archive the rotated log so zero data is lost!
		} else {
			r.appendLog(logCb, "[%s] 报告生成成功: %s", item.site.Name, reportRel)
		}

		r.appendLog(logCb, "[%s] 正在 Gzip 压缩归档并统计指标...", item.site.Name)
		sum, compErr := CompressAndAnalyze(item.stagedPath, archivePath)
		if compErr != nil {
			msg := fmt.Sprintf("[%s] 压缩归档失败 (保留原始切割文件 %s): %v", item.site.Name, item.stagedPath, compErr)
			r.appendLog(logCb, "%s", msg)
			runErrs = append(runErrs, msg)
			continue
		}
		if rmErr := os.Remove(item.stagedPath); rmErr != nil {
			r.appendLog(logCb, "[%s] 警告: 清理临时切割文件失败: %v", item.site.Name, rmErr)
		}

		sum.Site = item.site.Name
		sum.Date = dateStr
		sum.Duration = time.Since(siteStart)
		if err == nil {
			sum.ReportPath = reportPath
			sum.ReportRel = reportRel
		}
		summaries = append(summaries, sum)
		r.appendLog(logCb, "[%s] 完成: PV=%d UV=%d 4xx=%d 5xx=%d 流量=%s 耗时=%s",
			sum.Site, sum.TotalPV, sum.UniqueUV, sum.Status4xx, sum.Status5xx, FormatBytes(sum.Bandwidth), sum.Duration.Round(time.Millisecond))

		if opts.SendNotify && r.notifyFn != nil {
			nCtx, nCancel := context.WithTimeout(ctx, 45*time.Second)
			nErrs := r.notifyFn(nCtx, cfg, sum)
			nCancel()
			for _, ne := range nErrs {
				msg := fmt.Sprintf("[%s] 通知发送失败: %v", sum.Site, ne)
				r.appendLog(logCb, "%s", msg)
				runErrs = append(runErrs, msg)
			}
		}
	}

	// Phase 4: Retention cleanup for expired reports and archives.
	removedReports, removedArchives := CleanExpired(cfg.Tasks.ReportDir, cfg.Tasks.ArchiveDir, cfg.Tasks.RetentionDays)
	if removedReports > 0 || removedArchives > 0 {
		r.appendLog(logCb, "过期清理完成 (保留 %d 天): 删除报告 %d 份, 归档日志 %d 份",
			cfg.Tasks.RetentionDays, removedReports, removedArchives)
	}

	r.appendLog(logCb, "任务全部结束，总耗时 %s", time.Since(startAll).Round(time.Millisecond))

	var finalErr error
	if len(runErrs) > 0 {
		finalErr = errors.New(strings.Join(runErrs, "; "))
	}

	r.mu.Lock()
	r.lastRun = time.Now()
	if finalErr != nil {
		r.lastErr = finalErr.Error()
	}
	r.mu.Unlock()

	return summaries, finalErr
}

func uniqueArchivePath(dir, dateStr string) string {
	base := filepath.Join(dir, fmt.Sprintf("access_%s.log.gz", dateStr))
	if _, err := os.Stat(base); errors.Is(err, os.ErrNotExist) {
		return base
	}
	return filepath.Join(dir, fmt.Sprintf("access_%s_%s.log.gz", dateStr, time.Now().Format("150405")))
}

func reopenNginxLogs(ctx context.Context, tasks config.TasksConfig) error {
	if cmdStr := strings.TrimSpace(tasks.ReloadCmd); cmdStr != "" {
		cmd := exec.CommandContext(ctx, "sh", "-c", cmdStr)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("reload_cmd failed (%w): %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	pidPath := strings.TrimSpace(tasks.NginxPID)
	if pidPath == "" {
		return errors.New("tasks.nginx_pid is empty")
	}
	raw, err := os.ReadFile(pidPath)
	if err != nil {
		return fmt.Errorf("read pid %s: %w", pidPath, err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		return fmt.Errorf("invalid pid in %s: %q", pidPath, strings.TrimSpace(string(raw)))
	}
	return sendUSR1(pid)
}

// CleanExpired deletes reports (.html) and archives (.log.gz) older than retentionDays,
// and prunes empty subdirectories.
func CleanExpired(reportDir, archiveDir string, retentionDays int) (reportsDeleted, archivesDeleted int) {
	if retentionDays <= 0 {
		return 0, 0
	}
	cutoff := time.Now().AddDate(0, 0, -retentionDays)
	reportsDeleted = cleanDir(reportDir, ".html", cutoff)
	archivesDeleted = cleanDir(archiveDir, ".log.gz", cutoff)
	return reportsDeleted, archivesDeleted
}

func cleanDir(root, suffix string, cutoff time.Time) int {
	if _, err := os.Stat(root); err != nil {
		return 0
	}
	deleted := 0
	var dirs []string
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != root {
				dirs = append(dirs, path)
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), suffix) {
			return nil
		}
		fileTime, ok := parseDateFromFilename(d.Name())
		if !ok {
			if fi, statErr := d.Info(); statErr == nil {
				fileTime = fi.ModTime()
			} else {
				return nil
			}
		}
		if fileTime.Before(cutoff) {
			if os.Remove(path) == nil {
				deleted++
			}
		}
		return nil
	})
	// Prune empty directories bottom-up.
	for i := len(dirs) - 1; i >= 0; i-- {
		entries, err := os.ReadDir(dirs[i])
		if err == nil && len(entries) == 0 {
			_ = os.Remove(dirs[i])
		}
	}
	return deleted
}

func parseDateFromFilename(name string) (time.Time, bool) {
	// Matches YYYY-MM-DD inside "2026-12-21.html" or "access_2026-12-21.log.gz"
	clean := strings.TrimPrefix(name, "access_")
	if len(clean) >= 10 {
		if t, err := time.ParseInLocation("2006-01-02", clean[:10], time.Local); err == nil {
			return t.Add(24 * time.Hour), true
		}
	}
	return time.Time{}, false
}
