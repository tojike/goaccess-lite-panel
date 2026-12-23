package core

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"galp/config"
)

const (
	// ponytail: cap unique-IP set at 500k hashes (~12MB peak) to keep RSS low on small VPS; swap to HyperLogLog if daily UV exceeds 500k
	maxUniqueIPs = 500_000
	maxCmdOutput = 64 * 1024
)

// Summary holds core traffic metrics extracted while compressing the rotated log.
type Summary struct {
	Site        string        `json:"site"`
	Date        string        `json:"date"`
	TotalPV     int64         `json:"total_pv"`
	UniqueUV    int64         `json:"unique_uv"`
	UVCapped    bool          `json:"uv_capped"`
	Status2xx   int64         `json:"status_2xx"`
	Status3xx   int64         `json:"status_3xx"`
	Status4xx   int64         `json:"status_4xx"`
	Status5xx   int64         `json:"status_5xx"`
	Bandwidth   int64         `json:"bandwidth"`
	ReportPath  string        `json:"report_path"`
	ReportRel   string        `json:"report_rel"`
	ArchivePath string        `json:"archive_path"`
	Duration    time.Duration `json:"duration"`
}

// GenerateReport invokes goaccess to render a standalone localized HTML report atomically.
func GenerateReport(ctx context.Context, cfg config.GoAccessConfig, siteFormat, logPath, outHTML string) error {
	bin := strings.TrimSpace(cfg.BinPath)
	if bin == "" {
		var err error
		bin, err = exec.LookPath("goaccess")
		if err != nil {
			return fmt.Errorf("goaccess binary not found: %w", err)
		}
	}

	if err := os.MkdirAll(filepath.Dir(outHTML), 0o755); err != nil {
		return fmt.Errorf("create report dir: %w", err)
	}

	tmpHTML := outHTML + ".tmp"
	_ = os.Remove(tmpHTML)

	logFmt := strings.TrimSpace(siteFormat)
	if logFmt == "" {
		logFmt = strings.TrimSpace(cfg.LogFormat)
	}

	args := []string{logPath, "-o", tmpHTML}
	if logFmt != "" {
		args = append(args, "--log-format="+logFmt)
	}
	if strings.TrimSpace(cfg.DateFormat) != "" {
		args = append(args, "--date-format="+cfg.DateFormat)
	}
	if strings.TrimSpace(cfg.TimeFormat) != "" {
		args = append(args, "--time-format="+cfg.TimeFormat)
	}
	for _, extra := range cfg.ExtraArgs {
		if e := strings.TrimSpace(extra); e != "" {
			args = append(args, e)
		}
	}

	cmd := exec.CommandContext(ctx, bin, args...)
	env := os.Environ()
	if cfg.Lang != "" {
		env = append(env, "LANG="+cfg.Lang, "LC_ALL="+cfg.Lang)
		if strings.HasPrefix(strings.ToLower(cfg.Lang), "zh") {
			env = append(env, "LANGUAGE=zh_CN:zh")
		}
	}
	cmd.Env = env

	var outBuf limitedBuffer
	outBuf.max = maxCmdOutput
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf

	if err := cmd.Run(); err != nil {
		_ = os.Remove(tmpHTML)
		msg := strings.TrimSpace(outBuf.buf.String())
		if msg != "" {
			return fmt.Errorf("goaccess failed (%w): %s", err, msg)
		}
		return fmt.Errorf("goaccess failed: %w", err)
	}

	fi, err := os.Stat(tmpHTML)
	if err != nil || fi.Size() == 0 {
		_ = os.Remove(tmpHTML)
		return fmt.Errorf("goaccess produced empty report")
	}

	if err := os.Rename(tmpHTML, outHTML); err != nil {
		_ = os.Remove(tmpHTML)
		return fmt.Errorf("finalize report file: %w", err)
	}
	return nil
}

// CompressAndAnalyze streams srcPath once to produce a gzipped archive and extract PV/UV/status metrics.
func CompressAndAnalyze(srcPath, gzPath string) (Summary, error) {
	var sum Summary
	if err := os.MkdirAll(filepath.Dir(gzPath), 0o755); err != nil {
		return sum, fmt.Errorf("create archive dir: %w", err)
	}

	src, err := os.Open(srcPath)
	if err != nil {
		return sum, fmt.Errorf("open log for compression: %w", err)
	}
	defer src.Close()

	tmpGZ := gzPath + ".tmp"
	dst, err := os.OpenFile(tmpGZ, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return sum, fmt.Errorf("create archive temp file: %w", err)
	}
	cleanup := func() {
		_ = dst.Close()
		_ = os.Remove(tmpGZ)
	}

	bw := bufio.NewWriterSize(dst, 64*1024)
	gw := gzip.NewWriter(bw)
	br := bufio.NewReaderSize(src, 64*1024)

	seenIPs := make(map[uint64]struct{}, 1024)
	h := fnv.New64a()

	for {
		line, readErr := br.ReadBytes('\n')
		if len(line) > 0 {
			if _, err := gw.Write(line); err != nil {
				cleanup()
				return sum, fmt.Errorf("gzip write: %w", err)
			}
			parseLogLine(line, &sum, seenIPs, h)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			cleanup()
			return sum, fmt.Errorf("read log: %w", readErr)
		}
	}

	if err := gw.Close(); err != nil {
		cleanup()
		return sum, fmt.Errorf("gzip close: %w", err)
	}
	if err := bw.Flush(); err != nil {
		cleanup()
		return sum, fmt.Errorf("archive flush: %w", err)
	}
	if err := dst.Sync(); err != nil {
		cleanup()
		return sum, fmt.Errorf("archive sync: %w", err)
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(tmpGZ)
		return sum, fmt.Errorf("archive close: %w", err)
	}
	if err := os.Rename(tmpGZ, gzPath); err != nil {
		_ = os.Remove(tmpGZ)
		return sum, fmt.Errorf("finalize archive: %w", err)
	}

	sum.UniqueUV = int64(len(seenIPs))
	sum.ArchivePath = gzPath
	return sum, nil
}

// parseLogLine extracts IP, HTTP status code, and body bytes from standard Nginx COMBINED/COMMON lines.
// Falls back cleanly to counting PV on non-standard or JSON lines.
func parseLogLine(line []byte, sum *Summary, seenIPs map[uint64]struct{}, h interface {
	Reset()
	Write([]byte) (int, error)
	Sum64() uint64
}) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return
	}
	sum.TotalPV++

	// Client IP is the first whitespace-delimited token in standard Nginx logs.
	if sp := bytes.IndexByte(trimmed, ' '); sp > 0 && sp < 64 {
		ip := trimmed[:sp]
		if len(seenIPs) < maxUniqueIPs {
			h.Reset()
			_, _ = h.Write(ip)
			seenIPs[h.Sum64()] = struct{}{}
		} else {
			sum.UVCapped = true
		}
	}

	// Find request quote pair: "..." <status> <bytes>
	q1 := bytes.IndexByte(trimmed, '"')
	if q1 < 0 {
		return
	}
	rest := trimmed[q1+1:]
	// Walk to the closing quote (skipping escaped quotes)
	q2 := -1
	for i := 0; i < len(rest); i++ {
		if rest[i] == '\\' && i+1 < len(rest) {
			i++
			continue
		}
		if rest[i] == '"' {
			q2 = i
			break
		}
	}
	if q2 < 0 || q2+2 >= len(rest) {
		return
	}
	after := bytes.TrimLeft(rest[q2+1:], " ")
	fields := bytes.Fields(after)
	if len(fields) >= 1 {
		if code, err := strconv.Atoi(string(fields[0])); err == nil && code >= 100 && code <= 599 {
			switch code / 100 {
			case 2:
				sum.Status2xx++
			case 3:
				sum.Status3xx++
			case 4:
				sum.Status4xx++
			case 5:
				sum.Status5xx++
			}
		}
	}
	if len(fields) >= 2 {
		if n, err := strconv.ParseInt(string(fields[1]), 10, 64); err == nil && n > 0 {
			sum.Bandwidth += n
		}
	}
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.max - l.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			l.buf.Write(p[:rem])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

// FormatBytes renders byte counts into human-readable units.
func FormatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}
