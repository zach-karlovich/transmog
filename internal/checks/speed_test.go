package checks

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// throttledSpeedServer imitates Cloudflare's __down/__up endpoints at
// roughly bytesPerSec in each direction.
func throttledSpeedServer(t *testing.T, bytesPerSec int) string {
	t.Helper()
	const slice = 10 * time.Millisecond
	perSlice := bytesPerSec / int(time.Second/slice)

	mux := http.NewServeMux()
	mux.HandleFunc("/__down", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
		chunk := make([]byte, perSlice)
		for sent := 0; sent < n; sent += perSlice {
			if _, err := w.Write(chunk[:min(perSlice, n-sent)]); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-time.After(slice):
			case <-r.Context().Done():
				return
			}
		}
	})
	mux.HandleFunc("/__up", func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, perSlice)
		for {
			if _, err := io.ReadFull(r.Body, buf); err != nil {
				return
			}
			time.Sleep(slice)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestSpeedMeasuresThroughput(t *testing.T) {
	const rate = 4_000_000 // bytes/s = 32 Mbps
	c := Speed{Client: NewSpeedClient(), BaseURL: throttledSpeedServer(t, rate),
		Phase: 400 * time.Millisecond, Min4K: 50, Min1080p: 12}

	start := time.Now()
	got := c.Run(context.Background())
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("time box not honored: took %v", took)
	}
	down, up := parseMbps(t, got.Value)
	if down < 16 || down > 48 { // 32 Mbps +/- 50%: timing on shared CI is noisy
		t.Errorf("download %.1f Mbps, want about 32", down)
	}
	if up <= 0 || up > 48 {
		t.Errorf("upload %.1f Mbps, want > 0 and about 32 or less", up)
	}
	if got.Status != Warn || !strings.Contains(got.Detail, "1080p ok, 4K marginal") {
		t.Errorf("32 Mbps should grade as 1080p ok: %s %q", got.Status, got.Detail)
	}
}

// parseMbps extracts "D down / U up Mbps" from a speed value.
func parseMbps(t *testing.T, value string) (down, up float64) {
	t.Helper()
	f := strings.Fields(value)
	if len(f) < 5 {
		t.Fatalf("unexpected value %q", value)
	}
	down, _ = strconv.ParseFloat(f[0], 64)
	up, _ = strconv.ParseFloat(f[3], 64)
	return down, up
}

func TestSpeedUnreachableServer(t *testing.T) {
	c := Speed{Client: NewSpeedClient(), BaseURL: "http://127.0.0.1:" + strconv.Itoa(closedPort(t)),
		Phase: 200 * time.Millisecond, Min4K: 50, Min1080p: 12}
	if got := c.Run(context.Background()); got.Status != Warn || got.Value != "unreachable" {
		t.Fatalf("got %s %q", got.Status, got.Value)
	}
}

// A server that accepts connections but never sends the body must not hang
// the check: the phase context bounds it.
func TestSpeedHungServerIsBounded(t *testing.T) {
	// Drain any upload body first so the server notices when the client
	// gives up, then never answer.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	c := Speed{Client: NewSpeedClient(), BaseURL: srv.URL, Phase: 200 * time.Millisecond, Min4K: 50, Min1080p: 12}
	start := time.Now()
	got := c.Run(context.Background())
	if time.Since(start) > 2*time.Second {
		t.Fatal("hung server stalled the speed check")
	}
	if got.Status != Warn || !strings.Contains(got.Detail, "download failed") {
		t.Fatalf("got %s %q", got.Status, got.Detail)
	}
}

func TestGradeSpeed(t *testing.T) {
	ms := time.Millisecond
	tests := []struct {
		name   string
		r      speedResult
		want   Status
		detail string
	}{
		{"4K exactly at threshold", speedResult{downMbps: 50, upMbps: 20, idle: 20 * ms}, Pass, "4K ok"},
		{"just under 4K", speedResult{downMbps: 49.9, upMbps: 20, idle: 20 * ms}, Warn, "4K marginal"},
		{"1080p exactly", speedResult{downMbps: 12, idle: 20 * ms}, Warn, "1080p ok"},
		{"below 1080p", speedResult{downMbps: 11.9, idle: 20 * ms}, Warn, "below 1080p"},
		{"fast but bufferbloat", speedResult{downMbps: 300, idle: 20 * ms, loaded: 200 * ms}, Warn, "bufferbloat"},
		{"bloat at the limit is fine", speedResult{downMbps: 300, idle: 20 * ms, loaded: 120 * ms}, Pass, "4K ok"},
		{"download failed", speedResult{idle: 20 * ms}, Warn, "download failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := gradeSpeed(tt.r, 50, 12, "")
			if got.Status != tt.want || !strings.Contains(got.Detail, tt.detail) {
				t.Fatalf("got %s %q, want %s containing %q", got.Status, got.Detail, tt.want, tt.detail)
			}
		})
	}
}

// Upload Mbps is the counted bytes over the time to the last counted chunk.
// Here the first chunk (1 MB) completes in about 100 ms and the next hangs
// until the box ends: about 80 Mbps. Dividing by the whole box, cut-off
// chunk included, said about 8.
func TestSpeedUploadIgnoresTheCutOffChunk(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if calls.Add(1) == 1 {
			time.Sleep(100 * time.Millisecond)
			return
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	const box = time.Second
	got := Speed{Client: NewSpeedClient(), BaseURL: srv.URL}.upload(context.Background(), box)
	wholeBox := mbps(uploadStartChunk, box)
	if got < 3*wholeBox || got > mbps(uploadStartChunk, 90*time.Millisecond) {
		t.Fatalf("upload %.1f Mbps; want about 80 (the whole box would give %.1f)", got, wholeBox)
	}
}
