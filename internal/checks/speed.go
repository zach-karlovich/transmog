package checks

// speed: can this connection carry what we want to stream? (opt-in: --speed)
//
// Measures idle latency, download and upload throughput, and latency while
// the download saturates the link ("bufferbloat", which predicts stutter
// better than raw Mbps). Each direction is time-boxed. Endpoints are
// Cloudflare's speed test (__down / __up).
//
// With the exit node on, traffic runs hotel -> router -> exit node -> internet, so
// the number includes the home connection, which is also the bottleneck for
// remote Plex. It is a proxy for "can I stream from home", not the exact
// Plex path (that is iperf3 against our own gear, v2).

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"
)

const (
	defaultSpeedPhase = 5 * time.Second
	downloadChunk     = 25_000_000 // bytes per download request; repeated until the time box ends
	uploadStartChunk  = 1_000_000  // first upload size; doubles while requests are fast
	uploadMaxChunk    = 32_000_000
	latencyInterval   = 250 * time.Millisecond
	BufferbloatLimit  = 100 * time.Millisecond // added latency under load that causes visible stutter
)

// Speed measures throughput and latency.
type Speed struct {
	Client   *http.Client // keep-alive client from NewSpeedClient
	BaseURL  string       // e.g. https://speed.cloudflare.com
	Phase    time.Duration
	Min4K    float64 // Mbps
	Min1080p float64 // Mbps
	// Progress, if not nil, receives short phase updates such as
	// "download 2.1s · 21 Mbps" so the caller can show the test is alive.
	Progress func(string)
}

// progressEvery limits how often Progress is called during transfers.
const progressEvery = 250 * time.Millisecond

func (c Speed) report(format string, a ...any) {
	if c.Progress != nil {
		c.Progress(fmt.Sprintf(format, a...))
	}
}

// NewSpeedClient returns a client for the speed test: keep-alives on (so
// repeated chunks reuse one TLS connection), no proxy, no redirects, no
// overall timeout (each phase is bounded by its context instead).
func NewSpeedClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:               nil,
			DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			TLSHandshakeTimeout: 5 * time.Second,
			MaxIdleConnsPerHost: 4,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// SpeedID is the speed check's ID. The verdict leaves it out.
const SpeedID = "speed"

func (Speed) Info() Info {
	return Info{ID: SpeedID, Category: "performance", Scope: ScopeBoth, Needs: NeedsInternet}
}

// speedResult holds the raw measurements.
type speedResult struct {
	downMbps, upMbps float64
	idle, loaded     time.Duration // median TCP handshake time; zero if not measured
}

func (c Speed) Run(ctx context.Context) Outcome {
	phase := c.Phase
	if phase == 0 {
		phase = defaultSpeedPhase
	}
	expected := fmt.Sprintf(">= %.0f Mbps down for 4K, >= %.0f for 1080p", c.Min4K, c.Min1080p)

	var r speedResult
	c.report("speed · measuring latency")
	r.idle = c.medianLatency(ctx, 5)
	if r.idle == 0 {
		return Outcome{Status: Warn, Value: "unreachable", Expected: expected, Detail: "speed test server did not answer"}
	}

	// Download while sampling latency on a second connection.
	loadCtx, stopProbe := context.WithCancel(ctx)
	var samples []time.Duration
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		samples = c.sampleLatency(loadCtx)
	}()
	r.downMbps = c.download(ctx, phase)
	stopProbe()
	wg.Wait()
	r.loaded = median(samples)

	r.upMbps = c.upload(ctx, phase)
	return gradeSpeed(r, c.Min4K, c.Min1080p, expected)
}

// gradeSpeed turns measurements into a streaming verdict. Pure for tests.
func gradeSpeed(r speedResult, min4K, min1080p float64, expected string) Outcome {
	value := fmt.Sprintf("%.0f down / %.0f up Mbps, %v idle", r.downMbps, r.upMbps, r.idle.Round(time.Millisecond))
	bloat := time.Duration(0)
	if r.loaded > r.idle {
		bloat = r.loaded - r.idle
		value += fmt.Sprintf(", +%v loaded", bloat.Round(time.Millisecond))
	}

	var status Status
	var grade string
	switch {
	case r.downMbps == 0:
		return Outcome{Status: Warn, Value: value, Expected: expected, Detail: "download failed; throughput unknown"}
	case r.downMbps >= min4K:
		status, grade = Pass, "4K ok"
	case r.downMbps >= min1080p:
		status, grade = Warn, "1080p ok, 4K marginal"
	default:
		status, grade = Warn, "below 1080p: expect buffering or transcoding to low quality"
	}
	if bloat > BufferbloatLimit {
		status = Worst(status, Warn)
		grade += fmt.Sprintf("; latency rises %v under load (bufferbloat): expect stutter while other traffic runs",
			bloat.Round(time.Millisecond))
	}
	return Outcome{Status: status, Value: value, Expected: expected, Detail: grade, Metrics: r.metrics()}
}

// metrics exposes the measurements as numbers so history can be charted
// without parsing Value.
func (r speedResult) metrics() map[string]float64 {
	ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
	return map[string]float64{
		"down_mbps": r.downMbps,
		"up_mbps":   r.upMbps,
		"idle_ms":   ms(r.idle),
		"loaded_ms": ms(max(r.loaded, r.idle)),
	}
}

// download repeats GETs until the time box ends and returns Mbps. Timing
// starts at the first response byte so connection setup is excluded.
func (c Speed) download(parent context.Context, phase time.Duration) float64 {
	ctx, cancel := context.WithTimeout(parent, 2*phase) // setup grace; the box itself is enforced below
	defer cancel()

	var total int64
	var start time.Time
	for {
		if !start.IsZero() && time.Since(start) >= phase {
			break
		}
		n, first, err := c.fetch(ctx, fmt.Sprintf("%s/__down?bytes=%d", c.BaseURL, downloadChunk), phase, start, total)
		if start.IsZero() && !first.IsZero() {
			start = first
		}
		total += n
		if err != nil {
			break
		}
	}
	if start.IsZero() {
		return 0
	}
	return mbps(total, time.Since(start))
}

// fetch downloads one URL, discarding the body. It stops when the time box
// (measured from boxStart, or from this response's first byte if boxStart is
// zero) runs out. It returns bytes read and when the first byte arrived.
// already is the byte count from earlier requests, for progress reports.
func (c Speed) fetch(ctx context.Context, target string, phase time.Duration, boxStart time.Time, already int64) (int64, time.Time, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, time.Time{}, err
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := c.Client.Do(req)
	if err != nil {
		return 0, time.Time{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, time.Time{}, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	first := time.Now()
	if boxStart.IsZero() {
		boxStart = first
	}
	buf := make([]byte, 64<<10)
	var n int64
	lastReport := time.Time{}
	for time.Since(boxStart) < phase {
		m, err := resp.Body.Read(buf)
		n += int64(m)
		if elapsed := time.Since(boxStart); time.Since(lastReport) >= progressEvery {
			lastReport = time.Now()
			c.report("speed · download %.1fs of %.0fs · %.0f Mbps", elapsed.Seconds(), phase.Seconds(), mbps(already+n, elapsed))
		}
		if err == io.EOF {
			return n, first, nil
		}
		if err != nil {
			return n, first, err
		}
	}
	return n, first, nil
}

// upload POSTs growing chunks until the time box ends and returns Mbps.
// Only completed requests count: bytes still in flight are not proof of
// delivery, so the estimate errs low rather than high. The time is up to
// the last counted chunk's completion, not the end of the box: the chunk
// cut off by the box carried bytes that are not counted, so its time is
// not counted either.
func (c Speed) upload(parent context.Context, phase time.Duration) float64 {
	ctx, cancel := context.WithTimeout(parent, phase)
	defer cancel()

	zeros := make([]byte, uploadMaxChunk)
	chunk := uploadStartChunk
	var total int64
	start := time.Now()
	done := start // when the last counted chunk completed
	for ctx.Err() == nil {
		began := time.Now()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/__up", bytes.NewReader(zeros[:chunk]))
		if err != nil {
			break
		}
		req.Header.Set("User-Agent", UserAgent)
		resp, err := c.Client.Do(req)
		if err != nil {
			break
		}
		_, rerr := io.Copy(io.Discard, io.LimitReader(resp.Body, maxSmallBody))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || rerr != nil {
			break // a chunk whose reply did not arrive whole is not counted
		}
		total += int64(chunk)
		done = time.Now()
		c.report("speed · upload %.1fs of %.0fs · %.0f Mbps", done.Sub(start).Seconds(), phase.Seconds(), mbps(total, done.Sub(start)))
		if time.Since(began) < time.Second && chunk < uploadMaxChunk {
			chunk *= 2
		}
	}
	return mbps(total, done.Sub(start))
}

// medianLatency takes n handshake samples and returns the median, skipping
// the first (it includes the DNS lookup). Zero means no sample succeeded.
func (c Speed) medianLatency(ctx context.Context, n int) time.Duration {
	var samples []time.Duration
	for i := 0; i < n; i++ {
		d, err := c.ping(ctx)
		if err != nil {
			return 0
		}
		if i > 0 {
			samples = append(samples, d)
		}
	}
	return median(samples)
}

// sampleLatency pings every latencyInterval until ctx is cancelled.
func (c Speed) sampleLatency(ctx context.Context) []time.Duration {
	var samples []time.Duration
	tick := time.NewTicker(latencyInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return samples
		case <-tick.C:
			if d, err := c.ping(ctx); err == nil {
				samples = append(samples, d)
			}
		}
	}
}

// ping measures one TCP handshake to the speed test host. A handshake is a
// single network round trip with no server processing, unlike an HTTP
// request, and during the download it queues behind the bulk transfer, which
// is exactly the bufferbloat we want to see.
func (c Speed) ping(ctx context.Context) (time.Duration, error) {
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return 0, err
	}
	addr := u.Host
	if u.Port() == "" {
		addr = net.JoinHostPort(u.Hostname(), "443")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var d net.Dialer
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, err
	}
	rtt := time.Since(start)
	conn.Close()
	return rtt, nil
}

func mbps(n int64, d time.Duration) float64 {
	if d <= 0 {
		return 0
	}
	return float64(n) * 8 / d.Seconds() / 1e6
}

func median(ds []time.Duration) time.Duration {
	if len(ds) == 0 {
		return 0
	}
	s := slices.Clone(ds)
	slices.Sort(s)
	return s[len(s)/2]
}
