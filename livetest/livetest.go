package livetest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"

	_ "github.com/xtls/xray-core/main/distro/all"
)

// DefaultProbeURL is fetched through the proxy to prove it carries
// traffic: it answers 204 with no body when reached directly.
const DefaultProbeURL = "http://gstatic.com/generate_204"

// exitIPURL returns the caller's public IP in its "ip=" line; fetched
// through the proxy it reveals the proxy's exit IP.
const exitIPURL = "https://cloudflare.com/cdn-cgi/trace"

// Options controls a live test run.
type Options struct {
	// ProbeURL is fetched through each proxy. Default DefaultProbeURL.
	ProbeURL string
	// Timeout bounds the probe fetch of each config test. Default 5s.
	// The exit-IP trace gets its own budget (TraceTimeout) so a slow
	// handshake cannot starve it and leave the exit unlabelled.
	Timeout time.Duration
	// TraceTimeout bounds each exit-IP trace attempt after a passing
	// probe. Default: same as Timeout.
	TraceTimeout time.Duration
	// Concurrency is the worker-pool size for TestAll. Default 50.
	Concurrency int
	// ExitIP, when true, fetches the exit IP after a passing probe.
	ExitIP bool
	// TraceURL is the endpoint fetched to learn the exit IP. Default
	// "https://cloudflare.com/cdn-cgi/trace".
	TraceURL string
}

func (o *Options) applyDefaults() {
	if o.ProbeURL == "" {
		o.ProbeURL = DefaultProbeURL
	}
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	if o.TraceTimeout <= 0 {
		o.TraceTimeout = o.Timeout
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 50
	}
	if o.TraceURL == "" {
		o.TraceURL = exitIPURL
	}
}

// Result is the outcome of live-testing one link.
type Result struct {
	Link       string
	Protocol   string
	OK         bool
	Latency    time.Duration
	StatusCode int
	ExitIP     string
	// ExitWarp is true when the trace through the proxy reports
	// WARP egress: the exit is Cloudflare anycast, not a country.
	ExitWarp bool
	Err      string
}

// startInstance builds and starts an in-memory xray-core instance whose
// only outbound is the one converted from a share link.
func startInstance(outbound map[string]any) (*core.Instance, error) {
	full := map[string]any{
		"log":       map[string]any{"loglevel": "none"},
		"outbounds": []any{outbound},
	}
	data, err := json.Marshal(full)
	if err != nil {
		return nil, err
	}
	cfg, err := serial.LoadJSONConfig(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	inst, err := core.New(cfg)
	if err != nil {
		return nil, err
	}
	if err := inst.Start(); err != nil {
		inst.Close()
		return nil, err
	}
	return inst, nil
}

// httpClientThrough returns an HTTP client whose connections are dialed
// by the xray instance, so all traffic goes through the proxy. No local
// listening port is opened.
func httpClientThrough(inst *core.Instance) *http.Client {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dest, err := xnet.ParseDestination(network + ":" + addr)
			if err != nil {
				return nil, err
			}
			return core.Dial(ctx, inst, dest)
		},
		DisableKeepAlives: true,
	}
	return &http.Client{Transport: transport}
}

func getThrough(ctx context.Context, client *http.Client, url string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, body, nil
}

// parseTrace reads the exit IP and WARP state from a
// cloudflare.com/cdn-cgi/trace body ("ip=...", "warp=on|off|plus").
func parseTrace(body []byte) (ip string, warp bool) {
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		line := sc.Text()
		if v, ok := strings.CutPrefix(line, "ip="); ok {
			ip = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(line, "warp="); ok {
			warp = strings.TrimSpace(v) != "off" && strings.TrimSpace(v) != ""
		}
	}
	return ip, warp
}

// TestOne live-tests a single link, with one retry: a config that
// fails its first attempt for a transient reason (a slow handshake, a
// dropped connection, a probe-target hiccup) gets a second full
// attempt before it is declared dead, because a config dropped here
// may never be seen again. The first failure's Result is returned
// when both attempts fail.
func TestOne(ctx context.Context, link string, opts Options) Result {
	res := testOne(ctx, link, opts)
	if res.OK {
		return res
	}
	// A short randomized pause before the retry: an instant second
	// hammering is exactly what trips rate limits on shared panels
	// and free Workers, and a config dropped here may never return.
	select {
	case <-ctx.Done():
		return res
	case <-time.After(time.Duration(250+rand.Intn(750)) * time.Millisecond):
	}
	if retry := testOne(ctx, link, opts); retry.OK {
		return retry
	}
	return res
}

// testOne makes a single live-test attempt: it converts the link to an
// Xray outbound, starts an embedded core instance, and fetches the
// probe URL through the proxy. OK is true only when real traffic came
// back with HTTP 200 or 204.
func testOne(ctx context.Context, link string, opts Options) (res Result) {
	opts.applyDefaults()
	res.Link = link
	res.Protocol = ProtocolOf(link)
	start := time.Now()
	defer func() { res.Latency = time.Since(start) }()
	defer func() {
		if r := recover(); r != nil {
			res.OK = false
			res.Err = fmt.Sprintf("panic: %v", r)
		}
	}()

	outbound, err := Convert(link)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	inst, err := startInstance(outbound)
	if err != nil {
		res.Err = "start xray: " + err.Error()
		return res
	}
	defer inst.Close()

	probeCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	client := httpClientThrough(inst)

	code, _, err := getThrough(probeCtx, client, opts.ProbeURL)
	res.StatusCode = code
	if err != nil {
		res.Err = "probe: " + err.Error()
		return res
	}
	if code != http.StatusNoContent && code != http.StatusOK {
		res.Err = fmt.Sprintf("probe returned HTTP %d", code)
		return res
	}
	res.OK = true

	if opts.ExitIP {
		// The trace runs on its own budget, not the probe's
		// remainder, and gets one retry: an unobserved exit used to
		// keep the entry-side country guess, which is how CDN
		// configs ended up flagged with random countries.
		for attempt := 0; attempt < 2 && res.ExitIP == ""; attempt++ {
			traceCtx, traceCancel := context.WithTimeout(ctx, opts.TraceTimeout)
			_, body, err := getThrough(traceCtx, client, opts.TraceURL)
			traceCancel()
			if err == nil {
				res.ExitIP, res.ExitWarp = parseTrace(body)
			}
		}
	}
	return res
}

// ShuffleResults randomizes the order of results in place. List
// order deliberately carries no quality signal: the latency the
// tester measures is the latency from the machine running the test
// (a GitHub Actions runner), which says nothing about how a config
// performs for an actual user elsewhere. Ranking by it favoured
// servers physically near the runner and starved distant — possibly
// excellent — configs of a place in the capped protocol lists. A
// shuffle gives every verified config an equal chance at those
// slots, and the order is re-randomized on every run.
func ShuffleResults(results []Result) {
	rand.Shuffle(len(results), func(i, j int) {
		results[i], results[j] = results[j], results[i]
	})
}

// TestAll live-tests links with a worker pool and returns one Result per
// input link, in input order.
func TestAll(ctx context.Context, links []string, opts Options) []Result {
	opts.applyDefaults()
	results := make([]Result, len(links))
	if len(links) == 0 {
		return results
	}
	workers := opts.Concurrency
	if workers > len(links) {
		workers = len(links)
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				results[i] = TestOne(ctx, links[i], opts)
			}
		}()
	}
	// Test in shuffled order: the input arrives grouped by source,
	// so neighbouring configs often share one panel or Worker, and
	// testing them side by side hammers that one server into rate
	// limiting its own configs. Results stay in input order.
	order := rand.Perm(len(links))
	for _, i := range order {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return results
}
