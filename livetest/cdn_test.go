package livetest

import "testing"

func TestCDNName(t *testing.T) {
	matches := map[string]string{
		"104.16.5.4":           "Cloudflare", // 104.16.0.0/13
		"172.64.10.1":          "Cloudflare", // 172.64.0.0/13
		"2606:4700:4700::1111": "Cloudflare", // 2606:4700::/32
		"13.32.0.5":            "CloudFront", // 13.32.0.0/15
		"151.101.1.1":          "Fastly",     // 151.101.0.0/16
		"2.16.0.3":             "Akamai",     // 2.16.0.0/13
		"::ffff:104.16.5.4":    "Cloudflare", // 4-in-6 form unmaps
	}
	for ip, want := range matches {
		if got, ok := CDNName(ip); !ok || got != want {
			t.Errorf("CDNName(%q) = %q, %v; want %q, true", ip, got, ok, want)
		}
	}
	// None of these may ever match: public DNS resolvers, a GCP
	// address (cloud hosting is a real exit location, not a CDN),
	// and malformed input.
	for _, ip := range []string{"8.8.8.8", "1.1.1.1", "9.9.9.9", "35.184.5.5", "", "not-an-ip", "104.16.5.4/32"} {
		if got, ok := CDNName(ip); ok {
			t.Errorf("CDNName(%q) = %q, true; want no match", ip, got)
		}
	}
}

func TestLabelWithExitIPCDN(t *testing.T) {
	link := "vless://d3adb33f-0000-4000-8000-000000000000@example.com:443?security=tls&type=ws#old remark"
	got := LabelWithExitIP(link, "104.16.5.4", nil)
	if r := remarkOf(got); r != "☁️ Cloudflare | VLESS | WS • TLS" {
		t.Errorf("remark = %q; want %q", r, "☁️ Cloudflare | VLESS | WS • TLS")
	}
	// A non-CDN exit with no labeler keeps the original link,
	// exactly as before CDN labelling existed.
	if got := LabelWithExitIP(link, "8.8.8.8", nil); got != link {
		t.Errorf("non-CDN exit without labeler changed the link: %q", got)
	}
}

func TestEdgeProxyName(t *testing.T) {
	edge := map[string]string{
		"vless://u@abc.workers.dev:443?security=tls&type=ws":                "Cloudflare",
		"vless://u@203.0.113.7:443?security=tls&type=ws&sni=x.pages.dev":    "Cloudflare",
		"trojan://pw@my.deno.dev:443?security=tls":                          "Deno",
		"vless://u@203.0.113.7:443?security=tls&host=y.workers.dev&type=ws": "Cloudflare",
	}
	for link, want := range edge {
		if got, ok := EdgeProxyName(link); !ok || got != want {
			t.Errorf("EdgeProxyName(%q) = %q, %v; want %q, true", link, got, ok, want)
		}
	}
	// CDN fronting is not edge execution: the origin behind it has a
	// real fixed exit country and must keep it.
	for _, link := range []string{
		"vless://u@199.232.78.159:443?security=tls&type=ws&host=x.global.ssl.fastly.net",
		"vless://u@abc.trycloudflare.com:443?security=tls&type=ws",
		"vless://u@d123.cloudfront.net:443?security=tls&type=ws",
		"vless://u@workers.dev.example.com:443?security=tls",
		"vless://u@example.com:443?security=tls",
	} {
		if got, ok := EdgeProxyName(link); ok {
			t.Errorf("EdgeProxyName(%q) = %q, true; want no match", link, got)
		}
	}
}

func TestLabelWithExitCloudWins(t *testing.T) {
	// A workers.dev config whose trace happened to land in Germany
	// is still Cloudflare, never Germany.
	link := "vless://u@abc.workers.dev:443?security=tls&type=ws#old"
	got := LabelWithExit(link, "8.8.8.8", false, nil)
	if r := remarkOf(got); r != "☁️ Cloudflare | VLESS | WS • TLS" {
		t.Errorf("workers remark = %q; want cloud", r)
	}
	// WARP egress through an ordinary-looking host is Cloudflare too.
	link = "vless://u@example.com:443?security=tls&type=ws#old"
	got = LabelWithExit(link, "8.8.8.8", true, nil)
	if r := remarkOf(got); r != "☁️ Cloudflare | VLESS | WS • TLS" {
		t.Errorf("warp remark = %q; want cloud", r)
	}
}
