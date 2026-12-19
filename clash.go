package main

import (
	"fmt"
	"strconv"
	"strings"
)

// Clash/Mihomo YAML subscription (?format=clash on the same
// subscription path). Exists because NekoBox's hysteria2:// link
// parser ignores bandwidth parameters entirely (commented out in
// its HysteriaFmt.parseHysteria2), while its Clash YAML parser
// (RawUpdater) reads hysteria2 up/down into upload/download Mbps.
// Built from the same nodeParams snapshot as the share links, so
// the two formats can never drift.

// yamlStr quotes a string as a YAML double-quoted scalar. Go's
// %q escaping is a subset YAML accepts for the values shipped
// here (hosts, UUIDs, paths, names); control characters never
// reach this point (prefix/host cleaning upstream).
func yamlStr(v string) string { return strconv.Quote(v) }

func (e *engine) clashFrom(s publishSnapshot) string {
	st := e.st
	p := e.nodeParams(s)
	var b strings.Builder
	b.WriteString("proxies:\n")
	proxy := func(lines ...string) {
		for i, ln := range lines {
			if i == 0 {
				b.WriteString("  - " + ln + "\n")
			} else {
				b.WriteString("    " + ln + "\n")
			}
		}
	}
	wsOpts := func(path, host string) []string {
		return []string{
			"network: ws",
			"ws-opts:",
			"  path: " + yamlStr(path+p.ed),
			"  headers:",
			"    Host: " + yamlStr(host),
		}
	}
	if s.nodeReady {
		proxy(
			"name: "+yamlStr(p.name("REALITY")),
			"type: vless",
			"server: "+yamlStr(s.nodeHost),
			fmt.Sprintf("port: %d", s.publishPort),
			"uuid: "+yamlStr(st.UUID),
			"network: tcp",
			"tls: true",
			"udp: true",
			"flow: xtls-rprx-vision",
			"servername: "+yamlStr(p.sni),
			"client-fingerprint: "+yamlStr(p.fp),
			"reality-opts:",
			"  public-key: "+yamlStr(st.PublicKey),
			"  short-id: "+yamlStr(st.ShortID),
		)
		hy2 := []string{
			"name: " + yamlStr(p.name("Hysteria2")),
			"type: hysteria2",
			"server: " + yamlStr(s.nodeHost),
			fmt.Sprintf("port: %d", s.publishPort),
			"password: " + yamlStr(st.UUID),
			"sni: " + yamlStr(p.sni),
			"skip-cert-verify: true",
			"alpn: [h3]",
		}
		// Client-perspective, same direction as the console and
		// the link params. A side that is off (0) is omitted,
		// which importers read as BBR for that side.
		if p.hy2Up > 0 {
			hy2 = append(hy2, fmt.Sprintf("up: %d", p.hy2Up))
		}
		if p.hy2Down > 0 {
			hy2 = append(hy2, fmt.Sprintf("down: %d", p.hy2Down))
		}
		proxy(hy2...)
	}
	if s.tunnelHost != "" && s.tunnelUp {
		host := s.tunnelHost
		vmess := []string{
			"name: " + yamlStr(p.name("Argo-VMess")),
			"type: vmess",
			"server: " + yamlStr(p.front),
			fmt.Sprintf("port: %d", p.frontPort),
			"uuid: " + yamlStr(st.UUID),
			"alterId: 0",
			"cipher: auto",
			"tls: true",
			"udp: true",
			"servername: " + yamlStr(host),
			"client-fingerprint: " + yamlStr(p.fp),
			"alpn: [http/1.1]",
		}
		proxy(append(vmess, wsOpts(e.wsPath(0), host)...)...)
		vless := []string{
			"name: " + yamlStr(p.name("Argo-VLESS")),
			"type: vless",
			"server: " + yamlStr(p.front),
			fmt.Sprintf("port: %d", p.frontPort),
			"uuid: " + yamlStr(st.UUID),
			"tls: true",
			"udp: true",
			"servername: " + yamlStr(host),
			"client-fingerprint: " + yamlStr(p.fp),
			"alpn: [http/1.1]",
		}
		proxy(append(vless, wsOpts(e.wsPath(1), host)...)...)
		trojan := []string{
			"name: " + yamlStr(p.name("Argo-Trojan")),
			"type: trojan",
			"server: " + yamlStr(p.front),
			fmt.Sprintf("port: %d", p.frontPort),
			"password: " + yamlStr(st.UUID),
			"sni: " + yamlStr(host),
			"udp: true",
			"client-fingerprint: " + yamlStr(p.fp),
			"alpn: [http/1.1]",
		}
		proxy(append(trojan, wsOpts(e.wsPath(2), host)...)...)
	}
	return b.String()
}

// clashSubURL is the console copy target for the Clash
// subscription: direct (panel port) or tunnel entrance, empty
// while that entrance is not publishable yet.
func clashSubURL(s publishSnapshot, tunnel bool) string {
	if tunnel {
		if s.tunnelHost == "" || !s.tunnelUp {
			return ""
		}
		return "https://" + s.tunnelHost + s.subPath + "?format=clash"
	}
	if !s.nodeReady {
		return ""
	}
	return "http://" + hostPort(s.nodeHost, s.publishPort) + s.subPath + "?format=clash"
}
