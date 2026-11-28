package core

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ---- 测试辅助 ----

// TestMain 禁用远程规则集下载,保证单测离线可跑
func TestMain(m *testing.M) {
	ruleDownloadsDisabled = true
	code := m.Run()
	os.Exit(code)
}

func writeRulesFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rules.txt")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

// loadRouterForTest 以规则文件所在目录为基准目录加载
func loadRouterForTest(t *testing.T, path string) (*router, error) {
	t.Helper()
	return loadRouter(path, filepath.Dir(path), nil, nil)
}

// buildTestDNSResponse 构造 DNS 响应报文(A 或 AAAA 记录)
func buildTestDNSResponse(name string, ip net.IP, ttl uint32) []byte {
	data := ip.To4()
	rdLen := 4
	if data == nil {
		data = ip.To16()
		rdLen = 16
	}
	var msg []byte
	msg = append(msg, 0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
	for _, label := range strings.Split(name, ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, []byte(label)...)
	}
	msg = append(msg, 0x00, 0x00, 0x01, 0x00, 0x01) // QTYPE=A, QCLASS=IN

	// Answer: 指针指向 Question 名字(0xC00C)
	msg = append(msg, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01)
	msg = append(msg, byte(ttl>>24), byte(ttl>>16), byte(ttl>>8), byte(ttl))
	msg = append(msg, byte(rdLen>>8), byte(rdLen))
	msg = append(msg, data...)
	return msg
}

// startFakeDoH 启动一个对任意查询返回指定 A 记录的假 DoH 服务
func startFakeDoH(t *testing.T, ip net.IP, ttl uint32) (*httptest.Server, *int) {
	t.Helper()
	count := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count++
		q := r.URL.Query().Get("dns")
		if q == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// 解析 Question 名字(忽略,统一返回同一记录)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(buildTestDNSResponse("example.com", ip, ttl))
	}))
	t.Cleanup(srv.Close)
	return srv, &count
}

// ---- 规则引擎 ----

func TestRouterDomainMatching(t *testing.T) {
	path := writeRulesFile(t, `
# 注释
DOMAIN,ads.google.com,REJECT
DOMAIN-SUFFIX,google.com,PROXY
DOMAIN-KEYWORD,baidu,DIRECT
DOMAIN-REGEX,^track\.evil\.,REJECT
IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
IP-CIDR6,fc00::/7,DIRECT,no-resolve
FINAL,PROXY
`)
	rt, err := loadRouterForTest(t, path)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		host string
		want ruleAction
	}{
		{"www.google.com", actionProxy},  // 后缀
		{"google.com", actionProxy},      // 后缀含自身
		{"ads.google.com", actionReject}, // 精确优先于后缀
		{"www.baidu.com", actionDirect},  // 关键字
		{"track.evil.net", actionReject}, // 正则
		{"10.1.2.3", actionDirect},       // IP 字面量 + no-resolve
		{"fc00::1", actionDirect},        // IPv6 字面量
		{"11.0.0.1", actionProxy},        // 未命中 IP 规则,无需解析
		{"unknown.example", actionProxy}, // FINAL 兜底(不触发解析,nil resolver 安全)
		{"localhost", actionDirect},      // 内置本地域名
		{"foo.local", actionDirect},      // 内置本地后缀
		{"192.168.1.1", actionDirect},    // 内置私有网段
		{"8.8.8.8", actionProxy},         // 非私有 IP → FINAL
	}
	for _, c := range cases {
		if got := rt.routeDomain(c.host, nil); got != c.want {
			t.Errorf("routeDomain(%q) = %v, want %v", c.host, got, c.want)
		}
	}
	if rt.needsIP {
		t.Errorf("所有 IP 规则均 no-resolve,needsIP 应为 false")
	}
}

// 域名未命中 + 存在无 no-resolve 的 IP 规则 → 解析后按 IP 判定
func TestRouterResolveThenIPMatch(t *testing.T) {
	srv, count := startFakeDoH(t, net.ParseIP("1.2.3.4"), 60)
	path := writeRulesFile(t, "IP-CIDR,1.0.0.0/8,REJECT\nFINAL,PROXY\n")
	rt, err := loadRouterForTest(t, path)
	if err != nil {
		t.Fatal(err)
	}
	if !rt.needsIP {
		t.Fatalf("存在无 no-resolve 的 IP 规则,needsIP 应为 true")
	}

	res := newDNSResolver(newDohClient("test", srv.URL, false, "", nil, nil), nil, false, nil)

	if got := rt.routeDomain("example.com", res); got != actionReject {
		t.Errorf("routeDomain = %v, want REJECT (解析出 1.2.3.4 ∈ 1.0.0.0/8)", got)
	}
	// 第二次命中缓存:请求数不变
	if got := rt.routeDomain("example.com", res); got != actionReject {
		t.Errorf("routeDomain(缓存) = %v, want REJECT", got)
	}
	if *count != 2 { // A + AAAA 各一次
		t.Errorf("上游请求数 = %d, want 2 (第二次应命中缓存)", *count)
	}
}

// 解析失败 fail-closed:按默认动作,不 panic
func TestRouterResolveFailClosed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	path := writeRulesFile(t, "IP-CIDR,1.0.0.0/8,REJECT\nFINAL,PROXY\n")
	rt, _ := loadRouterForTest(t, path)
	res := newDNSResolver(newDohClient("test", srv.URL, false, "", nil, nil), nil, false, nil)

	if got := rt.routeDomain("example.com", res); got != actionProxy {
		t.Errorf("解析失败应回退默认动作 PROXY, got %v", got)
	}
}

func TestIPTrieBinarySearch(t *testing.T) {
	s := &ipSet{name: "test"}
	for _, cidr := range []string{"1.0.1.0/24", "14.0.0.0/8", "101.80.0.0/12", "255.255.255.255/32"} {
		if err := s.addCIDR(cidr); err != nil {
			t.Fatal(err)
		}
	}
	s.sortRanges()
	cases := []struct {
		ip   string
		want bool
	}{
		{"1.0.1.0", true}, {"1.0.1.255", true}, {"1.0.2.0", false},
		{"14.1.2.3", true}, {"15.0.0.1", false},
		{"101.95.1.1", true}, {"101.96.0.1", false},
		{"255.255.255.255", true}, {"255.255.255.254", false},
	}
	for _, c := range cases {
		if got := s.match(net.ParseIP(c.ip)); got != c.want {
			t.Errorf("match(%s) = %v, want %v", c.ip, got, c.want)
		}
	}
}

func TestStartEndRangeParse(t *testing.T) {
	// chn_ip.txt 起止格式
	path := writeRulesFile(t, "IP-CIDR,101.0.0.0/8,DIRECT,no-resolve\nFINAL,PROXY\n")
	rt, err := loadRouterForTest(t, path)
	if err != nil {
		t.Fatal(err)
	}
	// 通过 addRange 独立验证起止段解析
	set := &ipSet{name: "t"}
	if err := set.addRange(net.ParseIP("1.0.1.0"), net.ParseIP("1.0.3.255")); err != nil {
		t.Fatal(err)
	}
	if !set.match(net.ParseIP("1.0.2.9")) || set.match(net.ParseIP("1.0.4.0")) {
		t.Errorf("起止段匹配错误")
	}
	_ = rt
}

// RULE-SET 本地文件:clash payload + 起止段混合
func TestRuleSetLocalProvider(t *testing.T) {
	dir := t.TempDir()
	listFile := filepath.Join(dir, "list.txt")
	os.WriteFile(listFile, []byte(`payload:
  - '+.cn-listed.com'
  - 'exact.example'
  - '10.0.0.0/8'
  - '100.0.1.0 100.0.1.255'
`), 0644)

	path := writeRulesFile(t, fmt.Sprintf("RULE-SET,%s,DIRECT,no-resolve\nFINAL,PROXY\n", listFile))
	rt, err := loadRouterForTest(t, path)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		host string
		want ruleAction
	}{
		{"a.cn-listed.com", actionDirect},
		{"cn-listed.com", actionDirect},
		{"exact.example", actionDirect},
		{"10.9.9.9", actionDirect},
		{"100.0.1.128", actionDirect},
		{"100.0.2.0", actionProxy},
	}
	for _, c := range cases {
		if got := rt.routeDomain(c.host, nil); got != c.want {
			t.Errorf("routeDomain(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

func TestDefaultRulesGeneration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.yaml")
	rt, err := loadRouterForTest(t, path) // 文件不存在 → 自动生成(含广告过滤)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("默认规则文件未生成: %v", err)
	}
	if len(rt.providers) != 5 {
		t.Errorf("默认规则应注册 5 个规则提供者(reject/private/direct/cncidr/gfw), 实际 %d", len(rt.providers))
	}
	if len(rt.providerRefs) != 5 {
		t.Errorf("默认规则应有 5 条 RULE-SET 引用, 实际 %d", len(rt.providerRefs))
	}
	if rt.defaultAct != actionProxy {
		t.Errorf("默认 FINAL 应为 PROXY, 实际 %v", rt.defaultAct)
	}
	// 广告过滤:reject 提供者被引用为 REJECT
	found := false
	for _, ref := range rt.providerRefs {
		if ref.provider.name == "reject" && ref.action == actionReject {
			found = true
		}
	}
	if !found {
		t.Errorf("默认规则应包含 RULE-SET,reject,REJECT(广告过滤)")
	}
}

// rules.yaml:file 型提供者 + 广告过滤 REJECT
func TestYAMLRulesWithAdFilter(t *testing.T) {
	dir := t.TempDir()
	adsFile := filepath.Join(dir, "ads.txt")
	os.WriteFile(adsFile, []byte("payload:\n  - '+.adtracker.example'\n  - 'ads.example.com'\n"), 0644)
	cnFile := filepath.Join(dir, "cn.txt")
	os.WriteFile(cnFile, []byte("+.cn-site.example\n1.2.0.0/16\n"), 0644)

	yamlPath := filepath.Join(dir, "rules.yaml")
	content := fmt.Sprintf(`
rule-providers:
  ads:
    type: file
    behavior: domain
    format: text
    path: %s
  mycn:
    type: file
    behavior: ipcidr
    format: text
    path: %s

rules:
  - RULE-SET,ads,REJECT
  - DOMAIN-SUFFIX,blocked.net,REJECT
  - RULE-SET,mycn,DIRECT
  - FINAL,PROXY
`, adsFile, cnFile)
	os.WriteFile(yamlPath, []byte(content), 0644)

	rt, err := loadRouterForTest(t, yamlPath)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		host string
		want ruleAction
	}{
		{"www.adtracker.example", actionReject}, // 广告过滤(payload +. 后缀)
		{"ads.example.com", actionReject},       // 广告过滤(精确)
		{"blocked.net", actionReject},           // 规则内联 REJECT
		{"www.cn-site.example", actionDirect},   // 文件提供者域名(+. 后缀)
		{"1.2.3.4", actionDirect},               // 文件提供者 CIDR
		{"1.3.0.1", actionProxy},                // CIDR 未命中
		{"other.com", actionProxy},              // FINAL 兜底
	}
	for _, c := range cases {
		if got := rt.routeDomain(c.host, nil); got != c.want {
			t.Errorf("routeDomain(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

// rules.yaml:引用未声明的提供者 → 该条被跳过,其余正常;支持 clash 同款字段
func TestYAMLRulesProviderValidation(t *testing.T) {
	dir := t.TempDir()
	listFile := filepath.Join(dir, "list.txt")
	os.WriteFile(listFile, []byte("- '+.ok.example'\n"), 0644)

	yamlPath := filepath.Join(dir, "rules.yaml")
	content := fmt.Sprintf(`
rule-providers:
  good:
    type: file
    format: text
    path: %s
  badfmt:
    type: http
    format: mrs
    url: "https://example.com/x.mrs"
    path: ./ruleset/x.mrs

rules:
  - RULE-SET,notdeclared,DIRECT
  - RULE-SET,badfmt,REJECT
  - RULE-SET,good,DIRECT
  - FINAL,PROXY
`, listFile)
	os.WriteFile(yamlPath, []byte(content), 0644)

	rt, err := loadRouterForTest(t, yamlPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := rt.routeDomain("a.ok.example", nil); got != actionDirect {
		t.Errorf("有效提供者应生效, got %v", got)
	}
	if got := rt.routeDomain("whatever.com", nil); got != actionProxy {
		t.Errorf("无效引用被跳过后应走 FINAL, got %v", got)
	}
	if got := rt.routeDomain("miss.example", nil); got != actionProxy {
		t.Errorf("mrs 提供者被跳过后应走 FINAL, got %v", got)
	}
}

// ---- DNS wire 与解析器 ----

func TestParseDNSMessage(t *testing.T) {
	// A + AAAA + HTTPS(ECH, 目标名压缩指针) 混合应答
	var msg []byte
	msg = append(msg, 0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00)
	// Question: example.com A
	msg = append(msg, 0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00, 0x00, 0x01, 0x00, 0x01)
	// Answer1: A 1.2.3.4 TTL 300 (name = pointer)
	msg = append(msg, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x04, 1, 2, 3, 4)
	// Answer2: AAAA ::1:2:3:4:5:6 TTL 100
	msg = append(msg, 0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x64, 0x00, 0x10)
	msg = append(msg, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0, 0, 0, 0)
	// Answer3: HTTPS, TTL 50, rdata(12B): target=pointer(0xC00C), priority=2, param key=5 len=4 value=[9,8,7,6]
	msg = append(msg, 0xC0, 0x0C, 0x00, 0x41, 0x00, 0x01, 0x00, 0x00, 0x00, 0x32, 0x00, 0x0C)
	msg = append(msg, 0xC0, 0x0C, 0x00, 0x02, 0x00, 0x05, 0x00, 0x04, 9, 8, 7, 6)

	ips, ech, minTTL, err := parseDNSMessage(msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 2 || !ips[0].Equal(net.ParseIP("1.2.3.4")) {
		t.Errorf("A 记录解析错误: %v", ips)
	}
	if len(ech) != 4 || ech[0] != 9 {
		t.Errorf("ECH 解析错误: %v", ech)
	}
	if minTTL != 50 {
		t.Errorf("最小 TTL = %d, want 50", minTTL)
	}
}

func TestParseDNSMessageRcode(t *testing.T) {
	msg := []byte{0x00, 0x00, 0x81, 0x83, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00} // NXDOMAIN
	if _, _, _, err := parseDNSMessage(msg); err == nil {
		t.Errorf("rcode=3 应返回错误")
	}
}

func TestResolverTTLCapAndGuard(t *testing.T) {
	// TTL 超上限:应钳制到 300s(此处仅验证不报错与缓存生效)
	srv, count := startFakeDoH(t, net.ParseIP("1.2.3.4"), 99999)
	res := newDNSResolver(newDohClient("test", srv.URL, false, "", nil, nil), nil, false, nil)

	ips, err := res.ResolveFor("example.com", groupDirect)
	if err != nil || len(ips) == 0 {
		t.Fatalf("解析失败: %v", err)
	}
	res.ResolveFor("example.com", groupDirect)
	if *count != 2 {
		t.Errorf("缓存未生效或重复查询: %d", *count)
	}

	// 禁区守卫:198.18.0.0/15
	gsrv, _ := startFakeDoH(t, net.ParseIP("198.18.5.5"), 60)
	gres := newDNSResolver(newDohClient("test", gsrv.URL, false, "", nil, nil), nil, false, nil)
	if _, err := gres.ResolveFor("evil.com", groupDirect); err == nil {
		t.Errorf("禁区答案应报错(fail-closed)")
	}
}

func TestResolveLiteralIPNoQuery(t *testing.T) {
	srv, count := startFakeDoH(t, net.ParseIP("1.2.3.4"), 60)
	res := newDNSResolver(newDohClient("test", srv.URL, false, "", nil, nil), nil, false, nil)
	ips, err := res.ResolveFor("5.6.7.8", groupDirect)
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.ParseIP("5.6.7.8")) {
		t.Fatalf("字面 IP 应直接返回: %v %v", ips, err)
	}
	if *count != 0 {
		t.Errorf("字面 IP 不应发起查询,实际 %d 次", *count)
	}
}

// 解析失败负缓存:首次报错(fail-closed),短时间内不再打上游(返回空)
func TestResolveNegativeCache(t *testing.T) {
	count := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count++
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	res := newDNSResolver(newDohClient("test", srv.URL, false, "", nil, nil), nil, false, nil)
	if _, err := res.ResolveFor("fail.com", groupDirect); err == nil {
		t.Fatalf("首次解析应报错(fail-closed)")
	}
	ips, err := res.ResolveFor("fail.com", groupDirect)
	if err != nil || len(ips) != 0 {
		t.Fatalf("负缓存期内应返回空结果而非再次报错: %v %v", ips, err)
	}
	if count != 2 { // 仅首次的 A+AAAA
		t.Errorf("负缓存未生效,上游请求数 = %d, want 2", count)
	}
}

// 分类解析上游失败 → fail-closed,绝不回退 direct-dns(防把代理域名查到国内 DNS)
func TestClassifyFailClosedNoDirectFallback(t *testing.T) {
	directSrv, directCount := startFakeDoH(t, net.ParseIP("4.4.4.4"), 60)
	badCount := 0
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		badCount++
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer bad.Close()

	res := newDNSResolver(
		newDohClient("direct", directSrv.URL, false, "", nil, nil),
		newDohClient("cf", bad.URL, false, "", nil, nil),
		false, nil)
	if _, err := res.ResolveFor("example.com", groupClassify); err == nil {
		t.Fatalf("分类解析失败应报错(fail-closed,不回退)")
	}
	if *directCount != 0 {
		t.Errorf("分类失败不得回退 direct-dns,实际 direct 被查询 %d 次", *directCount)
	}
}

// ---- IP 优选池 ----

func TestIPPoolCandidates(t *testing.T) {
	p := parseIPPool("1.2.3.4, 104.16.0.0/12, bad-ip, 10.0.0.0/8")
	if len(p.literals) != 1 || len(p.cidrs) != 2 {
		t.Fatalf("解析错误: literals=%v cidrs=%v", p.literals, p.cidrs)
	}
	ips := p.candidates(6)
	if len(ips) != 6 {
		t.Fatalf("应生成 6 个候选, 实际 %d", len(ips))
	}
	found := false
	for _, ip := range ips {
		if ip.Equal(net.ParseIP("1.2.3.4")) {
			found = true
		}
	}
	if !found {
		t.Errorf("字面 IP 应在候选中")
	}
	lo104, hi104 := ipToUint32(net.ParseIP("104.16.0.0")), ipToUint32(net.ParseIP("104.31.255.255"))
	lo10, hi10 := ipToUint32(net.ParseIP("10.0.0.0")), ipToUint32(net.ParseIP("10.255.255.255"))
	for _, ip := range ips {
		if ip.Equal(net.ParseIP("1.2.3.4")) {
			continue
		}
		u := ipToUint32(ip)
		if !(u >= lo104 && u <= hi104) && !(u >= lo10 && u <= hi10) {
			t.Errorf("随机 IP %s 超出 CIDR 范围", ip)
		}
	}
}

func TestIPPoolAcceptsHostname(t *testing.T) {
	p := parseIPPool("1.2.3.4, visa.com, 104.16.0.0/12, bad-ip")
	if len(p.literals) != 1 || len(p.cidrs) != 1 || len(p.hosts) != 1 || p.hosts[0] != "visa.com" {
		t.Fatalf("解析错误: literals=%v hosts=%v cidrs=%v", p.literals, p.hosts, p.cidrs)
	}
	for _, bad := range []string{"bad-ip", "", "http://x.com", "a:b", "x.com/1", "x..com"} {
		if _, ok := validHostEntry(bad); ok {
			t.Errorf("%q 不应被当作域名", bad)
		}
	}
	if h, ok := validHostEntry("Example.COM."); !ok || h != "Example.COM" {
		t.Errorf("域名规范化错误: %q %v", h, ok)
	}
	// 已解析的域名 IP 应排在字面 IP 之后、CIDR 之前,且去重
	ips := p.candidatesWithHostIPs(3, []net.IP{net.ParseIP("5.6.7.8"), net.ParseIP("5.6.7.8")})
	if len(ips) != 3 || !ips[0].Equal(net.ParseIP("1.2.3.4")) || !ips[1].Equal(net.ParseIP("5.6.7.8")) {
		t.Fatalf("域名 IP 插入/去重错误: %v", ips)
	}
}

func TestRandomIPFromCIDR(t *testing.T) {
	_, ipnet, _ := net.ParseCIDR("10.0.0.0/8")
	for i := 0; i < 100; i++ {
		ip := randomIPFromIPNet(ipnet)
		if ip == nil {
			t.Fatal("返回 nil")
		}
		if !ipnet.Contains(ip) {
			t.Fatalf("IP %s 不在网段内", ip)
		}
	}
	_, ipnet32, _ := net.ParseCIDR("1.2.3.4/32")
	if ip := randomIPFromIPNet(ipnet32); !ip.Equal(net.ParseIP("1.2.3.4")) {
		t.Fatalf("/32 应返回原 IP, got %v", ip)
	}
	_, ipnet6, _ := net.ParseCIDR("2001:db8::/32")
	for i := 0; i < 50; i++ {
		ip := randomIPFromIPNet(ipnet6)
		if ip == nil || !ipnet6.Contains(ip) {
			t.Fatalf("IPv6 随机 IP 越界: %v", ip)
		}
	}
}

// ---- 细节函数 ----

func TestNormalizeHost(t *testing.T) {
	cases := map[string]string{
		"WWW.Example.COM.": "www.example.com",
		"[2001:db8::1]":    "2001:db8::1",
		"fe80::1%eth0":     "fe80::1",
	}
	for in, want := range cases {
		if got := normalizeHost(in); got != want {
			t.Errorf("normalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBuildDNSQueryRoundTrip(t *testing.T) {
	q := buildDNSQuery("a.b.example.com", typeHTTPS)
	if len(q) < 20 {
		t.Fatalf("查询报文过短")
	}
	if binary.BigEndian.Uint16(q[2:4])&0x0100 == 0 {
		t.Errorf("RD 位未设置")
	}
	// 名字应可被 skipDNSName 正确定位
	off, err := skipDNSName(q, 12)
	if err != nil {
		t.Fatal(err)
	}
	qtype := binary.BigEndian.Uint16(q[off : off+2])
	if qtype != typeHTTPS {
		t.Errorf("qtype = %d, want %d", qtype, typeHTTPS)
	}
}
