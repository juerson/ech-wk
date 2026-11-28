package core

// ======================== 分流规则引擎 ========================
// 由 ech-wk/router.go 移植(去全局化):clash 风格文本规则的简化移植。
//   规则类型: DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / DOMAIN-REGEX /
//             IP-CIDR / IP-CIDR6 / RULE-SET / FINAL
//   动作:     PROXY / DIRECT / REJECT;IP 规则可带 no-resolve
//   防泄漏:   域名规则命中即定论(不解析);仅当存在"无 no-resolve 的 IP 规则"
//             时才为分流判定发起解析 —— 能不解析就不解析
//   RULE-SET: 文本 payload(clash yaml / 纯文本)或 chn_ip.txt 风格起止 IP 段;
//             支持本地路径与 http(s) URL(URL 自动缓存 + 按间隔热更新)
//   不支持 .mrs 二进制规则集(按文件头嗅探并明确报错,后续可在此扩展)
//
// 热更新循环在 ProxyServer.ruleRefreshLoop 中(GUI Stop 联动可停止)。

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// ---- 动作 ----

type ruleAction int

const (
	actionProxy ruleAction = iota
	actionDirect
	actionReject
)

func (a ruleAction) String() string {
	switch a {
	case actionDirect:
		return "DIRECT"
	case actionReject:
		return "REJECT"
	default:
		return "PROXY"
	}
}

func parseRuleAction(s string) (ruleAction, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "PROXY":
		return actionProxy, true
	case "DIRECT":
		return actionDirect, true
	case "REJECT", "BLOCK", "DENY":
		return actionReject, true
	}
	return 0, false
}

// ---- IP 区间索引 ----

// ipRange 表示一个 IPv4 区间 [start, end]
type ipRange struct {
	start uint32
	end   uint32
}

// ipRangeV6 表示一个 IPv6 区间
type ipRangeV6 struct {
	start [16]byte
	end   [16]byte
}

func ipToUint32(ip net.IP) uint32 {
	ip = ip.To4()
	if ip == nil {
		return 0
	}
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}

// compareIPv6 比较两个 IPv6 地址,返回 -1, 0, 或 1
func compareIPv6(a, b [16]byte) int {
	for i := 0; i < 16; i++ {
		if a[i] < b[i] {
			return -1
		} else if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

// ipSet 一组同动作的 IP 段(来自一条 IP 规则或一个 RULE-SET)
type ipSet struct {
	name      string
	v4        []ipRange
	v6        []ipRangeV6
	action    ruleAction
	noResolve bool
}

func (s *ipSet) addCIDR(cidr string) error {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return err
	}
	if v4 := ip.To4(); v4 != nil && len(ipnet.Mask) == 4 {
		m := binary.BigEndian.Uint32(ipnet.Mask)
		start := binary.BigEndian.Uint32(v4) & m
		s.v4 = append(s.v4, ipRange{start: start, end: start | ^m})
		return nil
	}
	ip16 := ip.To16()
	if ip16 == nil || len(ipnet.Mask) != 16 {
		return fmt.Errorf("不支持的 CIDR: %s", cidr)
	}
	var start, end [16]byte
	for i := 0; i < 16; i++ {
		start[i] = ip16[i] & ipnet.Mask[i]
		end[i] = start[i] | ^ipnet.Mask[i]
	}
	s.v6 = append(s.v6, ipRangeV6{start: start, end: end})
	return nil
}

func (s *ipSet) addRange(startIP, endIP net.IP) error {
	if v4s, v4e := startIP.To4(), endIP.To4(); v4s != nil && v4e != nil {
		start, end := ipToUint32(v4s), ipToUint32(v4e)
		if start == 0 && end == 0 {
			return fmt.Errorf("无效的 IPv4 区间: %s - %s", startIP, endIP)
		}
		if start > end {
			start, end = end, start
		}
		s.v4 = append(s.v4, ipRange{start: start, end: end})
		return nil
	}
	v6s, v6e := startIP.To16(), endIP.To16()
	if v6s == nil || v6e == nil {
		return fmt.Errorf("无效的 IP 区间: %s - %s", startIP, endIP)
	}
	var vs, ve [16]byte
	copy(vs[:], v6s)
	copy(ve[:], v6e)
	if compareIPv6(vs, ve) > 0 {
		vs, ve = ve, vs
	}
	s.v6 = append(s.v6, ipRangeV6{start: vs, end: ve})
	return nil
}

func (s *ipSet) sortRanges() {
	sort.Slice(s.v4, func(i, j int) bool { return s.v4[i].start < s.v4[j].start })
	sort.Slice(s.v6, func(i, j int) bool { return compareIPv6(s.v6[i].start, s.v6[j].start) < 0 })
}

func (s *ipSet) matchV4(u uint32) bool {
	lo, hi := 0, len(s.v4)
	for lo < hi {
		mid := (lo + hi) / 2
		r := s.v4[mid]
		switch {
		case u < r.start:
			hi = mid
		case u > r.end:
			lo = mid + 1
		default:
			return true
		}
	}
	return false
}

func (s *ipSet) matchV6(arr [16]byte) bool {
	lo, hi := 0, len(s.v6)
	for lo < hi {
		mid := (lo + hi) / 2
		r := s.v6[mid]
		if compareIPv6(arr, r.start) < 0 {
			hi = mid
			continue
		}
		if compareIPv6(arr, r.end) > 0 {
			lo = mid + 1
			continue
		}
		return true
	}
	return false
}

func (s *ipSet) match(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		return s.matchV4(ipToUint32(v4))
	}
	if v6 := ip.To16(); v6 != nil {
		var arr [16]byte
		copy(arr[:], v6)
		return s.matchV6(arr)
	}
	return false
}

func (s *ipSet) count() int { return len(s.v4) + len(s.v6) }

// 内置私有网段(优先于文件规则,始终 DIRECT)
func newBuiltinPrivateSet() *ipSet {
	s := &ipSet{name: "builtin:private", action: actionDirect, noResolve: true}
	for _, cidr := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
		"224.0.0.0/4", "240.0.0.0/4",
		"::1/128", "fc00::/7", "fe80::/10",
	} {
		_ = s.addCIDR(cidr)
	}
	s.sortRanges()
	return s
}

// 内置本地域名(始终 DIRECT)
var localExactNames = map[string]bool{"localhost": true}
var localSuffixNames = []string{"local", "lan", "internal", "localdomain", "home.arpa"}

func isLocalDomain(host string) bool {
	if localExactNames[host] {
		return true
	}
	for _, s := range localSuffixNames {
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}

// ---- 路由器 ----

type keywordRule struct {
	kw     string
	action ruleAction
}

type regexRule struct {
	re     *regexp.Regexp
	action ruleAction
}

// ruleProvider 一个 RULE-SET 数据源(URL 或本地文件;由 rule-providers 声明或行内指定)
type ruleProvider struct {
	name      string
	url       string // http(s) URL;本地文件时为空(inline 时为原始路径写法)
	cachePath string // 本地缓存/文件路径
	format    string // text / yaml(同一解析器);mrs 不支持
	interval  time.Duration
	loadedAt  time.Time
	ok        bool
}

func (p *ruleProvider) isLocal() bool {
	return !strings.HasPrefix(p.url, "http://") && !strings.HasPrefix(p.url, "https://")
}

func (p *ruleProvider) cacheKey() string {
	if p.isLocal() {
		return "file:" + p.cachePath
	}
	return p.url
}

func (p *ruleProvider) describe() string {
	if p.name != "" {
		return p.name
	}
	return p.url
}

// providerRef 一条 RULE-SET 规则对提供者的引用(携带该规则的动作)
type providerRef struct {
	provider  *ruleProvider
	action    ruleAction
	noResolve bool
}

type router struct {
	mu         sync.RWMutex
	exact      map[string]ruleAction
	suffix     map[string]ruleAction
	keywords   []keywordRule
	regexps    []regexRule
	ipSets     []*ipSet
	defaultAct ruleAction
	needsIP    bool // 存在"无 no-resolve 的 IP 规则",域名未命中时才需要解析

	// 广告过滤来源标记:来自 reject 类规则集的域名(仅用于日志区分 [广告过滤] / [拦截])
	adExact  map[string]struct{}
	adSuffix map[string]struct{}

	providers      []*ruleProvider
	providerByName map[string]*ruleProvider
	providerRefs   []providerRef
	isYAML         bool
	sourcePath     string

	baseDir    string                            // 相对路径基准(可执行文件目录)
	ruleClient *http.Client                      // 规则集下载客户端(端点钉住防泄漏)
	pin        func(host string) (string, error) // 端点钉住解析钩子(nil 时直接拨号)
	lg         logFn
}

// isAdProvider 判断规则集是否属于广告过滤来源(默认规则的 reject 提供者)
func isAdProvider(ref providerRef) bool {
	if ref.action != actionReject {
		return false
	}
	name := strings.ToLower(ref.provider.name)
	return name == "reject" || strings.Contains(name, "adblock") ||
		strings.Contains(name, "ad-filter") || strings.Contains(name, "anti-ad")
}

// markAdEntries 记录广告过滤域名(仅用于日志区分,不影响分流结果)
func (rt *router) markAdEntries(data []byte) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "payload:") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "-"))
		line = strings.Trim(line, `"'`)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		tok := strings.Fields(line)[0]
		switch {
		case strings.HasPrefix(tok, "+."):
			d := strings.ToLower(tok[2:])
			if looksLikeDomain(d) {
				rt.adExact[d] = struct{}{}
				rt.adSuffix[d] = struct{}{}
			}
		case strings.HasPrefix(tok, "*."):
			d := strings.ToLower(tok[2:])
			if looksLikeDomain(d) {
				rt.adSuffix[d] = struct{}{}
			}
		case looksLikeDomain(tok):
			d := strings.ToLower(strings.TrimSuffix(tok, "."))
			if net.ParseIP(d) == nil {
				rt.adExact[d] = struct{}{}
			}
		}
	}
}

// isAdBlockedLocked 判断域名是否命中广告过滤来源(调用方需已持有 rt.mu)
func (rt *router) isAdBlockedLocked(host string) bool {
	if _, ok := rt.adExact[host]; ok {
		return true
	}
	labels := strings.Split(host, ".")
	for i := 1; i < len(labels); i++ {
		if _, ok := rt.adSuffix[strings.Join(labels[i:], ".")]; ok {
			return true
		}
	}
	return false
}

func newRouter(sourcePath, baseDir string, lg logFn, pin func(string) (string, error)) *router {
	if lg == nil {
		lg = defaultLogFn
	}
	rt := &router{
		exact:          map[string]ruleAction{},
		suffix:         map[string]ruleAction{},
		adExact:        map[string]struct{}{},
		adSuffix:       map[string]struct{}{},
		defaultAct:     actionProxy,
		providerByName: map[string]*ruleProvider{},
		sourcePath:     sourcePath,
		baseDir:        baseDir,
		pin:            pin,
		lg:             lg,
	}
	rt.ruleClient = &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSHandshakeTimeout: 10 * time.Second,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				ip := host
				if rt.pin != nil {
					if ip, err = rt.pin(host); err != nil {
						return nil, err
					}
				}
				d := &net.Dialer{Timeout: 15 * time.Second}
				return d.DialContext(ctx, network, net.JoinHostPort(ip, port))
			},
		},
	}
	return rt
}

// resolveExeRelative 相对路径基于可执行文件目录,绝对路径直用
func (rt *router) resolveExeRelative(path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(rt.baseDir, path)
}

// 首次运行生成的默认规则(rules.yaml,clash 风格;语义等价旧 bypass_cn + 广告过滤)
const defaultRulesYAMLContent = `# ech-wk 分流规则(首次运行自动生成,可自行修改)
# clash 风格;format 仅支持 text(payload 文本),不支持 mrs
# 动作: PROXY / DIRECT / REJECT(REJECT 即拦截,可用于广告过滤)
# no-resolve: IP 规则只匹配"目标本身就是 IP"的连接,不为判定发起 DNS 解析
# 内置: 私有网段与本地域名始终 DIRECT,无需在此声明

rule-providers:
  reject:
    type: http
    behavior: domain
    format: text
    url: "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/reject.txt"
    path: ./ruleset/reject.txt
    interval: 86400
  private:
    type: http
    behavior: domain
    format: text
    url: "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/private.txt"
    path: ./ruleset/private.txt
    interval: 86400
  direct:
    type: http
    behavior: domain
    format: text
    url: "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/direct.txt"
    path: ./ruleset/direct.txt
    interval: 86400
  cncidr:
    type: http
    behavior: ipcidr
    format: text
    url: "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/cncidr.txt"
    path: ./ruleset/cncidr.txt
    interval: 86400
  gfw:
    type: http
    behavior: domain
    format: text
    url: "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/gfw.txt"
    path: ./ruleset/gfw.txt
    interval: 86400

rules:
  - RULE-SET,reject,REJECT
  - RULE-SET,private,DIRECT,no-resolve
  - RULE-SET,direct,DIRECT
  - RULE-SET,cncidr,DIRECT,no-resolve
  - RULE-SET,gfw,PROXY
  - FINAL,PROXY
`

// 旧版文本格式默认规则(规则文件指向 .txt 时生成)
const defaultRulesTextContent = `# ech-wk 分流规则(首次运行自动生成,可自行修改)
# 语法: 类型,值,动作[,no-resolve]   动作: PROXY / DIRECT / REJECT
# 类型: DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / DOMAIN-REGEX /
#       IP-CIDR / IP-CIDR6 / RULE-SET / FINAL
# 内置: 私有网段与本地域名始终 DIRECT,无需在此声明
# no-resolve: 该 IP 规则只匹配"目标本身就是 IP"的连接,不为判定发起 DNS 解析
# 规则自上而下生效,首条命中即定论;FINAL 为兜底动作

RULE-SET,https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/private.txt,DIRECT,no-resolve
RULE-SET,https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/direct.txt,DIRECT
RULE-SET,https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/cncidr.txt,DIRECT,no-resolve
RULE-SET,https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/gfw.txt,PROXY
FINAL,PROXY
`

// 下载失败且无缓存的兜底规则(极简 CN 域名表)
var fallbackCNSuffixes = []string{
	"baidu.com", "qq.com", "taobao.com", "tmall.com", "alipay.com", "jd.com",
	"163.com", "126.com", "weibo.com", "bilibili.com", "zhihu.com", "douban.com",
	"sohu.com", "douyin.com", "kuaishou.com", "mi.com", "iqiyi.com", "youku.com",
	"ximalaya.com", "aliyun.com", "tencent.com", "meituan.com", "dianping.com",
}

const ruleSetRefresh = 24 * time.Hour

// 测试专用:禁用远程规则集下载,保证单测离线可跑
var ruleDownloadsDisabled bool

func isYAMLPath(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".yaml", ".yml":
		return true
	}
	return false
}

// loadRouter 加载(必要时生成)规则文件并构建路由器。
// .yaml/.yml → clash 风格 YAML;其他扩展名 → 旧版逐行文本格式。
func loadRouter(path, baseDir string, lg logFn, pin func(string) (string, error)) (*router, error) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		content := defaultRulesTextContent
		if isYAMLPath(path) {
			content = defaultRulesYAMLContent
		}
		if werr := os.WriteFile(path, []byte(content), 0644); werr != nil {
			if lg == nil {
				lg = defaultLogFn
			}
			logWarn("规则", "默认规则文件生成失败: %v", werr)
		} else if lg != nil {
			logInfo("规则", "已生成默认规则文件: %s", path)
		}
	}
	rt := newRouter(path, baseDir, lg, pin)
	if err := rt.load(); err != nil {
		return nil, err
	}
	return rt, nil
}

func (rt *router) load() error {
	if isYAMLPath(rt.sourcePath) {
		if err := rt.loadYAMLFile(); err != nil {
			return err
		}
	} else if err := rt.loadTextFile(); err != nil {
		return err
	}

	// 并行预取规则集(首次无缓存时避免串行超时阻塞启动;同一数据源只取一次)
	fetched := map[string][]byte{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, p := range rt.providers {
		key := p.cacheKey()
		if _, done := fetched[key]; done {
			continue
		}
		fetched[key] = nil // 占位防重复
		if p.isLocal() {
			if data, err := os.ReadFile(p.cachePath); err != nil {
				logWarn("规则", "规则集读取失败: %s: %v", p.describe(), err)
			} else {
				fetched[key] = data
			}
			continue
		}
		if ruleDownloadsDisabled {
			logWarn("规则", "规则集加载失败: %s: 远程下载已在测试中禁用", p.describe())
			continue
		}
		wg.Add(1)
		go func(p *ruleProvider, key string) {
			defer wg.Done()
			data, err := rt.fetchRuleSet(p)
			if err != nil {
				logWarn("规则", "规则集加载失败: %s: %v", p.describe(), err)
				return
			}
			p.loadedAt = time.Now()
			if info, serr := os.Stat(p.cachePath); serr == nil {
				p.loadedAt = info.ModTime()
			}
			mu.Lock()
			fetched[key] = data
			mu.Unlock()
		}(p, key)
	}
	wg.Wait()

	// 按规则顺序绑定(动作随引用各自绑定)
	attempted, okCount := 0, 0
	for _, ref := range rt.providerRefs {
		p := ref.provider
		attempted++
		data := fetched[p.cacheKey()]
		if data == nil {
			continue
		}
		domains, ips, err := rt.addProviderEntries(data, p.describe(), ref.action, ref.noResolve)
		if err != nil {
			logWarn("规则", "规则集解析失败: %s: %v", p.describe(), err)
			continue
		}
		if isAdProvider(ref) {
			rt.markAdEntries(data)
		}
		p.ok = true
		okCount++
		logInfo("规则", "%s → %s: %d 域名, %d IP 段", p.describe(), ref.action, domains, ips)
	}

	// 兜底:配置了 URL 规则集但全部失败且没有加载到任何域名 → 注入极简内置表
	if attempted > 0 && okCount == 0 && len(rt.exact)+len(rt.suffix) == 0 {
		logWarn("规则", "所有 URL 规则集加载失败,注入内置极简 CN 规则(可稍后重启重试)")
		for _, d := range fallbackCNSuffixes {
			rt.addExact(d, actionDirect)
			rt.addSuffix(d, actionDirect)
		}
	}

	rt.finalize()
	return nil
}

// refreshProviders 检查并下载已过期的 URL 规则集(热更新用)。
// 有任一数据源更新返回 true(调用方随后重建路由器)。
func (rt *router) refreshProviders() bool {
	refreshed := false
	for _, p := range rt.providers {
		if p.isLocal() || time.Since(p.loadedAt) < p.interval {
			continue
		}
		if ruleDownloadsDisabled {
			continue
		}
		data, err := rt.downloadRuleSet(p.url)
		if err != nil {
			logWarn("规则", "热更新下载失败,保留旧规则: %s: %v", p.url, err)
			continue
		}
		_ = os.MkdirAll(filepath.Dir(p.cachePath), 0755)
		if werr := os.WriteFile(p.cachePath, data, 0644); werr != nil {
			logWarn("规则", "热更新缓存写入失败: %v", werr)
			continue
		}
		p.loadedAt = time.Now()
		refreshed = true
	}
	return refreshed
}

// loadTextFile 旧版逐行文本格式
func (rt *router) loadTextFile() error {
	file, err := os.Open(rt.sourcePath)
	if err != nil {
		return fmt.Errorf("打开规则文件失败: %w", err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if err := rt.addRuleLine(line); err != nil {
			logDebug("规则", "第 %d 行被跳过: %v", lineNo, err)
		}
	}
	return scanner.Err()
}

// ---- rules.yaml(clash 风格) ----

type ruleProviderConfig struct {
	Type     string `yaml:"type"`
	Behavior string `yaml:"behavior"`
	Format   string `yaml:"format"`
	URL      string `yaml:"url"`
	Path     string `yaml:"path"`
	Interval int    `yaml:"interval"` // 秒
}

type rulesFileConfig struct {
	RuleProviders map[string]ruleProviderConfig `yaml:"rule-providers"`
	Rules         []string                      `yaml:"rules"`
}

func (rt *router) loadYAMLFile() error {
	rt.isYAML = true
	data, err := os.ReadFile(rt.sourcePath)
	if err != nil {
		return fmt.Errorf("读取规则文件失败: %w", err)
	}
	var cfg rulesFileConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("解析 rules.yaml 失败: %w", err)
	}

	// 先注册提供者(名字排序保证日志稳定)
	names := make([]string, 0, len(cfg.RuleProviders))
	for name := range cfg.RuleProviders {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := rt.registerYAMLProvider(name, cfg.RuleProviders[name]); err != nil {
			logInfo("规则", "规则提供者 %s 被跳过: %v", name, err)
		}
	}

	// 再逐条解析规则(RULE-SET 按名引用)
	for i, line := range cfg.Rules {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if err := rt.addRuleLine(line); err != nil {
			logDebug("规则", "第 %d 条规则被跳过: %v", i+1, err)
		}
	}
	return nil
}

func (rt *router) registerYAMLProvider(name string, cfg ruleProviderConfig) error {
	p := &ruleProvider{name: name, url: cfg.URL, format: strings.ToLower(strings.TrimSpace(cfg.Format))}

	switch p.format {
	case "", "text", "yaml":
		p.format = "text"
	case "mrs":
		return fmt.Errorf("不支持 format: mrs(请改用 text 格式规则集)")
	default:
		return fmt.Errorf("不支持的 format: %s", cfg.Format)
	}

	switch strings.ToLower(strings.TrimSpace(cfg.Type)) {
	case "http", "":
		if p.url == "" {
			return fmt.Errorf("type: http 需要 url")
		}
	case "file":
		p.url = ""
	default:
		return fmt.Errorf("不支持的 type: %s", cfg.Type)
	}

	switch strings.ToLower(strings.TrimSpace(cfg.Behavior)) {
	case "", "domain", "ipcidr", "classical":
		// 仅作声明,解析时按行内容自适应
	default:
		logDebug("规则", "提供者 %s 的 behavior=%q 未识别(不影响加载)", name, cfg.Behavior)
	}

	if cfg.Path != "" {
		p.cachePath = rt.resolveExeRelative(cfg.Path)
	} else {
		if p.isLocal() {
			return fmt.Errorf("type: file 需要 path")
		}
		sum := sha1.Sum([]byte(p.url))
		p.cachePath = filepath.Join(rt.baseDir, "ruleset", hex.EncodeToString(sum[:4])+"-"+sanitizeFileName(name)+".txt")
	}
	if cfg.Interval > 0 {
		p.interval = time.Duration(cfg.Interval) * time.Second
	} else {
		p.interval = ruleSetRefresh
	}

	if _, exists := rt.providerByName[name]; exists {
		return fmt.Errorf("规则提供者重复定义: %s", name)
	}
	rt.providers = append(rt.providers, p)
	rt.providerByName[name] = p
	return nil
}

// registerInlineProvider 行内 RULE-SET(旧文本格式:直接写 URL/路径)
func (rt *router) registerInlineProvider(source string) (*ruleProvider, error) {
	var p *ruleProvider
	if strings.HasPrefix(source, "http://") || strings.HasPrefix(source, "https://") {
		sum := sha1.Sum([]byte(source))
		base := strings.SplitN(filepath.Base(source), "?", 2)[0]
		p = &ruleProvider{
			name:      base,
			url:       source,
			cachePath: filepath.Join(rt.baseDir, "ruleset", hex.EncodeToString(sum[:4])+"-"+sanitizeFileName(base)),
			format:    "text",
			interval:  ruleSetRefresh,
		}
	} else {
		p = &ruleProvider{
			name:      filepath.Base(source),
			url:       source,
			cachePath: rt.resolveExeRelative(source),
			format:    "text",
			interval:  ruleSetRefresh,
		}
	}
	for _, old := range rt.providers {
		if old.cacheKey() == p.cacheKey() {
			return old, nil
		}
	}
	rt.providers = append(rt.providers, p)
	return p, nil
}

func (rt *router) finalize() {
	rt.ipSets = append([]*ipSet{newBuiltinPrivateSet()}, rt.ipSets...)
	for _, s := range rt.ipSets {
		s.sortRanges()
	}
	for _, s := range rt.ipSets {
		if !s.noResolve && s.count() > 0 {
			rt.needsIP = true
			break
		}
	}
}

func (rt *router) stats() string {
	n := 0
	for _, s := range rt.ipSets {
		n += s.count()
	}
	return fmt.Sprintf("精确域名 %d, 后缀 %d, 关键字 %d, IP 段 %d, 默认动作 %s, 需解析判定 %v",
		len(rt.exact), len(rt.suffix), len(rt.keywords), n, rt.defaultAct, rt.needsIP)
}

// addRuleLine 解析单条规则
func (rt *router) addRuleLine(line string) error {
	parts := strings.Split(line, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	typ := strings.ToUpper(parts[0])

	switch typ {
	case "FINAL", "MATCH":
		if len(parts) < 2 {
			return fmt.Errorf("参数不足: %s", line)
		}
		act, ok := parseRuleAction(parts[1])
		if !ok {
			return fmt.Errorf("未知动作: %s", parts[1])
		}
		rt.defaultAct = act
		return nil

	case "DOMAIN":
		if len(parts) < 3 {
			return fmt.Errorf("参数不足: %s", line)
		}
		act, ok := parseRuleAction(parts[2])
		if !ok {
			return fmt.Errorf("未知动作: %s", parts[2])
		}
		rt.addExact(strings.ToLower(parts[1]), act)
		return nil

	case "DOMAIN-SUFFIX":
		if len(parts) < 3 {
			return fmt.Errorf("参数不足: %s", line)
		}
		act, ok := parseRuleAction(parts[2])
		if !ok {
			return fmt.Errorf("未知动作: %s", parts[2])
		}
		d := strings.ToLower(parts[1])
		rt.addSuffix(d, act)
		rt.addExact(d, act) // DOMAIN-SUFFIX 包含域名自身(clash 语义)
		return nil

	case "DOMAIN-KEYWORD":
		if len(parts) < 3 {
			return fmt.Errorf("参数不足: %s", line)
		}
		act, ok := parseRuleAction(parts[2])
		if !ok {
			return fmt.Errorf("未知动作: %s", parts[2])
		}
		rt.keywords = append(rt.keywords, keywordRule{kw: strings.ToLower(parts[1]), action: act})
		return nil

	case "DOMAIN-REGEX":
		if len(parts) < 3 {
			return fmt.Errorf("参数不足: %s", line)
		}
		act, ok := parseRuleAction(parts[2])
		if !ok {
			return fmt.Errorf("未知动作: %s", parts[2])
		}
		re, err := regexp.Compile(parts[1])
		if err != nil {
			return fmt.Errorf("正则无效: %v", err)
		}
		rt.regexps = append(rt.regexps, regexRule{re: re, action: act})
		return nil

	case "IP-CIDR", "IP-CIDR6":
		if len(parts) < 3 {
			return fmt.Errorf("参数不足: %s", line)
		}
		act, ok := parseRuleAction(parts[2])
		if !ok {
			return fmt.Errorf("未知动作: %s", parts[2])
		}
		s := &ipSet{name: typ + ":" + parts[1], action: act, noResolve: hasNoResolve(parts[3:])}
		if err := s.addCIDR(parts[1]); err != nil {
			return err
		}
		rt.ipSets = append(rt.ipSets, s)
		return nil

	case "RULE-SET":
		if len(parts) < 3 {
			return fmt.Errorf("参数不足: %s", line)
		}
		act, ok := parseRuleAction(parts[2])
		if !ok {
			return fmt.Errorf("未知动作: %s", parts[2])
		}
		ref := providerRef{action: act, noResolve: hasNoResolve(parts[3:])}
		if p, found := rt.providerByName[parts[1]]; found {
			ref.provider = p
		} else {
			if rt.isYAML {
				return fmt.Errorf("未定义的规则提供者: %s(需在 rule-providers 中声明)", parts[1])
			}
			p, err := rt.registerInlineProvider(parts[1])
			if err != nil {
				return err
			}
			ref.provider = p
		}
		rt.providerRefs = append(rt.providerRefs, ref)
		return nil

	default:
		return fmt.Errorf("不支持的规则类型: %s", typ)
	}
}

func hasNoResolve(parts []string) bool {
	for _, p := range parts {
		if strings.EqualFold(p, "no-resolve") {
			return true
		}
	}
	return false
}

func (rt *router) addExact(d string, a ruleAction) {
	if d == "" {
		return
	}
	if _, ok := rt.exact[d]; !ok {
		rt.exact[d] = a
	}
}

func (rt *router) addSuffix(d string, a ruleAction) {
	if d == "" {
		return
	}
	if _, ok := rt.suffix[d]; !ok {
		rt.suffix[d] = a
	}
}

func sanitizeFileName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// ---- RULE-SET 获取与解析 ----

func (rt *router) fetchRuleSet(p *ruleProvider) ([]byte, error) {
	if p.isLocal() {
		return os.ReadFile(p.cachePath)
	}
	if ruleDownloadsDisabled {
		return nil, errors.New("远程下载已在测试中禁用")
	}
	if info, err := os.Stat(p.cachePath); err == nil && time.Since(info.ModTime()) < p.interval {
		return os.ReadFile(p.cachePath)
	}
	data, err := rt.downloadRuleSet(p.url)
	if err == nil {
		_ = os.MkdirAll(filepath.Dir(p.cachePath), 0755)
		if werr := os.WriteFile(p.cachePath, data, 0644); werr != nil {
			logWarn("规则", "缓存写入失败: %v", werr)
		}
		return data, nil
	}
	if data2, err2 := os.ReadFile(p.cachePath); err2 == nil {
		logWarn("规则", "下载失败,回退本地缓存: %s (%v)", p.url, err)
		return data2, nil
	}
	return nil, err
}

func (rt *router) downloadRuleSet(url string) ([]byte, error) {
	resp, err := rt.ruleClient.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	// mrs 扩展口子:zstd 魔数 → 明确报错(后续版本可在此接入 .mrs 解码分支)
	if bytes.HasPrefix(data, []byte{0x28, 0xB5, 0x2F, 0xFD}) {
		return nil, fmt.Errorf("检测到 .mrs/zstd 二进制规则集,当前仅支持文本规则: %s", url)
	}
	return data, nil
}

// addProviderEntries 解析文本规则集内容:clash payload / 纯文本 / chn_ip.txt 起止段。
// 返回 (域名条数, IP 段条数, 错误)
func (rt *router) addProviderEntries(data []byte, name string, action ruleAction, noResolve bool) (int, int, error) {
	if bytes.HasPrefix(data, []byte{0x28, 0xB5, 0x2F, 0xFD}) {
		return 0, 0, fmt.Errorf("检测到 .mrs/zstd 二进制规则集,当前仅支持文本规则: %s", name)
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	set := &ipSet{name: "ruleset:" + name, action: action, noResolve: noResolve}
	domains, ips := 0, 0

	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "payload:") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "-"))
		line = strings.Trim(line, `"'`)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		fields := strings.Fields(line)
		// chn_ip.txt 风格:起止 IP 两列
		if len(fields) == 2 {
			s, e := net.ParseIP(fields[0]), net.ParseIP(fields[1])
			if s != nil && e != nil {
				if set.addRange(s, e) == nil {
					ips++
				}
				continue
			}
		}
		tok := fields[0]
		if _, _, err := net.ParseCIDR(tok); err == nil {
			if set.addCIDR(tok) == nil {
				ips++
			}
			continue
		}
		switch {
		case strings.HasPrefix(tok, "+."):
			d := strings.ToLower(tok[2:])
			if looksLikeDomain(d) {
				rt.addExact(d, action)
				rt.addSuffix(d, action)
				domains++
			}
		case strings.HasPrefix(tok, "*."):
			d := strings.ToLower(tok[2:])
			if looksLikeDomain(d) {
				rt.addSuffix(d, action)
				domains++
			}
		case looksLikeDomain(tok):
			d := strings.ToLower(strings.TrimSuffix(tok, "."))
			if net.ParseIP(d) != nil {
				if set.addRange(net.ParseIP(d), net.ParseIP(d)) == nil {
					ips++
				}
				continue
			}
			rt.addExact(d, action)
			domains++
		}
	}
	if err := sc.Err(); err != nil {
		return domains, ips, err
	}
	if set.count() > 0 {
		rt.ipSets = append(rt.ipSets, set)
	}
	return domains, ips, nil
}

func looksLikeDomain(s string) bool {
	if s == "" || strings.ContainsAny(s, "/\\@:$?") {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// ---- 匹配 ----

// routeDomain 分流判定主入口。
// 防泄漏语义:域名规则命中即定论(零解析);仅当存在需要 IP 判定的规则才解析。
func (rt *router) routeDomain(host string, res *dnsResolver) ruleAction {
	a, _ := rt.routeDomainEx(host, res)
	return a
}

// routeDomainEx 在分流结果之外返回是否命中广告过滤来源(仅用于日志展示)。
func (rt *router) routeDomainEx(host string, res *dnsResolver) (ruleAction, bool) {
	host = normalizeHost(host)
	if host == "" {
		return rt.defaultAct, false
	}

	rt.mu.RLock()
	defer rt.mu.RUnlock()

	act := rt.routeDomainLocked(host, res)
	ad := act == actionReject && rt.isAdBlockedLocked(host)
	return act, ad
}

// routeDomainLocked 分流判定主体(调用方需已持有 rt.mu)
func (rt *router) routeDomainLocked(host string, res *dnsResolver) ruleAction {
	// 1. IP 字面量:直接按 IP 规则判定,不解析
	if ip := net.ParseIP(host); ip != nil {
		if s := rt.matchIP(ip); s != nil {
			return s.action
		}
		return rt.defaultAct
	}

	// 2. 本地域名 → DIRECT
	if isLocalDomain(host) {
		return actionDirect
	}

	// 3. 域名预匹配:命中且与默认动作不同 → 定论(不解析)
	hit, has := rt.matchDomainRules(host)
	if has && hit != rt.defaultAct {
		return hit
	}

	// 4. 无需 IP 判定的规则 → 默认动作(绝不为此发起解析)
	if !rt.needsIP {
		return rt.defaultAct
	}

	// 5. 确需 IP 判定 → 解析(按域名结论选上游组)后逐 IP 匹配
	group := groupClassify
	if has && hit == actionDirect {
		group = groupDirect
	}
	if res == nil {
		return rt.defaultAct
	}
	ips, err := res.ResolveFor(host, group)
	if err != nil {
		logRateLimited(levelWarn, dnsFailLimiter, "classify-dns", 30*time.Second, "分流", "%s 解析失败,按默认动作 %s(fail-closed,不回退系统 DNS): %v", host, rt.defaultAct, err)
		return rt.defaultAct
	}
	for _, ip := range ips {
		if s := rt.matchIP(ip); s != nil {
			return s.action
		}
	}
	return rt.defaultAct
}

func (rt *router) matchDomainRules(host string) (ruleAction, bool) {
	if a, ok := rt.exact[host]; ok {
		return a, true
	}
	// 后缀匹配:按标签从右往左逐级尝试(等价逆序 trie)
	labels := strings.Split(host, ".")
	for i := 1; i < len(labels); i++ {
		if a, ok := rt.suffix[strings.Join(labels[i:], ".")]; ok {
			return a, true
		}
	}
	for _, k := range rt.keywords {
		if strings.Contains(host, k.kw) {
			return k.action, true
		}
	}
	for _, r := range rt.regexps {
		if r.re.MatchString(host) {
			return r.action, true
		}
	}
	return 0, false
}

func (rt *router) matchIP(ip net.IP) *ipSet {
	for _, s := range rt.ipSets {
		if s.match(ip) {
			return s
		}
	}
	return nil
}
