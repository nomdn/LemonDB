// check —— 成品 mmdb 的独立回查
//
// 扫描链路的主要判据是 TEO，回查必须用**没参与决策的源**才有意义：
//   v4：360（省/市/县）+ bilibili（省/市）
//   v6：bilibili（省/市）
//
// 做法：在段表里等距抽样，取段中点查成品库，再拿回查源的答案比对，
// 输出省/市/县一致率和不一致样例。只读，不改任何数据。
package main

import (
	"bufio"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	. "lemondb/norm"

	maxminddb "github.com/oschwald/maxminddb-golang/v2"
	"resty.dev/v3"
)

type segRow struct {
	Start   string `json:"start"`
	End     string `json:"end"`
	Primary struct {
		Province string `json:"province"`
		City     string `json:"city"`
		County   string `json:"county"`
	} `json:"primary"`
}

type locRec struct {
	Subdivisions []struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"subdivisions"`
	City *struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
	District *struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"district"`
}

type probe struct {
	Province, City, County string
}

var (
	bili = resty.New().SetTimeout(10 * time.Second).SetHeader("User-Agent", "Mozilla/5.0")
	s360 = resty.New().SetTimeout(10 * time.Second).SetHeader("User-Agent", "Mozilla/5.0").SetHeader("Referer", "http://ip.360.cn/")
	lbsC = resty.New().SetTimeout(10 * time.Second)
)

var (
	lbsKey, lbsSK string
	lbsMu         sync.Mutex
	lbsLast       time.Time
)

// askLBS 腾讯位置服务（独立于扫描主链路），QPS 只有 5，必须限速
func askLBS(ip string) probe {
	if lbsKey == "" || lbsSK == "" {
		return probe{}
	}
	lbsMu.Lock()
	if d := time.Since(lbsLast); d < 210*time.Millisecond {
		time.Sleep(210*time.Millisecond - d)
	}
	lbsLast = time.Now()
	lbsMu.Unlock()
	qs := "ip=" + ip + "&key=" + lbsKey
	sig := md5hex("/ws/location/v1/ip?"+qs, lbsSK)
	r, err := lbsC.R().Get("https://apis.map.qq.com/ws/location/v1/ip?" + qs + "&sig=" + sig)
	if err != nil || r.IsError() {
		return probe{}
	}
	var w struct {
		Status int `json:"status"`
		Result struct {
			AdInfo struct {
				Province string `json:"province"`
				City     string `json:"city"`
				District string `json:"district"`
			} `json:"ad_info"`
		} `json:"result"`
	}
	if err := json.Unmarshal(r.Bytes(), &w); err != nil || w.Status != 0 {
		return probe{}
	}
	a := w.Result.AdInfo
	return probe{Province: NormProvince(a.Province), City: a.City, County: a.District}
}

func md5hex(s, key string) string {
	h := md5.Sum([]byte(s + key))
	return hex.EncodeToString(h[:])
}

func askBili(ip string) probe {
	var w struct {
		Code int `json:"code"`
		Data struct {
			Province string `json:"province"`
			City     string `json:"city"`
			ISP      string `json:"isp"`
		} `json:"data"`
	}
	r, err := bili.R().SetQueryParam("ip", ip).SetResult(&w).Get("https://api.live.bilibili.com/ip_service/v1/ip_service/get_ip_addr")
	if err != nil || r.IsError() || w.Code != 0 {
		return probe{}
	}
	return probe{Province: NormProvince(w.Data.Province), City: w.Data.City}
}

func ask360(ip string) probe {
	if net.ParseIP(ip).To4() == nil {
		return probe{}
	}
	var w struct {
		Errno int    `json:"errno"`
		Data  string `json:"data"`
	}
	r, err := s360.R().SetQueryParam("ip", ip).Get("http://ip.360.cn/IPQuery/ipquery")
	if err != nil || r.IsError() || w.Errno != 0 {
		return probe{}
	}
	if err := json.Unmarshal(r.Bytes(), &w); err != nil || w.Errno != 0 {
		return probe{}
	}
	p, c, ct, _ := Parse360Region(w.Data)
	return probe{Province: p, City: c, County: ct}
}

func midOf(start, end string) (netip.Addr, bool) {
	s, e1 := netip.ParseAddr(start)
	e, e2 := netip.ParseAddr(end)
	if e1 != nil || e2 != nil || s.Is4() != e.Is4() {
		return netip.Addr{}, false
	}
	width := 16
	if s.Is4() {
		width = 4
	}
	var sb, eb []byte
	if width == 4 {
		a, b := s.As4(), e.As4()
		sb, eb = a[:], b[:]
	} else {
		a, b := s.As16(), e.As16()
		sb, eb = a[:], b[:]
	}
	lo := new(big.Int).SetBytes(sb)
	hi := new(big.Int).SetBytes(eb)
	mid := new(big.Int).Add(lo, hi)
	mid.Div(mid, big.NewInt(2))
	b := mid.Bytes()
	ip := make(net.IP, width)
	copy(ip[width-len(b):], b)
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// 直辖市「省即市」+ 自治州带前缀，严格相等会把正确结果判成不一致
var muniProv = map[string]bool{"北京": true, "上海": true, "天津": true, "重庆": true}

func cityMatch(srcProv, srcCity, gotCity string) bool {
	a := strings.TrimSuffix(strings.TrimSpace(srcCity), "市")
	b := strings.TrimSuffix(strings.TrimSpace(gotCity), "市")
	if b == "" {
		return false
	}
	if a == "" {
		pa := strings.TrimSuffix(strings.TrimSpace(srcProv), "市")
		return muniProv[pa] && (b == pa || strings.HasPrefix(b, pa))
	}
	return a == b || strings.HasPrefix(a, b) || strings.HasPrefix(b, a)
}

func main() {
	mmdbPath := flag.String("mmdb", "CN-LOCATION.mmdb", "成品库")
	segGlob := flag.String("segs", "scanner/seg-*.jsonl", "段表")
	samples := flag.Int("n", 300, "抽样段数")
	workers := flag.Int("w", 6, "并发")
	v6only := flag.Bool("v6", false, "只查 v6")
	v4only := flag.Bool("v4", false, "只查 v4")
	coverList := flag.String("cover", "", "覆盖面检查：从该公告段列表随机取地址，看库里有没有记录")
	ispAudit := flag.Bool("isp-audit", false, "成品库 ISP 交叉校验（注册原文 / ASN 路由 / 归一器负例）")
	asnPath := flag.String("asn", "LEMON-ASN.mmdb", "ISP 审计用的 ASN 成品库（路由承载方旁证）")
	floorPath := flag.String("floor", "floor.jsonl", "WHOIS 注册原文段表（注册归属旁证，与 merge 的 whois 票同源）")
	ispMaxConflict := flag.Float64("isp-max-conflict", 0, "单个 isp 的双源反证冲突率上限，超过即失败（0=只报告，默认）")
	flag.StringVar(&lbsKey, "lbs-key", "", "腾讯位置服务 key（回查补充源）")
	flag.StringVar(&lbsSK, "lbs-sk", "", "腾讯位置服务 SK")
	flag.Parse()

	if *coverList != "" {
		coverageCheck(*mmdbPath, *coverList, *samples)
		return
	}
	if *ispAudit {
		ispAuditRun(*mmdbPath, *asnPath, *floorPath, *ispMaxConflict)
		return
	}

	db, err := maxminddb.Open(*mmdbPath)
	if err != nil {
		panic(err)
	}
	defer db.Close()

	files, _ := filepath.Glob(*segGlob)
	var rows []segRow
	for _, p := range files {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<22), 1<<22)
		for sc.Scan() {
			var d segRow
			if json.Unmarshal(sc.Bytes(), &d) == nil && d.Primary.Province != "" {
				isV6 := strings.Contains(d.Start, ":")
				if (*v6only && !isV6) || (*v4only && isV6) {
					continue
				}
				rows = append(rows, d)
			}
		}
		f.Close()
	}
	if len(rows) == 0 {
		fmt.Println("没有可用段")
		return
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Start < rows[j].Start })
	step := len(rows) / *samples
	if step < 1 {
		step = 1
	}
	var picked []segRow
	for i := 0; i < len(rows); i += step {
		picked = append(picked, rows[i])
	}
	fmt.Printf("段表 %d 段，抽样 %d 段\n", len(rows), len(picked))

	type result struct {
		ip                            string
		want, got                     probe
		src                           probe
		okProv, okCity, okCounty      bool
		hasCity, hasCounty, hasProv   bool
	}
	results := make([]result, len(picked))
	var wg sync.WaitGroup
	sem := make(chan struct{}, *workers)
	for i, r := range picked {
		addr, ok := midOf(r.Start, r.End)
		if !ok {
			continue
		}
		wg.Add(1)
		go func(i int, r segRow, ip string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var rec locRec
			_ = db.Lookup(netip.MustParseAddr(ip)).Decode(&rec)
			got := probe{}
			if len(rec.Subdivisions) > 0 {
				got.Province = NormProvince(rec.Subdivisions[0].Names["zh-CN"])
			}
			if rec.City != nil {
				got.City = rec.City.Names["zh-CN"]
			}
			if rec.District != nil {
				got.County = rec.District.Names["zh-CN"]
			}
			src := askBili(ip)
			if lb := askLBS(ip); lb.Province != "" {
				if src.Province == "" {
					src.Province = lb.Province
				}
				if src.City == "" {
					src.City = lb.City
				}
				if src.County == "" {
					src.County = lb.County
				}
			}
			if !strings.Contains(ip, ":") {
				if p360 := ask360(ip); p360.Province != "" {
					if src.Province == "" {
						src.Province = p360.Province
					}
					if src.City == "" {
						src.City = p360.City
					}
					src.County = p360.County
				}
			}
			results[i] = result{
				ip: ip, want: got, src: src,
				okProv:  src.Province != "" && src.Province == got.Province,
				okCity:  cityMatch(src.Province, src.City, got.City),
				okCounty: src.County != "" && got.County != "" && src.County == got.County,
				hasCity: got.City != "", hasCounty: got.County != "", hasProv: got.Province != "",
			}
		}(i, r, addr.String())
	}
	wg.Wait()

	var n, haveProv, provOK, cityCmp, cityOK, ctyCmp, ctyOK, srcEmpty int
	var bad []result
	for _, r := range results {
		if r.ip == "" {
			continue
		}
		n++
		if r.hasProv {
			haveProv++
		}
		if r.src.Province == "" {
			srcEmpty++
			continue
		}
		if r.okProv {
			provOK++
		} else if len(bad) < 8 {
			bad = append(bad, r)
		}
		if r.src.City != "" && r.hasCity {
			cityCmp++
			if r.okCity {
				cityOK++
			}
		}
		if r.src.County != "" && r.hasCounty {
			ctyCmp++
			if r.okCounty {
				ctyOK++
			}
		}
	}
	pct := func(a, b int) float64 {
		if b == 0 {
			return 0
		}
		return 100 * float64(a) / float64(b)
	}
	fmt.Printf("\n样本 %d | 库内有省 %d (%.1f%%) | 回查源无结果 %d\n", n, haveProv, pct(haveProv, n), srcEmpty)
	fmt.Printf("省一致 %d/%d (%.1f%%) | 市一致 %d/%d (%.1f%%) | 县一致 %d/%d (%.1f%%)\n",
		provOK, n-srcEmpty, pct(provOK, n-srcEmpty), cityOK, cityCmp, pct(cityOK, cityCmp), ctyOK, ctyCmp, pct(ctyOK, ctyCmp))
	if len(bad) > 0 {
		fmt.Println("\n不一致样例（库 vs 回查源）：")
		for _, b := range bad {
			fmt.Printf("  %-40s 库=%s/%s/%s  源=%s/%s/%s\n", b.ip, b.want.Province, b.want.City, b.want.County, b.src.Province, b.src.City, b.src.County)
		}
	}
}

// coverageCheck 从公告段列表里抽地址，统计成品库能给出省份的比例。
// 这个指标衡量的是「交付物覆盖面」——公告段里有、库里没有记录就是洞。
func coverageCheck(mmdbPath, listPath string, n int) {
	db, err := maxminddb.Open(mmdbPath)
	if err != nil {
		panic(err)
	}
	defer db.Close()

	f, err := os.Open(listPath)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	var nets []netip.Prefix
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if p, err := netip.ParsePrefix(line); err == nil {
			nets = append(nets, p)
		}
	}
	if len(nets) == 0 {
		fmt.Println("列表为空")
		return
	}

	rand.Seed(42)
	hit, total := 0, 0
	var missing []string
	for i := 0; i < n; i++ {
		p := nets[rand.Intn(len(nets))]
		addr := p.Addr()
		width := 16
		if addr.Is4() {
			width = 4
		}
		var ab []byte
		if width == 4 {
			b := addr.As4()
			ab = b[:]
		} else {
			b := addr.As16()
			ab = b[:]
		}
		base := new(big.Int).SetBytes(ab)
		size := new(big.Int).Lsh(big.NewInt(1), uint(width*8-p.Bits()))
		off := new(big.Int).Rand(rand.New(rand.NewSource(int64(i*7919+13))), size)
		v := new(big.Int).Add(base, off)
		b := v.Bytes()
		ip := make(net.IP, width)
		copy(ip[width-len(b):], b)
		a, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		total++
		var rec locRec
		if err := db.Lookup(a.Unmap()).Decode(&rec); err == nil && len(rec.Subdivisions) > 0 {
			hit++
		} else if len(missing) < 10 {
			missing = append(missing, a.Unmap().String()+" ("+p.String()+")")
		}
	}
	fmt.Printf("公告段抽样 %d 个地址：库内有省 %d (%.1f%%)，无记录 %d\n", total, hit, 100*float64(hit)/float64(total), total-hit)
	if len(missing) > 0 {
		fmt.Println("无记录样例：")
		for _, m := range missing {
			fmt.Println("  " + m)
		}
	}
}

type ispAuditRec struct {
	ISP string `maxminddb:"isp"`
}

type asnAuditRec struct {
	Org string `maxminddb:"autonomous_system_organization"`
}

type conflictKey struct {
	isp, org string
}

// ispAuditRegressionCases 真实踩过坑的负例。两张归一表只要有一张被改回
// 「压扁后裸 Contains」，这些就会重新命中；与数据源分歧无关，零误报，
// 所以可以直接让 CI 红。新增条目必须来自真实 org 名 / TEO 文本。
var ispAuditRegressionCases = []string{
	"Jinhua Weian InfoTech Co., Ltd",
	"JHWA Jinhua Weian InfoTech Co., Ltd",
	"ACM NETWORKS",
	"CM Net Servicos de Comunicacao Multimidia LTDA",
	"Md Obaid Ullah Khan",
	"Princess of Naradhiwas University",
	"BURUNDI EDUCATION AND RESEARCH NETWORK - BERNET",
	"Korea Telecom",
}

// ispAuditAllowHighConflict 借网经营的运营商：库内 isp 与 ASN 注册归属
// 天然对不上（鹏博士/广电租三大运营商出口）。它们的高冲突率是业务事实，
// 不是归一误判，不参与阈值判定，但报告里仍会完整列出，供人工复核。
var ispAuditAllowHighConflict = map[string]bool{
	"Dr. Peng": true, "China Broadnet": true, "Wasu": true,
}

// ispAuditPositiveCases 收紧短 needle 后必须仍能识别的真·运营商写法。
// 只加负例会走向另一个极端：把「Huawei Public Cloud Service」也归成空，
// 于是正确库反而大面积掉 ISP。这些全部来自 APNIC 注册原文 / TEO 返回文本。
var ispAuditPositiveCases = []struct{ raw, want string }{
	{"Huawei Public Cloud Service (Huawei Software Technologies Ltd.Co)", "Huawei Cloud"},
	{"华为云", "Huawei Cloud"},
	{"China Telecom", "China Telecom"},
	{"CHINANET", "China Telecom"},
	{"China Mobile", "China Mobile"},
	{"China Unicom", "China Unicom"},
	{"CERNET", "CERNET"},
	{"Alibaba Cloud", "Alibaba Cloud"},
	{"Tencent Cloud", "Tencent Cloud"},
}

// floorISPEntry floor.jsonl 里带 ISP 的 APNIC inetnum 区间。
// 注册原文是「谁持有这段地址」，不是「谁在广播它」，两者不能混为一谈。
type floorISPEntry struct {
	start, end netip.Addr
	isp        string
}

type floorISPIndex struct{ xs []floorISPEntry }

func loadFloorISP(path string) (*floorISPIndex, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	ix := &floorISPIndex{}
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 1024*1024), 8*1024*1024)
	for sc.Scan() {
		var row struct {
			Start string `json:"start"`
			End   string `json:"end"`
			ISP   string `json:"isp"`
		}
		if json.Unmarshal(sc.Bytes(), &row) != nil || row.ISP == "" {
			continue
		}
		s, e1 := netip.ParseAddr(row.Start)
		e, e2 := netip.ParseAddr(row.End)
		if e1 != nil || e2 != nil || s.Is4() != e.Is4() {
			continue
		}
		ix.xs = append(ix.xs, floorISPEntry{s, e, row.ISP})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	sort.Slice(ix.xs, func(i, j int) bool {
		if c := ix.xs[i].start.Compare(ix.xs[j].start); c != 0 {
			return c < 0
		}
		return ix.xs[i].end.Compare(ix.xs[j].end) < 0
	})
	return ix, nil
}

// lookup 取覆盖 ip 的最精确注册区间（inetnum 有父子重叠，回看 16 条足够）。
func (ix *floorISPIndex) lookup(ip netip.Addr) string {
	i := sort.Search(len(ix.xs), func(i int) bool { return ix.xs[i].start.Compare(ip) > 0 }) - 1
	for k := 0; i-k >= 0 && k < 16; k++ {
		e := ix.xs[i-k]
		if e.start.Compare(ip) <= 0 && e.end.Compare(ip) >= 0 {
			return e.isp
		}
	}
	return ""
}

type ispVerdict int

const (
	ispUnknown ispVerdict = iota
	ispRegSupport
	ispRouteDiff
	ispRegLag
	ispDoubleConflict
)

// classifyISP 三方裁决，reg / asnOrg 已归一成标准名（空 = 该源没给出可用答案）。
//
//   - 注册 + ASN 同时反对    → 双源反证，才可能是库写错（唯一硬判据）
//   - 只有 ASN 反对          → 路由承载差异：云厂商借运营商 ASN 广播，
//     49.4.0.0/17 的 APNIC 注册原文是 HWCSNET / Huawei Public Cloud
//     Service，TEO 实测也是华为云，ASN 库却记联通 —— 库没错，是旁证视角不同
//   - 只有注册反对           → 注册滞后：地址转售 / WHOIS 未更新
func classifyISP(isp, reg, asnOrg string) ispVerdict {
	regOppose := reg != "" && reg != isp
	asnOppose := asnOrg != "" && asnOrg != isp
	switch {
	case regOppose && asnOppose:
		return ispDoubleConflict
	case regOppose:
		return ispRegLag
	case asnOppose:
		return ispRouteDiff
	case reg == isp || asnOrg == isp:
		return ispRegSupport
	default:
		return ispUnknown
	}
}

// oppositeOf 从两个反对方里挑一个做报告的组合键。
func oppositeOf(isp, reg, asnOrg string) string {
	if reg != "" && reg != isp {
		return reg
	}
	return asnOrg
}

// ispAuditRun 成品库的 ISP 交叉校验：注册原文 + ASN 路由 + 归一器负例。
//
// 归一误判不会让构建报错：省/市/县 check 全过、pipeline rc=0，唯独 isp
// 一直没人校验，所以「Jinhua Weian → 华为云」能一路走到发布，直到用户拿
// 某个域名的 A 记录查库才发现。
//
// 判据不能只拿 ASN org 当金标准：49.4.0.0/17、116.63.0.0/16 的 APNIC
// 注册原文是 HWCSNET / Huawei Public Cloud Service，TEO 实测也是华为云，
// 但两个 ASN 库记的是联通/电信（路由承载方）。上一版审计把这批算成
//「华为云 40.6% 冲突」，连正确的库都会被 -isp-max-conflict 误杀。
// 现在只有「注册 + ASN 两个独立源同时反对库内 isp」才计硬冲突；单源分歧
// 按路由差异 / 注册滞后分类报告，不判死。阈值默认 0（只报告）。
//
// 注意 floor.jsonl 同时也是 merge 里 whois 票的输入（floorAt / fPieces），
// 两者同源。所以「注册原文与库内 isp 一致」并不自动等于独立验证：whois
// 单票投出的段用同一份数据验自己，必然一致。注册原文在这里只是「注册
// 层面」的一票旁证，只有与 ASN 路由旁证同时反对才有判错力；「仅注册
// 支持」的段单独列出来，宽口径一致率不能当正确率用。
func ispAuditRun(locPath, asnPath, floorPath string, maxRatio float64) {
	// 归一器自身的回归门禁：零误报，先于任何库读取执行。
	for _, s := range ispAuditRegressionCases {
		if got := CanonicalISP(s); got != "" {
			fmt.Printf("!! 归一器回归失败：CanonicalISP(%q) = %q（短 needle 又从词中间起跳了）\n", s, got)
			os.Exit(1)
		}
		if got := NormISP(s); got != "" {
			fmt.Printf("!! 归一器回归失败：NormISP(%q) = %q\n", s, got)
			os.Exit(1)
		}
	}
	// 反向门禁：收紧不能把真运营商一起归没。
	for _, c := range ispAuditPositiveCases {
		got := CanonicalISP(c.raw)
		if got == "" {
			got = CanonicalISP(NormISP(c.raw))
		}
		if got != c.want {
			fmt.Printf("!! 归一器回归失败：%q 应得 %q，实际 %q（短 needle 收得过紧）\n", c.raw, c.want, got)
			os.Exit(1)
		}
	}

	locDB, err := maxminddb.Open(locPath)
	if err != nil {
		panic(err)
	}
	defer locDB.Close()
	asnDB, err := maxminddb.Open(asnPath)
	if err != nil {
		panic(err)
	}
	defer asnDB.Close()
	regIndex, err := loadFloorISP(floorPath)
	if err != nil {
		fmt.Printf("!! 注册真值 %q 不可用（%v）：无法做双源裁决，构建失败\n", floorPath, err)
		os.Exit(1)
	}

	var total, withISP, standardISP, nonASCII int64
	var regSupport, bothSupport, regOnly, routeOnly int64
	var routeDiff, regLag, unknown int64
	comparable := map[string]int64{}
	conflicts := map[string]int64{}
	routeDiffs := map[string]int64{}
	pairs := map[conflictKey]int64{}
	samples := map[conflictKey]string{}

	for res := range locDB.Networks() {
		total++
		var r ispAuditRec
		if res.Decode(&r) != nil || r.ISP == "" {
			continue
		}
		withISP++
		for _, c := range r.ISP {
			if c > 127 {
				nonASCII++
				break
			}
		}
		// 标准名幂等；小厂纯英 org 原样入库时 CanonicalISP 返回空，不参与。
		if CanonicalISP(r.ISP) != r.ISP {
			continue
		}
		standardISP++
		ip := res.Prefix().Addr()
		var a asnAuditRec
		asnOrg := ""
		if ar := asnDB.Lookup(ip); ar.Found() && ar.Decode(&a) == nil {
			asnOrg = CanonicalISP(a.Org)
		}
		reg := CanonicalISP(regIndex.lookup(ip))
		if reg == "" && asnOrg == "" {
			unknown++
			continue
		}
		comparable[r.ISP]++
		switch classifyISP(r.ISP, reg, asnOrg) {
		case ispRegSupport:
			regSupport++
			// 分层：注册真值就是 merge 的 whois 票源（floor.jsonl），
			// 只有注册一方支持时可能是「同一份数据自己验自己」，单列出来。
			switch {
			case reg == r.ISP && asnOrg == r.ISP:
				bothSupport++ // 注册 + ASN 路由双源支持
			case reg == r.ISP:
				regOnly++ // 仅注册支持，含 WHOIS 自证
			default:
				routeOnly++ // 仅 ASN 路由支持（floor 未给答案）
			}
		case ispRouteDiff:
			routeDiff++
			routeDiffs[r.ISP]++
		case ispRegLag:
			regLag++
		case ispDoubleConflict:
			conflicts[r.ISP]++
			k := conflictKey{r.ISP, oppositeOf(r.ISP, reg, asnOrg)}
			pairs[k]++
			if _, ok := samples[k]; !ok {
				samples[k] = res.Prefix().String()
			}
		}
	}

	fmt.Println("== ISP 交叉校验（注册原文 / ASN 路由 / 归一器负例）==")
	fmt.Printf("location 段 %d | 有 isp %d | 已知标准名 isp %d\n", total, withISP, standardISP)
	fmt.Printf("isp 契约违规（非纯英）: %d\n", nonASCII)
	fmt.Printf("注册真值 %s：%d 个带 ISP 的 APNIC 注册区间\n", floorPath, len(regIndex.xs))
	decided := regSupport + routeDiff + regLag + mapSum(conflicts)
	wideRate, indepRate := 0.0, 0.0
	if decided > 0 {
		wideRate = 100 * float64(regSupport) / float64(decided)
		indepRate = 100 * float64(bothSupport+routeOnly) / float64(decided)
	}
	fmt.Printf("裁决：一致 %d (%.1f%%) | 路由承载差异 %d | 注册滞后 %d | 双源反证冲突 %d | 无参考 %d\n",
		regSupport, wideRate, routeDiff, regLag, mapSum(conflicts), unknown)
	fmt.Printf("一致细分：注册+路由双支持 %d | 仅注册支持 %d（含 WHOIS 自证） | 仅路由支持 %d\n",
		bothSupport, regOnly, routeOnly)
	fmt.Printf("独立交叉支持率 %.1f%%（ASN 路由库支持，不依赖 floor；宽口径 %.1f%% 含自证，不能当正确率）\n",
		indepRate, wideRate)
	fmt.Println("  （路由承载差异＝注册与库一致、只有 ASN 记的是承载方；华为云 HWCSNET 段属此类，不是误判）")
	names := make([]string, 0, len(comparable))
	for n := range comparable {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		if conflicts[names[i]] != conflicts[names[j]] {
			return conflicts[names[i]] > conflicts[names[j]]
		}
		return routeDiffs[names[i]] > routeDiffs[names[j]]
	})
	fmt.Println("各标准名 isp（双源冲突/可比 | 路由差异）：")
	for _, n := range names {
		ratio := 0.0
		if comparable[n] > 0 {
			ratio = float64(conflicts[n]) / float64(comparable[n])
		}
		fmt.Printf("  %-18s %6d/%6d %5.1f%%  |  %6d\n", n, conflicts[n], comparable[n], ratio*100, routeDiffs[n])
	}
	keys := make([]conflictKey, 0, len(pairs))
	for k := range pairs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return pairs[keys[i]] > pairs[keys[j]] })
	fmt.Println("Top 双源反证组合（库内 isp ← 注册/ASN 反对方）：")
	if len(keys) == 0 {
		fmt.Println("  （无）")
	}
	for i, k := range keys {
		if i >= 12 {
			break
		}
		fmt.Printf("  %6d 段  %-18s ← %-18s  样例 %s\n", pairs[k], k.isp, k.org, samples[k])
	}
	if nonASCII > 0 {
		fmt.Println("!! isp 字段含非 ASCII，违反纯英契约")
		os.Exit(1)
	}
	if maxRatio <= 0 {
		fmt.Println("（默认只报告：只有双源反证冲突才可能是数据错误；要卡阈值用 -isp-max-conflict）")
		return
	}
	for _, n := range names {
		if ispAuditAllowHighConflict[n] || comparable[n] == 0 || conflicts[n] < 50 {
			continue
		}
		if float64(conflicts[n])/float64(comparable[n]) > maxRatio {
			fmt.Printf("!! isp=%q 双源反证冲突率 %.1f%% 超过上限 %.1f%%（%d/%d 段），疑似归一误判，构建失败\n",
				n, 100*float64(conflicts[n])/float64(comparable[n]), maxRatio*100, conflicts[n], comparable[n])
			os.Exit(1)
		}
	}
	fmt.Printf("双源冲突率阈值 %.0f%%：通过\n", maxRatio*100)
}

func mapSum(m map[string]int64) int64 {
	var n int64
	for _, v := range m {
		n += v
	}
	return n
}
