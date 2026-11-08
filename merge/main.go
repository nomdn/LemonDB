// merge —— 把扫描段表覆盖到 WHOIS 底线上，重建 CN-LOCATION.mmdb
//
// 输入：
//   - floor.jsonl    WHOIS 底线（省/运营商，来自根构建器的 -floor-out）
//   - seg-*.jsonl    扫描器产出（市/县，scanner 分片输出）
//
// 覆盖规则（来自交接文档）：
//   - 扫描段 > WHOIS 底线
//   - 同段信息量：县 > 市 > 省
//   - 主源省为空的段不入库
//
// 插入顺序决定优先级：先大后小，小块最后落，自然覆盖大块。
// 记录结构与根构建器一致（country/isp/subdivisions），市/县额外写
// city / district。type 已取消。division_code 是构建期内部索引：本阶段
// 写进 CN-LOCATION.mmdb（中间产物），供 world 查政府驻地坐标、供下一版
// -prev 蒸馏校验县归属；world 产出终库时把它剥掉，对外的
// LEMON-LOCATION.mmdb 不带这个字段。
package main

import (
	"bufio"
	"encoding/json"
	"net/netip"

	ip2location "github.com/ip2location/ip2location-go/v9"
	maxminddb "github.com/oschwald/maxminddb-golang/v2"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"lemondb/divtable"
	. "lemondb/norm"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
)

var provISO = map[string]string{}
var provEN = map[string]string{}

// division：行政区划名 → 代码（上游区划表：ext_name → ext_id 前六位）
var division = map[string]uint32{}

// divTab 上游区划表（divtable.Load 的产物）。层级与父子关系都从它查，
// 不再靠 code%100 / code/100*100 反推。
var divTab *divtable.Table

// divLevel 代码层级。表没加载时退回按码判断（末四位 00 是省、末两位 00 是市），
// 与换源前的行为一致，避免缺表时整条链路失效。
func divLevel(code uint32) divtable.Level {
	if divTab != nil {
		if r := divTab.Get(code); r != nil {
			return r.Level
		}
	}
	switch {
	case code == 0:
		return divtable.County
	case code%10000 == 0:
		return divtable.Province
	case code%100 == 0:
		return divtable.City
	}
	return divtable.County
}

// divParentCity 县级码 → 地级市码。省直辖县级市（万宁 469006）的父是省，
// 表里没有对应的地级市，返回 0；按码推会推出根本不存在的 469000，
// 拿去查名字只会得到省名。表没加载时退回按码推，与换源前行为一致。
func divParentCity(code uint32) uint32 {
	if divTab != nil {
		return divTab.ParentCity(code)
	}
	if divLevel(code) == divtable.County {
		return code / 100 * 100
	}
	return 0
}

type floorRec struct {
	Start    string `json:"start"`
	End      string `json:"end"`
	Province string `json:"province"`
	ISP      string `json:"isp"`
}

type segRec struct {
	Start   string `json:"start"`
	End     string `json:"end"`
	Prefix  string `json:"prefix"`
	Primary struct {
		Src      string `json:"src"`
		Province string `json:"province"`
		City     string `json:"city"`
		County   string `json:"county"`
		ISP      string `json:"isp"`
		Adcode   int    `json:"adcode"`
	} `json:"primary"`
	// 陪跑源的答案：主源只到市时，用 geocn 的县补上（省/市一致才补）
	Sources map[string]struct {
		Province string `json:"province"`
		City     string `json:"city"`
		County   string `json:"county"`
		ISP      string `json:"isp"`
	} `json:"sources"`
}

// 县 → 所在市（省名做键，避免「朝阳区」这类跨省同名）
var countyCity = map[string]string{}

// 地级市「名 → 码」，只收 xx100 这一级。
// division 是「名 → 首个码」，直辖市省与市同名（110000 北京市 / 110100 北京市），
// 市名会被省码占住；而同名县消歧全靠父市码，所以市名查询必须走这张表。
var cityOnly = map[string]uint32{}

// 代码 → 名称（保留全部代码，同名不覆盖）。
// division 是「名 → 码」，同名地名会互相遮蔽，反查代码时必须用这张表。
var codeName = map[uint32]string{}

// 直辖市「省即市」：源通常只给「北京」不给「北京市」，
// 下游按 city 取值就拿到空，这里直接补上市名。
var municipalities = map[string]bool{"北京": true, "上海": true, "天津": true, "重庆": true}

func cityOfMunicipality(prov string) string {
	p := strings.TrimSuffix(strings.TrimSpace(prov), "市")
	if municipalities[p] {
		return p + "市"
	}
	return ""
}

// rangeToCIDRs 区间 → CIDR（与根构建器同算法）
func rangeToCIDRs(startIP, endIP net.IP) []*net.IPNet {
	if startIP == nil || endIP == nil {
		return nil
	}
	if startIP.To4() != nil && endIP.To4() != nil {
		startIP, endIP = startIP.To4(), endIP.To4()
	} else {
		startIP, endIP = startIP.To16(), endIP.To16()
	}
	bits := len(startIP) * 8
	lo := new(big.Int).SetBytes(startIP)
	hi := new(big.Int).SetBytes(endIP)
	if hi.Cmp(lo) < 0 {
		return nil
	}
	one := big.NewInt(1)
	var out []*net.IPNet
	for lo.Cmp(hi) <= 0 {
		low := 0
		for low < bits && lo.Bit(low) == 0 {
			low++
		}
		size := new(big.Int).Sub(hi, lo)
		size.Add(size, one)
		if exp := size.BitLen() - 1; exp < low {
			low = exp
		}
		block := new(big.Int).Lsh(one, uint(low))
		prefixLen := bits - low
		b := lo.Bytes()
		ip := make(net.IP, bits/8)
		copy(ip[bits/8-len(b):], b)
		out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(prefixLen, bits)})
		lo.Add(lo, block)
	}
	return out
}

func hasCode(codes []uint32, code uint32) bool {
	for _, c := range codes {
		if c == code {
			return true
		}
	}
	return false
}

// loadDivision 读上游区划表，建出合并阶段要用的几张反查表。
//
// 数据源是 AreaCity-JsSpider-StatsGov 的 ok_data_level3.csv（省/市/区三级，带
// pid 与 deep），不再是 GeoCN 的 full.txt。后者只有「码 <TAB> 名」两列，父级只能按
// code/100*100 推，推出来在三个地方必然错：省直辖县级市（万宁 469006）会推到
// 根本不存在的 469000；直辖市省与市同名（110000「北京市」/110100「北京市」）
// 让名→码表被省码遮住；直筒子市（东莞 441900）的补齐区县与市同码。上游把
// 层级和父级直接给了，一次都不用猜。
func loadDivision(path string) {
	t, err := divtable.Load(path)
	if err != nil {
		fmt.Println("division:", err)
		return
	}
	divTab = t
	for _, r := range t.Rows() {
		codeName[r.Code] = r.Name
		if _, dup := division[r.Name]; !dup {
			division[r.Name] = r.Code
		}
		// 同名区县（南山区在鹤岗也在深圳）全量留着，按父市挑码时才不会张冠李戴
		if !hasCode(allCodes[r.Name], r.Code) {
			allCodes[r.Name] = append(allCodes[r.Name], r.Code)
		}
		switch r.Level {
		case divtable.City:
			// 只收地级市：division 是「名 → 首个码」，直辖市会被省码占住，
			// 按名字查市码就拿到省码，同名县消歧会全部落空
			if _, dup := cityOnly[r.Name]; !dup {
				cityOnly[r.Name] = r.Code
			}
		case divtable.County:
			// 父市用表里的 pid，不再按码推：省直辖县级市的父是省，区划表里
			// 没有对应的地级市，不该进这张表
			if pc := t.ParentCity(r.Code); pc != 0 {
				if cityDist[pc] == nil {
					cityDist[pc] = map[string]bool{}
				}
				cityDist[pc][r.Name] = true
			}
		}
	}
	// 县 → 市 反查，给只有县没有市的段补市级。
	// 同省多个市共用同一个县名（铁西区在沈阳也在鞍山）时，光看名字定不了市，
	// 按「宁缺勿错」不收录——以前是随便留一个，等于有一半概率把县安到错的市。
	candidates := map[string]map[string]bool{}
	for _, r := range t.Rows() {
		if r.Level != divtable.County {
			continue
		}
		pc := t.ParentCity(r.Code)
		if pc == 0 {
			continue // 省直辖县级单位没有地级市父级，硬填「海口市」比空着更糟
		}
		city, provName := t.Name(pc), t.Name(t.ParentProvince(r.Code))
		if city == "" || provName == "" || isPlaceholderDiv(city) {
			continue
		}
		// key 里的省名必须归一化成简称（「江苏」），与扫描段里的
		// primary.province 同口径；用区划表原名的「江苏省」会一条都对不上。
		k := NormProvince(provName) + "|" + r.Name
		if candidates[k] == nil {
			candidates[k] = map[string]bool{}
		}
		candidates[k][city] = true
	}
	for k, cities := range candidates {
		if len(cities) != 1 {
			continue // 同名跨市：无法消歧，不补
		}
		for city := range cities {
			countyCity[k] = city
		}
	}
}

// 市代码 → 下辖区县名；名称 → 全部代码（同名区县如「南山区」在鹤岗也在深圳，
// division 只留首个，查代码时会张冠李戴，所以另存一份全量的）
var cityDist = map[uint32]map[string]bool{}
var allCodes = map[string][]uint32{}

// countyInCity 判县名是否属于该市；市本身没有下级数据时放行，不误杀
// isPlaceholderDiv 区划表里的占位行，不是真市名/县名。
// 省直辖县级单位（469xxx / 429xxx / 419xxx / 659xxx）在表里没有父级行，
// 个别版本会写成「省直辖县级行政区划」，两种情况都不能拿来补市。
func isPlaceholderDiv(name string) bool {
	switch name {
	case "", "市", "县", "市辖区", "省直辖县级行政区划", "自治区直辖县级行政区划":
		return true
	}
	return false
}

// cityHasCounty 严格版「市下辖该县」校验：市码必须有下级数据，且集合里含该县。
// 不用 countyInCity 是因为它对「查不到该市下级」放行——投票补市时那等于瞎填。
func cityHasCounty(cityCode uint32, county string) bool {
	set := cityDist[cityCode]
	if len(set) == 0 {
		return false
	}
	if set[county] {
		return true
	}
	for _, suf := range []string{"市", "区", "县", "旗", "盟", "州"} {
		if set[strings.TrimSuffix(county, suf)] || set[county+suf] {
			return true
		}
	}
	return false
}

// cleanCounty 县名归一，专治 360 的两类脏写法：
//
//	① 省直辖县自我重复：「定安县定安县」（实测 360 返回 "海南省定安县定安县"）
//	② 地级名混进县名：「和田地区和田县」
//
// 收敛成区划表认得的写法；认不出就原样返回，交给后面的校验丢弃。
func cleanCounty(county string) string {
	if county == "" {
		return ""
	}
	r := []rune(county)
	// ① 对半完全一致 → 折叠
	if n := len(r); n >= 4 && n%2 == 0 && string(r[:n/2]) == string(r[n/2:]) {
		county, r = string(r[:n/2]), r[:n/2]
	}
	if len(divCodes(county)) > 0 {
		return county
	}
	// ② 找出「以 市/地区/州/盟 结尾」的前缀，剩下的部分必须是已知县名
	for i := 2; i < len(r); i++ {
		pre := string(r[:i])
		if !strings.HasSuffix(pre, "市") && !strings.HasSuffix(pre, "地区") &&
			!strings.HasSuffix(pre, "州") && !strings.HasSuffix(pre, "盟") {
			continue
		}
		if rest := string(r[i:]); rest != "" && len(divCodes(rest)) > 0 {
			return rest
		}
	}
	return county
}

// 投票补市时的源优先级（票数打平时按这个顺序，保证同一份输入结果确定）
var voteSrcPrio = map[string]int{"360": 1, "bilibili": 2, "teo": 3, "zx": 4, "ip2region": 5, "geocn": 6}

func voteSrcRank(key string) int {
	if i := strings.IndexByte(key, '_'); i > 0 {
		key = key[:i] // 360_county / bilibili_city / teo_verify 这类带用途后缀的键
	}
	if p, ok := voteSrcPrio[key]; ok {
		return p
	}
	return 99
}

// voteCityByCounty 主源只给了县、没给市时，从陪跑源的市解析里投票补市。
// 只有「该市确实下辖这个县」的候选才采用——360 对海南/神农架这类省直辖县
// 只给县不给市，硬填「海口市」比空着更糟。都投不出来就退回县→市字典。
func voteCityByCounty(d segRec) (city, from string) {
	county, prov := d.Primary.County, d.Primary.Province
	if county == "" || prov == "" {
		return "", ""
	}
	counts := map[string]int{}
	srcOf := map[string]string{}
	for k, g := range d.Sources {
		if g.City == "" || g.Province != prov {
			continue
		}
		counts[g.City]++
		if cur, ok := srcOf[g.City]; !ok || voteSrcRank(k) < voteSrcRank(cur) {
			srcOf[g.City] = k
		}
	}
	cands := make([]string, 0, len(counts))
	for c := range counts {
		cands = append(cands, c)
	}
	sort.Slice(cands, func(i, j int) bool {
		if counts[cands[i]] != counts[cands[j]] {
			return counts[cands[i]] > counts[cands[j]]
		}
		if voteSrcRank(srcOf[cands[i]]) != voteSrcRank(srcOf[cands[j]]) {
			return voteSrcRank(srcOf[cands[i]]) < voteSrcRank(srcOf[cands[j]])
		}
		return cands[i] < cands[j]
	})
	for _, c := range cands {
		kc := lookupDiv(c)
		// 候选必须是地级市：「海南省万宁市」这类省直辖县级市自己也能查到码，
		// 但它在区划里是县级，拿它当市会让县字段被「县==市」清洗掉，等于白捡。
		if kc == 0 || divLevel(kc) != divtable.City {
			continue
		}
		if cityHasCounty(kc, county) {
			return c, srcOf[c]
		}
	}
	if c, ok := countyCity[prov+"|"+county]; ok && !isPlaceholderDiv(c) {
		return c, "countyCity"
	}
	return "", ""
}

func countyInCity(cityCode uint32, county string) bool {
	set := cityDist[cityCode]
	if len(set) == 0 {
		return true
	}
	if set[county] {
		return true
	}
	for _, suf := range []string{"市", "区", "县", "旗", "盟", "州"} {
		if set[strings.TrimSuffix(county, suf)] || set[county+suf] {
			return true
		}
	}
	return false
}

// adcodeOf 按「县 > 市 > 省」顺序尝试对出行政区划代码
// lookupDiv 名称 → 单个代码（名称缺失后后缀时补一次）
// 先按「地级市」查：直辖市省与市同名，直接查 division 会拿到省码，
// 后面按父市码过滤同名县就全部落空。
func lookupDiv(name string) uint32 {
	if name == "" {
		return 0
	}
	if c, ok := cityOnly[name]; ok {
		return c
	}
	for _, suf := range []string{"市", "省", "区", "县", "盟", "自治州", "旗"} {
		if c, ok := cityOnly[name+suf]; ok {
			return c
		}
	}
	if c, ok := division[name]; ok {
		return c
	}
	for _, suf := range []string{"市", "省", "区", "县", "盟", "自治州", "旗"} {
		if c, ok := division[name+suf]; ok {
			return c
		}
	}
	return 0
}

// divCodes 名称 → 全部同名代码（区县重名很常见）
func divCodes(name string) []uint32 {
	if name == "" {
		return nil
	}
	if cs := allCodes[name]; len(cs) > 0 {
		return cs
	}
	for _, suf := range []string{"市", "省", "区", "县", "盟", "自治州", "旗"} {
		if cs := allCodes[name+suf]; len(cs) > 0 {
			return cs
		}
	}
	return nil
}

func adcodeOf(province, city, county string) uint32 {
	cityCode := lookupDiv(city)
	if county != "" {
		codes := divCodes(county)
		if cityCode != 0 {
			// 同名区县（南山区在鹤岗也在深圳）必须按父市挑，否则会把深圳的段
			// 标成鹤岗的代码，下游查坐标直接跨省
			for _, c := range codes {
				if divParentCity(c) == cityCode {
					return c
				}
			}
			// 县不在该市下时，退一步只在「同省」里挑：海南的省直辖县级市
			// （澄迈县 469023 挂在 469000）属于这种情况，县名没错、只是父码不同。
			pc := cityCode / 10000 * 10000
			var sameProv []uint32
			for _, c := range codes {
				if c/10000*10000 == pc {
					sameProv = append(sameProv, c)
				}
			}
			if len(sameProv) == 1 {
				return sameProv[0]
			}
			// 同省还有多个同名、或一个都不在本省：退回市码。
			// 以前这里 return codes[0]，等于把别的市（甚至别的省）的同名县码
			// 硬塞进来——上海宝山区被标成双鸭山 230506 就是这么来的。
			return cityCode
		}
		// 连市都没有：只有唯一候选才用，多个同名说明无法消歧
		if len(codes) == 1 {
			return codes[0]
		}
	}
	if cityCode != 0 {
		return cityCode
	}
	for _, n := range []string{county, city} {
		if n == "" {
			continue
		}
		if c, ok := division[n]; ok {
			return c
		}
		// 补「市/省/区/县」后缀再试一次
		for _, suf := range []string{"市", "省", "区", "县", "盟", "自治州"} {
			if c, ok := division[n+suf]; ok {
				return c
			}
		}
	}
	// 省级：'内蒙古' → '内蒙古自治区'、'广西' → '广西壮族自治区' 这类只能靠前缀匹配
	if province != "" {
		for name, code := range division {
			if code%10000 == 0 && strings.HasPrefix(name, province) {
				return code
			}
		}
	}
	return 0
}

func provFields(province string) (mmdbtype.Map, string) {
	sub := mmdbtype.Map{"names": mmdbtype.Map{"zh-CN": mmdbtype.String(province)}}
	iso := ""
	if v, ok := provISO[province]; ok {
		iso = v
		sub["iso_code"] = mmdbtype.String(v)
	}
	if v, ok := provEN[province]; ok {
		sub["names"].(mmdbtype.Map)["en"] = mmdbtype.String(v)
	}
	return sub, iso
}

// ---------- 底线索引（用于给扫描段回填 ISP） ----------
//
// 扫描段的 ISP 覆盖率只有 8%，直接覆盖会把底线里的运营商冲成空串。
// 所以把底线也归并成互斥片段，扫描段缺字段时按地址回填。

type fPiece struct {
	s, e *big.Int
	prov string
	isp  string
}

var fPieces []fPiece

func buildFloorIndex(recs []floorRec) {
	type ev struct {
		p   *big.Int
		add bool
		idx int
	}
	raw := make([]floorRec, len(recs))
	copy(raw, recs)
	sort.Slice(raw, func(i, j int) bool {
		si, sj := ipToBig(raw[i].Start), ipToBig(raw[j].Start)
		if c := si.Cmp(sj); c != 0 {
			return c < 0
		}
		return ipToBig(raw[i].End).Cmp(ipToBig(raw[j].End)) > 0
	})
	one := big.NewInt(1)
	evs := make([]ev, 0, len(raw)*2)
	for i := range raw {
		evs = append(evs, ev{ipToBig(raw[i].Start), true, i})
		evs = append(evs, ev{new(big.Int).Add(ipToBig(raw[i].End), one), false, i})
	}
	sort.Slice(evs, func(i, j int) bool {
		if c := evs[i].p.Cmp(evs[j].p); c != 0 {
			return c < 0
		}
		return !evs[i].add && evs[j].add
	})
	active := map[int]bool{}
	inner := func() int {
		best := -1
		for i := range active {
			if best < 0 {
				best = i
				continue
			}
			c := ipToBig(raw[i].Start).Cmp(ipToBig(raw[best].Start))
			if c == 0 {
				c = ipToBig(raw[best].End).Cmp(ipToBig(raw[i].End))
			}
			if c > 0 || (c == 0 && i < best) {
				best = i
			}
		}
		return best
	}
	for k := 0; k < len(evs); {
		p := evs[k].p
		for ; k < len(evs) && evs[k].p.Cmp(p) == 0; k++ {
			if evs[k].add {
				active[evs[k].idx] = true
			} else {
				delete(active, evs[k].idx)
			}
		}
		if k >= len(evs) || len(active) == 0 {
			continue
		}
		bi := inner()
		if bi < 0 {
			continue
		}
		end := new(big.Int).Sub(evs[k].p, one)
		if n := len(fPieces); n > 0 {
			last := &fPieces[n-1]
			if last.prov == raw[bi].Province && last.isp == raw[bi].ISP &&
				new(big.Int).Add(last.e, one).Cmp(p) == 0 {
				last.e = end
				continue
			}
		}
		fPieces = append(fPieces, fPiece{
			s: new(big.Int).Set(p), e: end,
			prov: raw[bi].Province, isp: raw[bi].ISP,
		})
	}
	sort.Slice(fPieces, func(i, j int) bool { return fPieces[i].s.Cmp(fPieces[j].s) < 0 })
	fmt.Printf("底线索引: %d 段 → %d 互斥片段\n", len(raw), len(fPieces))
}

func ipToBig(s string) *big.Int {
	ip := net.ParseIP(s)
	if ip == nil {
		return big.NewInt(0)
	}
	if v4 := ip.To4(); v4 != nil {
		return new(big.Int).SetBytes(v4)
	}
	return new(big.Int).SetBytes(ip.To16())
}

// floorAt 查某个地址落在哪条底线片段里
func floorAt(v *big.Int) (isp, prov string, ok bool) {
	i := sort.Search(len(fPieces), func(i int) bool { return fPieces[i].e.Cmp(v) >= 0 })
	if i < len(fPieces) && fPieces[i].s.Cmp(v) <= 0 {
		return fPieces[i].isp, fPieces[i].prov, true
	}
	return "", "", false
}

// trustedISPSources 扫描段里允许采信 ISP 的源。
//
// 口径：「可信 ISP 只认 teo / whois / ip2locationasn / geoliteasn」。四个里
// 只有 teo 会写进 seg 的 Sources，另外三个各有自己的通道：
//
//	whois          → floorAt（APNIC WHOIS 底线，独立输入）
//	ip2locationasn → lookupASNIP2Loc（按段起始 IP 查组织名）
//	geoliteasn     → lookupASNGeoLite（同上）
//
// 所以这张表只有 teo 一项，不是漏写。360 / bilibili / geocn / ip2region / zx
// 一律不采信：它们自带的 ISP 文本字段是新旧不一的二手快照（GeoCN 本身就是在
// 线 API 的离线快照，ZX 2022 年停更，360 还停在铁通/网通并入之前）。
// 尤其 bilibili：对 BGP / Anycast / 云上 IP 会随意返「移动 / 电信 / 联通」之一，
// 等于随机挂一个家宽运营商，绝不能进 ASN / ISP 投票。scanner 侧已在
// parseBilibiliAnswer 里从源头丢掉它的 ISP，这里再挡一层历史 seg。
var trustedISPSources = map[string]bool{"teo": true}

// ispSrcKey 去掉 source key 的用途后缀（360_county / teo_verify → 360 / teo）。
func ispSrcKey(key string) string {
	if i := strings.IndexByte(key, '_'); i > 0 {
		return key[:i]
	}
	return key
}

// ispFromTrustedSeg 从扫描段的主源 / 陪跑源里挑白名单源的 ISP。
// 陪跑源按 key 排序遍历：map 顺序随机，不排序同一批输入每次会挑到不同的值。
func ispFromTrustedSeg(d segRec) string {
	if trustedISPSources[ispSrcKey(d.Primary.Src)] && d.Primary.ISP != "" {
		return d.Primary.ISP
	}
	keys := make([]string, 0, len(d.Sources))
	for k := range d.Sources {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		g := d.Sources[k]
		if trustedISPSources[ispSrcKey(k)] && g.ISP != "" {
			return g.ISP
		}
	}
	return ""
}

// 两个 ASN 查询器做成函数变量：缺库时直接返回空（只是投票少一票），
// 测试里也能替换成桩函数，不必真去加载 270MB 的 IP2Location BIN。
var lookupASNIP2Loc = func(ip string) string { return "" }
var lookupASNGeoLite = func(ip string) string { return "" }

// ispVotePrio 票数打平时的裁决顺序，沿用 scanner.arbitrate / voteCityByCounty
// 的口径（票数降序 → 源优先级 → 名字字典序），保证同一份输入结果固定。
// 实测 > 路由注册 > 历史注册归属：WHOIS 的 netname 是注册时填的，最容易被
// 地址重组 / 转售覆盖，放最后可以避免平票时又变回「WHOIS 一人说了算」。
var ispVotePrio = map[string]int{
	"teo": 1, "ip2locationasn": 2, "geoliteasn": 3, "whois": 4,
}

func ispVoteRank(src string) int {
	if p, ok := ispVotePrio[src]; ok {
		return p
	}
	return 99
}

// ispBallot 一个可信源投出的票，raw 保留原始文本。四个源对同一家运营商的
// 叫法都不一样（「中国移动」/「移动」/「China Mobile Communications Group
// Co., Ltd.」/「CMNET」），必须先归一成英文标准名才能计到同一个键上。
type ispBallot struct {
	src, raw string
}

// ballotISP 把一张票的原文归一成计票键。
// ASN 两票允许纯英兜底：needle 表认不出的小厂 org 直接以英文原名计票
// （isp 本来就是纯英字段）；TEO / WHOIS 只能命中 needle 表 —— WHOIS 的
// descr 里常有英文地名，让它走兜底会把「Guangdong」这种文本写进 isp。
func ballotISP(b ispBallot) string {
	if b.src == "ip2locationasn" || b.src == "geoliteasn" {
		return ASNOrgToISP(b.raw)
	}
	return CanonicalISP(b.raw)
}

// collectISPBallots 把四张票全收齐，不做任何短路 —— 投票的前提是每张票都到齐。
// 扫描段里除 teo 外的源（bilibili / bilibili_city / 360 / geocn / zx …）一律
// 不产票，由 ispFromTrustedSeg 的白名单挡住，历史 seg 里的老值也算不进来。
// 每个源最多一票：TEO 的 teo / teo_verify / teo_conflict 是同一实测源的不同
// 用途，内部已经由 ispFromTrustedSeg 挑好一个，不重复计票。
// 两个 ASN 库虽然源自同一批注册数据，但记录并不完全相同（实测 1.6% 的
// 位置 ASN 号都不一致），各给一票正好让单库噪声被另一库消掉。
func collectISPBallots(d segRec, start *big.Int, ip string) []ispBallot {
	var out []ispBallot
	if s := ispFromTrustedSeg(d); s != "" {
		out = append(out, ispBallot{src: "teo", raw: s})
	}
	if fi, _, ok := floorAt(start); ok && fi != "" {
		out = append(out, ispBallot{src: "whois", raw: fi})
	}
	if s := lookupASNIP2Loc(ip); s != "" {
		out = append(out, ispBallot{src: "ip2locationasn", raw: s})
	}
	if s := lookupASNGeoLite(ip); s != "" {
		out = append(out, ispBallot{src: "geoliteasn", raw: s})
	}
	return out
}

// pickISP 四个可信源投票选 isp：先归一到同一套英文标准名，票多者胜；
// 平票按 ispVotePrio，再按名字字典序（确定性）。四源全空就留空，不猜。
//
// 原来是「按优先级谁先给非空值谁赢」，WHOIS 一有值就短路，两个 ASN 库
// 根本没机会纠正；而 TEO 已退出 CI，①级通常为空，结果整库 isp 实际由
// 「靠 netname 字符串猜的注册归属」一个人定。改成投票后，两个 ASN 库
// 一致即可盖过 WHOIS 的孤票。
func pickISP(d segRec, start *big.Int, ip string) string {
	counts := map[string]int{}
	bestPrio := map[string]int{}
	for _, b := range collectISPBallots(d, start, ip) {
		name := ballotISP(b)
		if name == "" {
			continue
		}
		counts[name]++
		if rank, ok := bestPrio[name]; !ok || ispVoteRank(b.src) < rank {
			bestPrio[name] = ispVoteRank(b.src)
		}
	}
	if len(counts) == 0 {
		return ""
	}
	names := make([]string, 0, len(counts))
	for n := range counts {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := names[i], names[j]
		if counts[a] != counts[b] {
			return counts[a] > counts[b]
		}
		if bestPrio[a] != bestPrio[b] {
			return bestPrio[a] < bestPrio[b]
		}
		return a < b
	})
	return names[0]
}

func main() {
	floorIn := flag.String("floor", "floor.jsonl", "WHOIS 底线段表")
	segGlob := flag.String("segs", "scanner/seg-*.jsonl", "扫描段表（支持通配）")
	divisionFile := flag.String("division", "dbs/ok_data_level3.csv", "行政区划表（AreaCity ok_data_level3.csv）")
	out := flag.String("out", "CN-LOCATION.mmdb", "输出 mmdb")
	withFloor := flag.Bool("with-floor", true, "是否把底线作为基底一起写入")
	cnMMDB := flag.String("cn-mmdb", "dbs/GeoLite2-City.mmdb", "判国家的库：非中国大陆的扫描段一律丢弃")
	zxPath := flag.String("zx", "dbs/ipv6wry.db", "ZX ipv6wry，给 v6 段补市（省必须一致）")
	geoPath := flag.String("geocn", "dbs/GeoCN.mmdb", "GeoCN 本地库：宽段按 /24 重算区县")
	asnIP2LocPath := flag.String("asn-ip2loc", "dbs/IP2LOCATION-LITE-ASN.IPV6.BIN", "IP2Location LITE ASN：按组织名判运营商")
	asnGeoLitePath := flag.String("asn-geolite", "dbs/GeoLite2-ASN.mmdb", "GeoLite2-ASN：按组织名判运营商")
	prevPath := flag.String("prev", "", "上一版的库（CN-LOCATION 或 LEMON-LOCATION 均可，必须与 -out 不同）：v6 区县蒸馏源。TEO 退出后新扫描基本产不出 v6 县，从上一版把县回收到新版")
	flag.Parse()

	// 蒸馏源与输出同路径 = 自己蒸自己：所有记录都「新版已有」，一条也回收不到，
	// 而且中途还要 truncate 正在读的文件，结果是静默空转。这里直接拦掉。
	if *prevPath != "" {
		absPrev, errPrev := filepath.Abs(*prevPath)
		absOut, errOut := filepath.Abs(*out)
		if errPrev == nil && errOut == nil && strings.EqualFold(filepath.Clean(absPrev), filepath.Clean(absOut)) {
			fmt.Println("::error::-prev 与 -out 指向同一个文件，蒸馏无法生效；请把 -prev 指向上一次的库")
			os.Exit(1)
		}
	}

	// ASN 组织名：两个库都按段起始 IP 单查，返回原始 org（不提前归一）。
	// 小厂 org 要原样参与纯英投票，归一放到 pickISP 里按源统一做。
	// 缺库不致命，只是投票时少一票（查询器默认返回空，不影响构建）。
	if *asnIP2LocPath != "" {
		if db, err := ip2location.OpenDB(*asnIP2LocPath); err == nil {
			defer db.Close()
			lookupASNIP2Loc = func(ip string) string {
				r, err := db.Get_all(ip)
				if err != nil {
					return ""
				}
				return r.As
			}
			fmt.Println("IP2Location ASN 就绪：按组织名判 isp")
		} else {
			fmt.Println("跳过 IP2Location ASN:", err)
		}
	}
	if *asnGeoLitePath != "" {
		if db, err := maxminddb.Open(*asnGeoLitePath); err == nil {
			defer db.Close()
			lookupASNGeoLite = func(ip string) string {
				addr, err := netip.ParseAddr(ip)
				if err != nil {
					return ""
				}
				var rec struct {
					Org string `maxminddb:"autonomous_system_organization"`
				}
				if err := db.Lookup(addr).Decode(&rec); err != nil {
					return ""
				}
				return rec.Org
			}
			fmt.Println("GeoLite2-ASN 就绪：按组织名判 isp")
		} else {
			fmt.Println("跳过 GeoLite2-ASN:", err)
		}
	}

	loadDivision(*divisionFile)
	// loadDivision 已经建好「代码→名称」；不能拿 division（名→码，直辖市被省码遮住）
	// 反推，否则 GeoCN 的北京市记录会在 divName 里查不到 110100，市名直接丢
	divName := codeName

	var geoDB *maxminddb.Reader
	if db, err := maxminddb.Open(*geoPath); err == nil {
		geoDB = db
		defer db.Close()
		fmt.Println("GeoCN 就绪：宽段按 /24 重算区县")
	} else {
		fmt.Println("跳过 GeoCN:", err, "（宽段的县保持原值）")
	}

	var zx *zxDB
	if db, err := openZX(*zxPath); err == nil {
		zx = db
		fmt.Println("ZX 就绪:", db.count, "条")
	} else {
		fmt.Println("跳过 ZX:", err)
	}

	// 非中国大陆的段不写进 CN 库：公告段表里混了微软/台湾等海外段，
	// 这些位置改由 maxmind/ip2location 在世界库那一层补。
	var cnDB *maxminddb.Reader
	if *cnMMDB != "" {
		if db, err := maxminddb.Open(*cnMMDB); err == nil {
			cnDB = db
			defer db.Close()
		} else {
			fmt.Println("跳过国家过滤:", err)
		}
	}
	isCN := func(a string) bool {
		if cnDB == nil {
			return true
		}
		ip := net.ParseIP(a)
		if ip == nil {
			return true
		}
		var rec struct {
			Country struct {
				ISOCode string `maxminddb:"iso_code"`
			} `maxminddb:"country"`
		}
		if err := cnDB.Lookup(netip.MustParseAddr(a)).Decode(&rec); err != nil {
			return true
		}
		return rec.Country.ISOCode == "CN"
	}
	fmt.Println("行政区划:", len(division))

	// 省 ISO 3166-2 代码 + 英文名（与根构建器一致，来自 norm 表）
	for abbr, zh := range ProvinceByAbbr {
		provISO[zh] = abbr
	}
	for en, zh := range ProvinceByEnglish {
		if _, dup := provEN[zh]; !dup {
			provEN[zh] = en
		}
	}

	tree, err := mmdbwriter.New(mmdbwriter.Options{
		DatabaseType:        "cn-ip-location",
		Languages:           []string{"zh-CN", "en"},
		IPVersion:           6,
		DisableIPv4Aliasing: true,
	})
	if err != nil {
		panic(err)
	}

	insertFail := 0
	insert := func(start, end string, rec mmdbtype.Map) int {
		s, e := net.ParseIP(start), net.ParseIP(end)
		n := 0
		for _, ipnet := range rangeToCIDRs(s, e) {
			if err := tree.Insert(ipnet, rec); err == nil {
				n++
			} else {
				insertFail++
			}
		}
		return n
	}

	floorCnt, segCnt := 0, 0

	if *withFloor {
		f, err := os.Open(*floorIn)
		if err != nil {
			panic(err)
		}
		defer f.Close()
		type fItem struct {
			d    floorRec
			span *big.Int
		}
		var recs []fItem
		var rawFloor []floorRec
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			var d floorRec
			if json.Unmarshal(sc.Bytes(), &d) != nil || d.Province == "" || d.Start == "" {
				continue
			}
			recs = append(recs, fItem{d, spanOf(d.Start, d.End)})
			rawFloor = append(rawFloor, d)
		}
		buildFloorIndex(rawFloor)
		// 大段先插、小段后插 → 更具体的段自然覆盖粗段（span 只算一次，避免排序里反复解析 IP）
		sort.Slice(recs, func(i, j int) bool { return recs[i].span.Cmp(recs[j].span) > 0 })
		for _, it := range recs {
			d := it.d
			sub, _ := provFields(d.Province)
			rec := mmdbtype.Map{
				"country": mmdbtype.Map{
					"iso_code": mmdbtype.String("CN"),
					"names":    mmdbtype.Map{"zh-CN": mmdbtype.String("中国"), "en": mmdbtype.String("China")},
				},
				"isp":          mmdbtype.String(d.ISP),
				"subdivisions": mmdbtype.Slice{sub},
			}
			// 直辖市的底线也要带市名：省即市，下游按 city 取值时不该拿空。
			// 这条之前漏了，库里 427 个北京/上海前缀因此没有 city。
			if mc := cityOfMunicipality(d.Province); mc != "" {
				rec["city"] = mmdbtype.Map{"names": mmdbtype.Map{"zh-CN": mmdbtype.String(mc)}}
			}
			// 底线只到省，写省级码让 world 按质心兜底；这是中间产物内部字段
			if code := adcodeOf(d.Province, "", ""); code != 0 {
				rec["division_code"] = mmdbtype.Uint32(code)
			}
			floorCnt += insert(d.Start, d.End, rec)
		}
		fmt.Printf("底线入库: %d 段 → %d CIDR\n", len(recs), floorCnt)
	}

	files, _ := filepath.Glob(*segGlob)
	var segs []segRec
	cityVote, cityVoteMiss := 0, 0
	cityVoteSrc := map[string]int{}
	for _, p := range files {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<22), 1<<22)
		for sc.Scan() {
			var d segRec
			if json.Unmarshal(sc.Bytes(), &d) != nil {
				continue
			}
			if d.Primary.Province == "" || d.Start == "" {
				continue // 无省 = 无归属，不覆盖底线
			}
			// 直辖市补市（省即市），放在所有补录之前：这是逻辑缺失，不是数据缺失
			if d.Primary.City == "" {
				d.Primary.City = cityOfMunicipality(d.Primary.Province)
			}
			// ZX 补录：ipv6wry 的 v6 记录比 bilibili/TEO 覆盖广，但它对运营商大段
			// 常把省份判错（2409:8a20:c6::/48 判成上海、实为江苏宿迁），
			// 所以只在「省一致」时采纳它的市/县，绝不用它改省。
			if zx != nil && d.Primary.City == "" && strings.Contains(d.Start, ":") {
				if addr, err := netip.ParseAddr(d.Start); err == nil {
					if pv, ct, cy, ok := zx.lookup(addr); ok && NormProvince(pv) == d.Primary.Province {
						if ct != "" {
							d.Primary.City = ct
							if !strings.HasSuffix(ct, "市") && !strings.HasSuffix(ct, "州") && !strings.HasSuffix(ct, "盟") {
								d.Primary.City = ct + "市"
							}
							// 第四段偶尔就是市名本身（ipv6wry 的回落写法），
							// 当县写会变成「市落县」：adcode 落市级码、真县也补不进来
							if countyCity[d.Primary.Province+"|"+d.Primary.City] == "" &&
								cy != "" && cy != d.Primary.City && cy != ct {
								d.Primary.County = cy
							}
						}
					}
				}
			}
			// 县名归一 + 投票补市。360 对省直辖县（海南定安/湖北神农架）和地区
			// 直辖县（新疆和田）返回的是「省+县+县」「省+地区+县」，县名脏、市为空。
			// 先把县名收敛成区划表认得的写法，再从陪跑源的市解析里投票——
			// 只有「该市确实下辖这个县」才采用，否则保持市为空（宁缺勿错）。
			d.Primary.County = cleanCounty(d.Primary.County)
			if d.Primary.County != "" && d.Primary.City == "" {
				if c, src := voteCityByCounty(d); c != "" {
					d.Primary.City = c
					cityVote++
					cityVoteSrc[src]++
					if d.Primary.Adcode == 0 || d.Primary.Adcode%10000 == 0 {
						// 省码（和田那条是 650000）在多出市之后一定不对，让它按新市重算
						d.Primary.Adcode = 0
					}
				} else {
					cityVoteMiss++
				}
			}
			// 县字段里装的是地级市名（「深圳市」当县、市为空）：这是「只到市」的
			// 错位。省能对上就把县升级成市（v6 的深圳/阳江/防城港就是这样，
			// 直接丢掉等于白丢市级信息）；省对不上说明整条都不可信，清掉县。
			if d.Primary.County != "" && d.Primary.City == "" {
				if kc := lookupDiv(d.Primary.County); kc != 0 && divLevel(kc) == divtable.City {
					if p := codeName[kc/10000*10000]; NormProvince(p) == d.Primary.Province {
						d.Primary.City = d.Primary.County
					}
					d.Primary.County = ""
				}
			}
			// 县名等于市名是「只到市级」的回落产物（宿迁市/宿迁市），先清掉：
			// 它占着 County 字段会挡住下面从陪跑源取真县。
			// 36.149.123.193 就是踩了这个坑——360 明明给了泗洪县，
			// 但 County 被「宿迁市」占着，回填被跳过，最后又被当假县清空。
			if d.Primary.County != "" && d.Primary.City != "" && d.Primary.County == d.Primary.City {
				d.Primary.County = ""
				if c := adcodeOf(d.Primary.Province, d.Primary.City, ""); c != 0 && d.Primary.Adcode == int(c) {
					d.Primary.Adcode = 0
				}
			}
			// 主源（360/TEO/bilibili）常常只到市，本地 GeoCN 有县的话补上：
			// 省必须一致；市一致或缺省时采用，市名带前缀的（「大理白族自治州大理市」
			// vs 「大理白族自治州」）也算一致。
			// 顺序 geocn → 360：GeoCN 是本地库（稳定、带完整区县），360 只在它没答时兜底。
			for _, srcName := range []string{"geocn", "360"} {
				if d.Primary.County != "" {
					break
				}
				g, ok := d.Sources[srcName]
				// g.County == g.City（360 对「阿勒泰地区」这类会给地区名当县）
				// 和 g.County == 主源市名，都等于没给县，别拿来回填
				if !ok || g.County == "" || g.Province != d.Primary.Province ||
					g.County == g.City || g.County == d.Primary.City {
					continue
				}
				if d.Primary.City == "" || g.City == "" || g.City == d.Primary.City ||
					strings.HasPrefix(d.Primary.City, g.City) || strings.HasPrefix(g.City, d.Primary.City) {
					d.Primary.County = g.County
					if d.Primary.City == "" {
						if c, ok := countyCity[d.Primary.Province+"|"+g.County]; ok && !isPlaceholderDiv(c) {
							d.Primary.City = c
						} else if !isPlaceholderDiv(g.City) {
							d.Primary.City = g.City
						}
					}
				}
			}
			segs = append(segs, d)
		}
		f.Close()
	}
	// 同样先大后小：县/市级的小段最后落，优先保留信息量
	type sItem struct {
		d    segRec
		span *big.Int
	}
	items := make([]sItem, len(segs))
	for i, d := range segs {
		items[i] = sItem{d, spanOf(d.Start, d.End)}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].span.Cmp(items[j].span) > 0 })
	nonCN := 0
	for _, it := range items {
		d := it.d
		if !isCN(d.Start) {
			nonCN++
			continue // 非中国大陆：交给世界库那一层补
		}
		// 纯底线答案（src=floor 且没有市/县）不覆盖：底线记录自带 ISP，覆盖反而丢信息
		if d.Primary.Src == "floor" && d.Primary.City == "" && d.Primary.County == "" {
			continue
		}
		sub, _ := provFields(d.Primary.Province)
		isp := pickISP(d, ipToBig(d.Start), d.Start)
		// 宽于 /24 的段：县只是段代表值（段内常跨 2–6 个区县），按 /24 查 GeoCN 重算
		if pieces, ok := splitByCounty(d, isp, geoDB, divName); ok {
			for _, pc := range pieces {
				segCnt += insert(pc.start.String(), pc.end.String(), pc.rec)
			}
			continue
		}
		rec := mmdbtype.Map{
			"country": mmdbtype.Map{
				"iso_code": mmdbtype.String("CN"),
				"names":    mmdbtype.Map{"zh-CN": mmdbtype.String("中国"), "en": mmdbtype.String("China")},
			},
			"isp":          mmdbtype.String(isp),
			"subdivisions": mmdbtype.Slice{sub},
		}
		// 县名等于市名意味着「只到市级」，区县信息是 GeoCN/360 的市级回落产物
		// （库=广州市/广州市 这种）。留着会被下游当成真区县，县级一致率被拉低，
		// 所以直接丢掉；adcode 若指的就是市码也清掉，让它按市级重算。
		if d.Primary.County != "" && d.Primary.County == d.Primary.City {
			d.Primary.County = ""
			if c := adcodeOf(d.Primary.Province, d.Primary.City, ""); c != 0 && d.Primary.Adcode == int(c) {
				d.Primary.Adcode = 0
			}
		}
		// 县级清洗：① 去掉重复的市名前缀（「大理白族自治州安龙县」→「安龙县」）；
		// ② 县名不属于该市的直接丢掉（「遵义市/贵阳市」「娄底市/长沙市」这类错配），
		// 错县比没县更糟，adcode 一并作废让它按市级重算。
		if d.Primary.County != "" && d.Primary.City != "" {
			if strings.HasPrefix(d.Primary.County, d.Primary.City) && d.Primary.County != d.Primary.City {
				d.Primary.County = strings.TrimPrefix(d.Primary.County, d.Primary.City)
			}
			if kc := adcodeOf(d.Primary.Province, d.Primary.City, ""); kc != 0 && !countyInCity(kc, d.Primary.County) {
				d.Primary.County = ""
				d.Primary.Adcode = 0
			}
		}
		if d.Primary.City != "" {
			rec["city"] = mmdbtype.Map{"names": mmdbtype.Map{"zh-CN": mmdbtype.String(d.Primary.City)}}
		}
		if d.Primary.County != "" {
			rec["district"] = mmdbtype.Map{"names": mmdbtype.Map{"zh-CN": mmdbtype.String(d.Primary.County)}}
		}
		// 区划码写进中间库：优先用扫描段自带的（已按县清洗过），算不出再反查
		code := uint32(d.Primary.Adcode)
		if code == 0 {
			code = adcodeOf(d.Primary.Province, d.Primary.City, d.Primary.County)
		}
		if code != 0 {
			rec["division_code"] = mmdbtype.Uint32(code)
		}
		segCnt += insert(d.Start, d.End, rec)
	}
	fmt.Printf("扫描段入库: %d 段 → %d CIDR（插入失败 %d）\n", len(segs), segCnt, insertFail)
	if cityVote > 0 || cityVoteMiss > 0 {
		var srcs []string
		for k, n := range cityVoteSrc {
			srcs = append(srcs, fmt.Sprintf("%s=%d", k, n))
		}
		sort.Strings(srcs)
		fmt.Printf("有县无市补市: 投票命中 %d（%s）/ 投不出 %d（保持市为空）\n",
			cityVote, strings.Join(srcs, " "), cityVoteMiss)
	}

	fout, err := os.Create(*out)
	if err != nil {
		panic(err)
	}
	if _, err := tree.WriteTo(fout); err != nil {
		panic(err)
	}
	fout.Close()

	// 蒸馏上一版：TEO 退出 CI 后，新扫描的 v6 基本只剩省/市，县级会一代代流失。
	// 把上一版库里「新版没有县、上一版有县」的 v6 前缀回收回来——省必须一致、
	// 市冲突时放弃（宁缺勿错），这是保精度不是覆盖。
	if *prevPath != "" {
		if n := distillPrev(tree, *out, *prevPath); n > 0 {
			// 把蒸馏结果重新落盘
			fout, err := os.Create(*out)
			if err != nil {
				panic(err)
			}
			if _, err := tree.WriteTo(fout); err != nil {
				panic(err)
			}
			fout.Close()
			fmt.Printf("蒸馏上一版 v6 区县: %d 个前缀\n", n)
		} else {
			fmt.Println("蒸馏上一版: 没有可回收的 v6 区县")
		}
	}

	st, _ := os.Stat(*out)
	fmt.Printf("%s 完成: %.2f MB\n", *out, float64(st.Size())/1048576)
}

// mergeRec merge 自产记录的读取视图（与扫描段入库时构造的字段一一对应）
type mergeRec struct {
	Country struct {
		ISOCode string            `maxminddb:"iso_code"`
		Names   map[string]string `maxminddb:"names"`
	} `maxminddb:"country"`
	Subdivisions []struct {
		ISOCode string            `maxminddb:"iso_code"`
		Names   map[string]string `maxminddb:"names"`
	} `maxminddb:"subdivisions"`
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
	District struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"district"`
	// division_code 是构建期内部索引：从上一版库读来校验县归属，
	// 也会随 recToMap 写回中间库；world 产出终库时剥掉。
	DivisionCode uint32 `maxminddb:"division_code"`
	ISP          string `maxminddb:"isp"`
}

// zhName 记录取名：zh-CN 优先，en 兜底
func zhName(m map[string]string) string {
	if v, ok := m["zh-CN"]; ok && v != "" {
		return v
	}
	return m["en"]
}

// prefixMid v6 前缀的中点地址（用于到上一版库里查同一位置的记录）
func prefixMid(p netip.Prefix) netip.Addr {
	addr := p.Addr().As16()
	bit := p.Bits()
	if bit >= 128 {
		return netip.AddrFrom16(addr)
	}
	addr[bit/8] |= 1 << (7 - uint(bit)%8) // 置位中点所在的那个 bit
	return netip.AddrFrom16(addr)
}

// prefixToIPNet netip.Prefix → *net.IPNet（全部按 v6 处理，本函数只喂 v6）
func prefixToIPNet(p netip.Prefix) *net.IPNet {
	b := p.Addr().As16()
	return &net.IPNet{IP: net.IP(b[:]), Mask: net.CIDRMask(p.Bits(), 128)}
}

// recToMap mergeRec → 写库记录（与扫描段入库的构造保持一致）
func recToMap(m mergeRec) mmdbtype.Map {
	rec := mmdbtype.Map{
		"country": mmdbtype.Map{
			"iso_code": mmdbtype.String(m.Country.ISOCode),
			"names":    mmdbtype.Map{"zh-CN": mmdbtype.String(zhName(m.Country.Names)), "en": mmdbtype.String(m.Country.Names["en"])},
		},
		"isp": mmdbtype.String(m.ISP),
	}
	if len(m.Subdivisions) > 0 {
		sub := mmdbtype.Map{"names": mmdbtype.Map{"zh-CN": mmdbtype.String(zhName(m.Subdivisions[0].Names)), "en": mmdbtype.String(m.Subdivisions[0].Names["en"])}}
		if m.Subdivisions[0].ISOCode != "" {
			sub["iso_code"] = mmdbtype.String(m.Subdivisions[0].ISOCode)
		}
		rec["subdivisions"] = mmdbtype.Slice{sub}
	}
	if c := zhName(m.City.Names); c != "" {
		rec["city"] = mmdbtype.Map{"names": mmdbtype.Map{"zh-CN": mmdbtype.String(c)}}
	}
	if d := zhName(m.District.Names); d != "" {
		rec["district"] = mmdbtype.Map{"names": mmdbtype.Map{"zh-CN": mmdbtype.String(d)}}
	}
	// v6 蒸馏出来的段也要带码，否则 world 给这些段挂不上境内坐标
	if m.DivisionCode != 0 {
		rec["division_code"] = mmdbtype.Uint32(m.DivisionCode)
	}
	return rec
}

// distillPrev 从上一版库回收 v6 区县，返回回收的前缀数。
//
// 遍历方向是「上一版」而非新版：上一版有县的 v6 前缀就那几千个（TEO 时期的存量），
// 逐个拿出来，到新版里查同一位置的基底记录，把县（必要时连同市/区划码）补上，
// 按上一版的前缀粒度插回树里——新版叶子更粗时，插入会自然把带县的子段切出来。
//
// 安全闸门：
//   - 新版该位置已有县 → 不碰
//   - 省对不上 → 放弃（上一版的县不能挂到别的省）
//   - 两版市都有但冲突 → 放弃（宁缺勿错）
func distillPrev(tree *mmdbwriter.Tree, outPath, prevPath string) int {
	newDB, err := maxminddb.Open(outPath)
	if err != nil {
		fmt.Println("蒸馏: 打不开新版库:", err)
		return 0
	}
	defer newDB.Close()
	prevDB, err := maxminddb.Open(prevPath)
	if err != nil {
		fmt.Println("蒸馏: 打不开上一版库:", err)
		return 0
	}
	defer prevDB.Close()

	n := 0
	var cLeaf, cNotCN, cNoCounty, cNewErr, cNewEmpty, cNotCNNew, cHasCounty, cProvMismatch, cCityMismatch, cInserted int
	var cDist, cCityUnknown, cCountyInvalid, cInsertFail int
	for res := range prevDB.Networks() {
		pfx := res.Prefix()
		if pfx.Addr().Is4() {
			continue // 只蒸馏 v6：v4 有 360 撑着，不需要抢救
		}
		cLeaf++
		var p mergeRec
		if res.Decode(&p) != nil {
			continue
		}
		if p.Country.ISOCode != "CN" {
			cNotCN++
			continue
		}
		if zhName(p.District.Names) == "" {
			cNoCounty++
			continue // 上一版这条就没县
		}
		if len(p.Subdivisions) == 0 {
			cNoCounty++
			continue
		}
		cDist++ // 上一版真正带县、可参与回收的 v6 前缀

		// 新版同位置的基底记录
		lookup := newDB.Lookup(prefixMid(pfx))
		var rec mergeRec
		if !lookup.Found() {
			// 新版这里完全没数据（floor 覆盖不到的 v6 区域）：整条从上一版搬。
			// 能走到这的记录都是 CN+省+县齐全的，直接落地。
			// 这里补一道归属校验：县必须落在它自己那个市下，否则上一版的脏数据
			// 就会被原样带进新版（蒸馏不做清洗就等于绕过主线的县名清洗）。
			if len(division) > 0 {
				if cityCode := lookupDiv(zhName(p.City.Names)); cityCode != 0 &&
					!countyInCity(cityCode, zhName(p.District.Names)) {
					cCountyInvalid++
					continue
				}
			}
			if err := tree.Insert(prefixToIPNet(pfx), recToMap(p)); err != nil {
				cInsertFail++
				continue
			}
			n++
			cNewEmpty++
			continue
		}
		if err := lookup.Decode(&rec); err != nil {
			cNewErr++
			continue
		}
		if rec.Country.ISOCode != "CN" {
			cNotCNNew++
			continue
		}
		if zhName(rec.District.Names) != "" {
			cHasCounty++
			continue // 新版自己就有县，不碰
		}
		if len(rec.Subdivisions) == 0 || zhName(rec.Subdivisions[0].Names) != zhName(p.Subdivisions[0].Names) {
			cProvMismatch++
			continue // 省对不上：上一版的县不能挂到别的省
		}
		prov := zhName(rec.Subdivisions[0].Names)
		county := zhName(p.District.Names)
		newCity, prevCity := zhName(rec.City.Names), zhName(p.City.Names)
		if prevCity == "" {
			// 上一版自己就缺市：县到底属于哪个市无从确认。
			// 以前这里会把县直接挂到新版的市上，实测能造出「深圳市 / 天河区」这种错县，
			// 现在按「宁缺勿错」放弃。
			cCityUnknown++
			continue
		}
		if newCity != "" && newCity != prevCity {
			cCityMismatch++
			continue // 市冲突：宁缺勿错
		}

		m := rec
		m.District = p.District
		finalCity := newCity
		if finalCity == "" {
			m.City = p.City // 新版连市都没有：市和县一起从上一版搬，两者自洽
			finalCity = prevCity
		}
		// 区划码按「省-市-县」重算：新版这里通常带的是市码（实测 82.7% 的
		// 「有市无县」记录都带市码），直接沿用会出现「县名 + 市码」，
		// 下游按 adcode 查坐标会落在市驻地而不是县驻地。
		code, ok := distillAdcode(prov, finalCity, county, m.DivisionCode, p.DivisionCode)
		if !ok {
			cCountyInvalid++
			continue // 县不属于该市
		}
		m.DivisionCode = code
		if err := tree.Insert(prefixToIPNet(pfx), recToMap(m)); err != nil {
			cInsertFail++
			continue
		}
		n++
		cInserted++
	}
	fmt.Printf("蒸馏明细: 上一版 v6 叶 %d（带县 %d）/ 无县 %d / 非CN %d / 新版空位 %d / 新版查错 %d / 新版非CN %d / 新版已有县 %d / 省不符 %d / 市冲突 %d / 上一版无市 %d / 县不在该市 %d / 补县 %d / 整条搬运 %d / 插入失败 %d\n",
		cLeaf, cDist, cNoCounty, cNotCN, cNewEmpty, cNewErr, cNotCNNew, cHasCounty, cProvMismatch, cCityMismatch, cCityUnknown, cCountyInvalid, cInserted, cNewEmpty, cInsertFail)
	if cDist == 0 {
		// 源库里一条带县的 v6 都没有：要么只含 WHOIS 底线，要么这次的源拿错了。
		// 这一代不会再补进任何 v6 县，得让人在日志里看见。
		fmt.Println("::warning::蒸馏源里没有任何带县的 v6 前缀，源库可能只含 WHOIS 底线（本轮补不进 v6 县）")
	}
	return n
}

// distillAdcode 给「补来的县」重算区划码，并顺带校验县是否在该市下。
//
// 返回 (码, 是否采纳)：
//   - 区划表不可用 → 沿用新版原码（本地无区划表时不做校验，保持老行为）
//   - 城市对不上表 → 沿用新版原码，不拿上一版的码硬顶（避免跨市串码）
//   - 县不在该市下 → 放弃这条记录（宁缺勿错）
//   - 正常 → 返回按「省-市-县」算出的县码
func distillAdcode(prov, city, county string, newCode, prevCode uint32) (uint32, bool) {
	if county == "" || len(division) == 0 {
		if newCode != 0 {
			return newCode, true
		}
		return prevCode, true
	}
	cityCode := lookupDiv(city)
	if cityCode == 0 {
		if newCode != 0 {
			return newCode, true
		}
		return prevCode, true
	}
	if !countyInCity(cityCode, county) {
		return 0, false
	}
	if code := adcodeOf(prov, city, county); code != 0 {
		return code, true
	}
	if newCode != 0 {
		return newCode, true
	}
	return prevCode, true
}

// spanOf 地址跨度（用于排序，v4/v6 各自按自身数值比较即可）
func spanOf(start, end string) *big.Int {
	s, e := net.ParseIP(start), net.ParseIP(end)
	if s == nil || e == nil {
		return big.NewInt(0)
	}
	if s.To4() != nil && e.To4() != nil {
		s, e = s.To4(), e.To4()
	} else {
		s, e = s.To16(), e.To16()
	}
	d := new(big.Int).Sub(new(big.Int).SetBytes(e), new(big.Int).SetBytes(s))
	return d
}
