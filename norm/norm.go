// normalize.go —— 多源答案归一化：确定性映射，无猜测
package norm

import (
	"regexp"
	"strings"
)

var suffixRe = regexp.MustCompile(`(维吾尔|壮族|回族)?自治区$|(省|市|盟)$`)

// NormProvince 省级归一：剥后缀 + 别名表 → 标准名（北京/江苏/内蒙古…），未命中返回空
func NormProvince(s string) string {
	if s == "" {
		return ""
	}
	s = strings.TrimSpace(s)
	if p, ok := ProvinceByEnglish[s]; ok {
		return p
	}
	stripped := suffixRe.ReplaceAllString(s, "")
	if p, ok := ProvinceFull[stripped]; ok {
		return p
	}
	if p, ok := ProvinceByAbbr[stripped]; ok {
		return p
	}
	// 含省名的长串（如 "中国 江苏省 宿迁市"）
	for full, p := range ProvinceFull {
		if strings.Contains(s, full) {
			return p
		}
	}
	for en, p := range ProvinceByEnglish {
		if strings.Contains(s, en) {
			return p
		}
	}
	return ""
}

var ispAlias = []struct{ needle, norm string }{
	// 铁通（AS9394）2008 年并入中国移动，TEO 现在仍会返「中国铁通」。
	// 不收进别名表时 parseTEORegion 会把它丢进 Extra，这张 TEO 的 ISP 票就没了。
	{"铁通", "移动"}, {"CHINATIETONG", "移动"}, {"TIETONG", "移动"},
	{"移动", "移动"}, {"CMCC", "移动"}, {"China Mobile", "移动"},
	// 不放裸 "Telecom"：Korea Telecom / British Telecom 都会命中。
	// 国内源给的是中文或 China 前缀全称，不需要这条。
	{"电信", "电信"}, {"China Telecom", "电信"}, {"CHINANET", "电信"},
	{"联通", "联通"}, {"China Unicom", "联通"}, {"UNICOM", "联通"},
	{"教育网", "教育网"}, {"CERNET", "教育网"},
	{"鹏博士", "鹏博士"}, {"长城宽带", "鹏博士"}, {"DRPENG", "鹏博士"},
	{"华数", "华数"}, {"WASU", "华数"},
	{"广电", "广电"},
	{"阿里", "阿里云"}, {"ALIYUN", "阿里云"}, {"ALISOFT", "阿里云"},
	{"腾讯", "腾讯云"}, {"TENCENT", "腾讯云"},
	{"华为", "华为云"}, {"HUAWEI", "华为云"},
	{"百度", "百度云"}, {"BAIDU", "百度云"},
	{"京东", "京东云"}, {"快手", "快手"}, {"字节", "字节云"}, {"火山", "字节云"},
}

// squash 去除所有非字母数字字符并转大写（Dr.Peng → DRPENG）
func squash(s string) string {
	var b strings.Builder
	for _, c := range strings.ToUpper(s) {
		if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c > 127 {
			b.WriteRune(c)
		}
	}
	return b.String()
}

// NormISP 运营商归一：别名表顺序匹配（TEO / 360 / ZX / ip2region 的 ISP 字段）。
//
// 与 CanonicalISP 共用同一套词首锚定，别再用「压扁后裸 Contains」：
//   "Jinhua Weian"   → JINHUAWEIAN 含 HUAWEI  → 曾被判成「华为云」
//   "Obaid Ullah"    → ...BAIDU...             → 曾被判成「百度云」
//   "Naradhiwas Uni" → ...WASU...              → 曾被判成「华数」
// 这类误判发生在扫描阶段、会直接固化进段表，后面 merge 再怎么归一都救不回来，
// 只能重扫。认不出就留空，让 parseTEORegion 把原文放进 Extra，绝不瞎猜。
func NormISP(s string) string {
	if s == "" {
		return ""
	}
	sq, starts := squashWithStarts(s)
	for _, a := range ispAlias {
		n := squash(a.needle)
		if n != "" && needleHits(n, sq, starts) {
			return a.norm
		}
	}
	return ""
}

var municipality = map[string]bool{"北京": true, "天津": true, "上海": true, "重庆": true}

// foldDupPlace 折叠自我重复的地名。
// 360 对「省直辖县级行政区」返回的是「省+县+县」拼两遍（实测
// "海南省定安县定安县"、"湖北省神农架林区神农架林区"），对折相等就取一半。
func foldDupPlace(s string) string {
	r := []rune(s)
	if n := len(r); n >= 4 && n%2 == 0 && string(r[:n/2]) == string(r[n/2:]) {
		return string(r[:n/2])
	}
	return s
}

// Parse360Region 解析 360 /IPQuery/ipquery 的 data："江苏省宿迁市泗洪县	移动"
//
// 360 的写法很不规整，踩过的三类：
//
//	「新疆和田地区和田县」  省没「省」字、第三级是「地区」⇒ 整串曾落进县字段
//	「海南省定安县定安县」  省直辖县自我重复（foldDupPlace 折叠）
//	「湖北省神农架林区神农架林区」
//
// 所以顺序必须是：先切省（全称前缀 / 「省」字 / 简称前缀）→ 再按「市/地区/州/盟」
// 切市 → 剩下的才是县。**市名绝不能落到县字段**：下游靠「县是否为空」判断精度，
// 县里塞个市名会让 adcode 落成市级码，还会挡住真县回填。
func Parse360Region(data string) (province, city, county, isp string) {
	seg := strings.SplitN(data, "	", 2)
	region := strings.TrimSpace(seg[0])
	if len(seg) == 2 {
		isp = NormISP(strings.TrimSpace(seg[1]))
	}
	rest := region
	// 自治区全称前缀
	arPrefix := map[string]string{
		"内蒙古自治区": "内蒙古", "广西壮族自治区": "广西", "宁夏回族自治区": "宁夏",
		"新疆维吾尔自治区": "新疆", "西藏自治区": "西藏",
	}
	for full, p := range arPrefix {
		if strings.HasPrefix(rest, full) {
			province, rest = p, rest[len(full):]
			break
		}
	}
	// 省
	if i := strings.Index(rest, "省"); i > 0 {
		province, rest = rest[:i], rest[i+3:]
	}
	// 直辖市："上海市浦东新区" → 省=上海 市=上海
	for m := range municipality {
		if strings.HasPrefix(rest, m+"市") {
			province, city, rest = m, m+"市", rest[len(m)+3:]
			break
		}
	}
	// 省级后缀缺失：「新疆和田地区和田县」没有「省」也没有自治区全称，
	// 按简称取最长前缀切掉，否则省名会一直留到县字段里
	if province == "" {
		if p, n := longestProvincePrefix(rest); n > 0 {
			province, rest = p, rest[n:]
		}
	}
	// 市 / 地区 / 州 / 盟：取最先出现的那个（「和田地区和田县」先切地区）。
	// 位置 0 的不算——那是「市中区」「市辖区」这类区县名。
	if province != "" && rest != "" && city == "" {
		if i, n := firstDivSuffix(rest); i > 0 {
			city, rest = rest[:i+n], rest[i+n:]
		}
	}
	// 直辖市名重复一遍（「上海市上海市浦东新区」）
	if city != "" && strings.HasPrefix(rest, city) {
		if rest == city && !municipality[province] {
			// 「海南省万宁市万宁市」「湖北省潜江市潜江市」：重复的是县级市名，
			// 前面那个不是地级市。省直辖县级市没有地级层，市字段必须让出来，
			// 否则「万宁市」会当地级市写进库，下游按地级市查表直接落空。
			city, rest = "", city
		} else {
			rest = rest[len(city):]
		}
	}
	// 县/区/旗，以及县级市（「江苏省徐州市新沂市」的「新沂市」）
	if strings.HasSuffix(rest, "县") || strings.HasSuffix(rest, "区") ||
		strings.HasSuffix(rest, "旗") || strings.HasSuffix(rest, "市") {
		county = foldDupPlace(rest)
	}
	// 县字段里又是市名 = 「市落县」的回落产物，不是区县，直接丢
	if county != "" && county == city {
		county = ""
	}
	// 直辖市还有第三种写法：「重庆城区」「重庆郊县」——360 把片区当区返回。
	// 这类词不是区县名（汕尾市城区才是真的），直辖市的片区一律丢掉，
	// 否则会写出 County="城区"、division_code 落成省级码 500000。
	if county != "" && municipality[province] {
		switch county {
		case "城区", "郊县", "市辖区", "市区", "市":
			county = ""
		}
	}
	if province == "" {
		province = NormProvince(region)
		if province == "" {
			return "", "", "", isp
		}
		// 兜底认出的省没切过前缀 ⇒ 后面几级不可信，宁缺勿错只留省
		return province, "", "", isp
	}
	// 非中国一级行政区（外国名等）不算省，整条降级为无省级
	if _, ok := ProvinceFull[province]; !ok {
		return "", "", "", isp
	}
	if municipality[province] && city == "" {
		city = province + "市"
	}
	return province, city, county, isp
}

// longestProvincePrefix 从头部切出省级简称（「新疆和田…」→ 新疆 / 5 字节）。
// 取最长匹配，避免「海南」抢走「海南藏族自治州」之外的更短写法。
func longestProvincePrefix(rest string) (string, int) {
	best, bestN := "", 0
	for full, p := range ProvinceFull {
		if len(full) > bestN && strings.HasPrefix(rest, full) {
			best, bestN = p, len(full)
		}
	}
	return best, bestN
}

// firstDivSuffix 找 rest 里最先出现的第三级区划后缀（市/地区/自治州/州/盟），
// 返回其后缀起始下标与字节长度；下标 0 不算（「市中区」「市辖区」是区县名）。
//
// 「州」要单独防一手：广州市 / 苏州市 / 杭州市 里的「州」在「市」之前，
// 按「最早出现」会切出「广州」+「市」。所以「州」后面紧跟「市」的不算后缀；
// 「XX自治州」「阿坝州汶川县」这种才是真的第三级。
func firstDivSuffix(rest string) (int, int) {
	bestI, bestN := -1, 0
	for _, suf := range []string{"市", "地区", "自治州", "州", "盟"} {
		i := strings.Index(rest, suf)
		if i <= 0 {
			continue
		}
		if suf == "州" && strings.HasPrefix(rest[i+len(suf):], "市") {
			continue // 「广州」+「市」，不是州级
		}
		if bestI < 0 || i < bestI || (i == bestI && len(suf) > bestN) {
			bestI, bestN = i, len(suf)
		}
	}
	return bestI, bestN
}

// ParseIP2Region 解析 ip2region 结果串，v4/v6 布局不同：
//
//	v4: "国家|区域|省|市|运营商"     例：中国|0|江苏省|宿迁市|移动
//	v6: "国家|省|市|运营商|ISO"      例：中国|江苏省|盐城市|移动|CN
//
// 早期按 v4 布局硬编码，导致 v6 里「运营商」被当成市（"移动市"）、ISO 被当成运营商、
// 省名还常取到城市名而返回空 —— v6 段大面积误判成北京就是这条引起的。
func ParseIP2Region(s string) (province, city, isp string) {
	p := strings.Split(s, "|")
	if len(p) < 4 {
		return "", "", ""
	}
	provIdx, cityIdx, ispIdx := 2, 3, 4
	// v6 布局：最后一段是 2 位国家级 ISO 码
	if len(p) >= 5 && len(p[4]) == 2 && strings.EqualFold(p[4], "CN") {
		provIdx, cityIdx, ispIdx = 1, 2, 3
	}
	if ispIdx < len(p) {
		isp = NormISP(p[ispIdx])
	}
	province = NormProvince(p[provIdx])
	// 城市守卫：全国性网络（教育网/骨干网）的"城市"是垃圾值，不落市字段
	if province != "" && cityIdx < len(p) && p[cityIdx] != "" && p[cityIdx] != "0" &&
		!strings.Contains(p[cityIdx], "教育") && !strings.Contains(p[cityIdx], "中国") &&
		!strings.Contains(p[cityIdx], "骨干") && !strings.Contains(p[cityIdx], "移动") &&
		!strings.Contains(p[cityIdx], "联通") && !strings.Contains(p[cityIdx], "电信") &&
		!strings.Contains(p[cityIdx], "铁通") && !strings.Contains(p[cityIdx], "广电网") {
		city = p[cityIdx]
		if !strings.HasSuffix(city, "市") && !strings.HasSuffix(city, "盟") && !strings.HasSuffix(city, "州") {
			city += "市"
		}
	}
	return province, city, isp
}
