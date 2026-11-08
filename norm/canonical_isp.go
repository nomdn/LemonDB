package norm

import "strings"

// CanonicalISP 把任意来源的运营商文本归一成一套英文标准名，供多源投票计票。
//
// isp 字段统一纯英：TEO 给「中国移动」、WHOIS 给「移动」、IP2Location 给
// 「China Mobile Communications Group Co., Ltd.」、GeoLite2 给「CMNET」，
// 四种叫法都必须落到 China Mobile 这一个键上，否则「四票都投移动」会被算成
// 四个不同运营商。实测两个 ASN 库里电信有 82 种写法、移动 18 种、联通 24 种。
//
// 标准名用英文还有个好处：needle 表认不出的小厂 ASN（Amazon.com、United
// States DOD、Korea Telecom…）可以直接把 org 原文当 isp，不必硬翻成中文，
// 也不会出现中英混排。纯英兜底放在 ASNOrgToISP 里，只对 ASN 两票生效 ——
// WHOIS 的 descr 里常有英文地名，不能让它借这条兜底混进 isp。
//
// 与 NormISP 的区别：NormISP 是解析单源文本用的宽松别名表；这里是有序规则表，
// 专门处理投票场景的两个坑：
//  1. 「China Netcom」（老网通，已并入联通）压扁后是 CHINANETCOM，含 CHINANET，
//     不先拦会被误判成电信；
//  2. 不能用裸 "EDU" 三字母子串 —— descr 里的 "Shenzhen Education City Network"
//     会把电信段误判成教育网，改用 CERNET / CHINAEDUCATION 这类完整 needle；
//  3. 不能用裸 "TELECOM" / "NETCOM" —— Korea Telecom、British Telecom、
//     "Arabian Internet & Communications"（压扁后含 NETCOM）都会被误判成
//     中国电信 / 中国联通；省公司写法改用文件末尾的「中国省名前缀」规则兜底。
//  4. 压扁后不能用裸 Contains —— "Jinhua Weian" → JINHUAWEIAN 里含 HUAWEI，
//     "ACM Networks" → ACMNETWORKS 里含 CMNET。短 needle 会从别的词中间起跳，
//     把一家浙江 IDC 判成华为云、把海外公司判成中国移动。这是系统性漏洞：
//     实测 75591 个真实 ASN org，HUAWEI 9 条错 1 条、CMNET 8 条错 8 条、
//     EDUCATIONANDRESEARCH 8 条错 7 条。解法见 squashWithStarts ——
//     ASCII needle 一律锚定词首，不再允许词中起跳。
//
// needle 按「先特例、后通用、同族长词优先」排列，命中第一条即返回；
// norm 为空串表示「明确不认该写法」，直接留空、不再看后面的规则。
var ispCanonicalNeedles = []struct{ needle, norm string }{
	// 特例：老网通必须先于 CHINANET；"China Networks Inter-Exchange" 压扁后
	// 同样以 CHINANET 开头，但它不是中国电信。
	{"CHINANETWORKS", ""},
	{"CHINANETCOM", "China Unicom"},

	// 三大运营商（放在教育网和云厂商之前：企业专线 descr 里常同时出现地名/教育字样）
	// 不放裸 TELECOM / NETCOM：海外运营商和 "INTERNETCOMMUNICATIONS" 都会误命中。
	{"CHINANET", "China Telecom"},
	{"CHINATELECOM", "China Telecom"},
	{"电信", "China Telecom"},
	{"UNICOM", "China Unicom"},
	{"CHINAUNICOM", "China Unicom"},
	{"联通", "China Unicom"},
	{"CMNET", "China Mobile"},
	{"CMCC", "China Mobile"},
	{"CHINAMOBILE", "China Mobile"},
	// 铁通已并入移动，TEO / WHOIS 的老写法要能和其它源投到同一张票上
	{"CHINATIETONG", "China Mobile"},
	{"TIETONG", "China Mobile"},
	{"铁通", "China Mobile"},
	{"移动", "China Mobile"},

	// 教育网：只用完整词，不收裸 EDU
	{"CERNET", "CERNET"},
	{"CHINAEDUCATION", "CERNET"},
	// 只认带 China 前缀的全称：裸 "Education and Research Network" 在
	// 布隆迪 / 坦桑尼亚 / 南非 / 印度的国家科研网里都出现，不是中国教育网。
	{"CHINAEDUCATIONANDRESEARCH", "CERNET"},
	{"CHINANEXTGENERATIONINTERNET", "CERNET"},
	{"中国教育和科研", "CERNET"},
	{"教育网", "CERNET"},

	// 云 / IDC
	{"ALIBABA", "Alibaba Cloud"},
	{"ALICLOUD", "Alibaba Cloud"},
	{"ALIYUN", "Alibaba Cloud"},
	{"ALISOFT", "Alibaba Cloud"},
	{"TAOBAO", "Alibaba Cloud"},
	{"ALIPAY", "Alibaba Cloud"},
	{"阿里", "Alibaba Cloud"},
	{"TENCENT", "Tencent Cloud"},
	{"腾讯", "Tencent Cloud"},
	// HUAWEI 只有 6 个字母，曾把 "Jinhua Weian" 判成华为云；靠词首锚定挡住，
	// 不要再退回裸 Contains（见文件头第 4 条）。
	{"HUAWEI", "Huawei Cloud"},
	{"华为", "Huawei Cloud"},
	{"BAIDU", "Baidu Cloud"},
	{"百度", "Baidu Cloud"},
	{"BYTEDANCE", "Volcano Engine"},
	{"VOLCENGINE", "Volcano Engine"},
	{"VOLCANOENGINE", "Volcano Engine"}, // Beijing Volcano Engine Technology Co., Ltd.
	{"字节", "Volcano Engine"},
	{"火山", "Volcano Engine"},
	{"JINGDONG", "JD Cloud"},
	{"JDCLOUD", "JD Cloud"},
	{"京东", "JD Cloud"},
	{"KUAISHOU", "Kuaishou"},
	{"快手", "Kuaishou"},

	// 宽带 / 广电
	{"DRPENG", "Dr. Peng"},
	{"GREATWALLBROADBAND", "Dr. Peng"},
	{"长城宽带", "Dr. Peng"},
	{"鹏博士", "Dr. Peng"},
	{"WASU", "Wasu"},
	{"HUASHU", "Wasu"},
	{"华数", "Wasu"},
	{"CHINABROADCASTING", "China Broadnet"},
	{"CHINABROADNET", "China Broadnet"},
	{"中国广电", "China Broadnet"},
	{"广电", "China Broadnet"},
}

// ispCanonicalRejects 真实数据里确认「压扁后含 needle、但不是该运营商」的写法。
// 词首锚定还剩两个死角：needle 恰好由两个短词拼成（"CM Net Servicos" →
// CMNETSERVICOS，CM 本身就是词首），以及中文 needle 落在别的词里（中文没有
// 词边界）。新增条目必须来自全量 ASN org 审计（tools/ispnorm_audit.go 同款），
// 别凭想象加。
var ispCanonicalRejects = []string{
	"CMNETSERVICOS", // "CM Net Servicos de Comunicacao Multimidia LTDA"（巴西）
	"阿里山",       // 含「阿里」，是山名不是阿里云
}

// squashWithStarts 与 squash 同一套压扁规则，额外记下每个「词首」在压扁串里
// 的字节下标。压扁不能回滚（"China Telecom" 必须还能拼成 CHINATELECOM），
// 所以只要求 ASCII needle 从一个词首起跳：跨词拼接仍认得，从别人名字中间
// 起跳的假命中一律不认。
func squashWithStarts(s string) (string, []int) {
	var b strings.Builder
	var starts []int
	inWord := false
	for _, c := range strings.ToUpper(s) {
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c > 127) {
			inWord = false
			continue
		}
		if !inWord {
			starts = append(starts, b.Len())
			inWord = true
		}
		b.WriteRune(c)
	}
	return b.String(), starts
}

// needleHits 命中判定。含中文的 needle 保持子串语义（"中国移动" 里的
//「移动」必须能认出，中文没有词边界）；纯 ASCII needle 必须对齐某个词首。
func needleHits(needle, sq string, starts []int) bool {
	for _, r := range needle {
		if r > 127 {
			return strings.Contains(sq, needle)
		}
	}
	for _, st := range starts {
		if strings.HasPrefix(sq[st:], needle) {
			return true
		}
	}
	return false
}

// ispProvincePrefixes 中国省名拼音（压扁后），只用来认省公司写法。
var ispProvincePrefixes = func() []string {
	out := make([]string, 0, len(ProvinceByEnglish))
	for p := range ProvinceByEnglish {
		out = append(out, squash(p))
	}
	return out
}()

// CanonicalISP 归一运营商；认不出就返回空，让上层继续试别的源，绝不瞎猜。
// 对已经是英文标准名的输入（China Telecom / CERNET / Alibaba Cloud…）幂等。
func CanonicalISP(s string) string {
	if s == "" || s == "-" || strings.HasPrefix(s, "This parameter is unavailable") {
		return ""
	}
	sq, starts := squashWithStarts(s)
	if sq == "" {
		return ""
	}
	for _, bad := range ispCanonicalRejects {
		if strings.Contains(sq, bad) {
			return ""
		}
	}
	for _, n := range ispCanonicalNeedles {
		if needleHits(n.needle, sq, starts) {
			return n.norm
		}
	}
	// 省公司写法：「<省名> Telecom」「<省名> Mobile Communication …」，不带 China
	// 前缀，上面的 needle 一条都命中不了（实测移动省公司 246 次全漏）。
	// 必须以中国省名拼音开头才认，避免把 Korea Telecom、"Mobile Communication
	// Company of Iran" 也当成中国电信 / 中国移动。
	for _, p := range ispProvincePrefixes {
		if !strings.HasPrefix(sq, p) {
			continue
		}
		if strings.Contains(sq, "TELECOM") {
			return "China Telecom"
		}
		if strings.Contains(sq, "MOBILECOMM") {
			return "China Mobile"
		}
		break
	}
	return ""
}

// CleanOrgName 清洗 ASN 组织名：needle 表认不出的纯英文主体直接作为 isp，
// 不再留空。isp 统一纯英后，Korea Telecom / United States DOD / Amazon.com
// 这类英文注册名本身就是有效值，硬翻成中文才会引入噪声。
// 非 ASCII（中文地名、旧库残留的中文 ISP 文本）、占位串、超长 descr 一律丢弃。
func CleanOrgName(s string) string {
	s = strings.TrimSpace(strings.Join(strings.Fields(s), " "))
	if s == "" || s == "-" || len(s) > 96 || strings.HasPrefix(s, "This parameter is unavailable") {
		return ""
	}
	for _, r := range s {
		if r > 127 {
			return ""
		}
	}
	return s
}
