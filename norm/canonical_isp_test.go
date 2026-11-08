package norm

import (
	"strings"
	"testing"
)

// 四个可信源对同一家运营商的叫法都不一样，必须全部归一到同一个英文标准名，
// 否则投票会把「四票都投移动」算成四个不同运营商。
func TestCanonicalISPAlignment(t *testing.T) {
	cases := []struct {
		src, raw, want string
	}{
		// 移动
		{"teo", "中国移动", "China Mobile"},
		{"whois", "移动", "China Mobile"},
		{"ip2locationasn", "China Mobile Communications Group Co., Ltd.", "China Mobile"},
		{"geoliteasn", "CMNET", "China Mobile"},
		{"ip2locationasn", "China Mobile", "China Mobile"},
		{"whois", "CMCC", "China Mobile"},
		// 铁通 2008 年并入移动，TEO 仍会返「中国铁通」；不归到同一张票就成孤票
		{"teo", "中国铁通", "China Mobile"},
		{"whois", "China Tietong Telecommunication Corporation", "China Mobile"},
		{"geoliteasn", "China Tietong", "China Mobile"},
		// 电信
		{"teo", "中国电信", "China Telecom"},
		{"whois", "电信", "China Telecom"},
		{"ip2locationasn", "China Telecom (Group)", "China Telecom"},
		{"geoliteasn", "Chinanet", "China Telecom"},
		{"geoliteasn", "CHINANET Guangdong province network", "China Telecom"},
		{"whois", "CHINANET-BACKBONE", "China Telecom"},
		// 联通
		{"teo", "中国联通", "China Unicom"},
		{"whois", "联通", "China Unicom"},
		{"ip2locationasn", "China Unicom Beijing Province Network", "China Unicom"},
		{"geoliteasn", "China Unicom", "China Unicom"},
		{"whois", "UNICOM-BJ", "China Unicom"},
		// 教育网
		{"teo", "教育网", "CERNET"},
		{"whois", "CERNET", "CERNET"},
		{"ip2locationasn", "China Education and Research Network Center", "CERNET"},
		{"geoliteasn", "China Next Generation Internet CERNET2", "CERNET"},
		// 云
		{"teo", "阿里云", "Alibaba Cloud"},
		{"ip2locationasn", "Alibaba (US) Technology Co., Ltd.", "Alibaba Cloud"},
		{"geoliteasn", "Alibaba (US) Technology Co. Ltd.", "Alibaba Cloud"},
		{"ip2locationasn", "Tencent Building, Kejizhongyi Avenue", "Tencent Cloud"},
		{"geoliteasn", "Huawei Cloud Service", "Huawei Cloud"},
		// 宽带 / 广电
		{"ip2locationasn", "Great Wall Broadband Network Service Co., Ltd.", "Dr. Peng"},
		{"geoliteasn", "China Broadcasting Network Co., Ltd.", "China Broadnet"},
		{"ip2locationasn", "Wasu Media Network Co., Ltd.", "Wasu"},
	}
	for _, c := range cases {
		if got := CanonicalISP(c.raw); got != c.want {
			t.Errorf("[%s] %q → %q，期望 %q", c.src, c.raw, got, c.want)
		}
	}
}

// 老实现踩过的两个坑，归一器必须避开。
func TestCanonicalISPConflicts(t *testing.T) {
	cases := []struct {
		raw, want, why string
	}{
		// squash 去掉空格后 "China Netcom" = CHINANETCOM，含 CHINANET，
		// 不先拦特例就会被判成电信（老网通 2008 年已并入联通）。
		{"China Netcom", "China Unicom", "老网通不能判成电信"},
		{"CNC-BJ China Netcom Beijing", "China Unicom", "老网通 netname 写法"},
		// 裸 "EDU" 子串会把电信段的 "Education" 误判成教育网。
		{"China Telecom Shenzhen Education City Network", "China Telecom", "descr 里的 Education 不能抢走电信"},
		{"CHINANET-GD Guangdong Education Press", "China Telecom", "电信段 descr 含 Education"},
		{"China Education and Research Network Center", "CERNET", "真教育网仍要认出"},
	}
	for _, c := range cases {
		if got := CanonicalISP(c.raw); got != c.want {
			t.Errorf("%q → %q，期望 %q（%s）", c.raw, got, c.want, c.why)
		}
	}
}

// 认不出就留空，绝不瞎猜；英文标准名必须幂等（floor / TEO 已经归一过一次）。
func TestCanonicalISPUnknownAndIdempotent(t *testing.T) {
	unknown := []string{
		"", "-", "This parameter is unavailable.",
		"Nanjing Jiangsu Province P.R.China.", "Guangdong", "Zenlayer Inc",
		"Google LLC", "Cloudflare, Inc.", "Beijing", "AS4134",
	}
	for _, s := range unknown {
		if got := CanonicalISP(s); got != "" {
			t.Errorf("%q 应该归一为空，得到 %q", s, got)
		}
	}
	for _, s := range []string{
		"China Mobile", "China Telecom", "China Unicom", "CERNET",
		"Alibaba Cloud", "Tencent Cloud", "Huawei Cloud", "Baidu Cloud",
		"Volcano Engine", "JD Cloud", "Kuaishou", "Dr. Peng", "Wasu", "China Broadnet",
	} {
		if got := CanonicalISP(s); got != s {
			t.Errorf("标准名 %q 不幂等，得到 %q", s, got)
		}
	}
}

// 两个 ASN 库里真实出现过的写法：同一家运营商的全称 / 缩写 / 省公司名，
// 必须落到同一个标准名，否则投票会漏票或把一票算成两家。
func TestCanonicalISPRealASNNames(t *testing.T) {
	cases := []struct {
		org, want string
	}{
		// 电信：Chinanet、全称、集团、5G 省网、IDC 全称、省公司
		{"China Telecom", "China Telecom"},
		{"Chinanet", "China Telecom"},
		{"China Telecom (Group)", "China Telecom"},
		{"CHINATELECOM Jiangsu Province Suzhou 5G Network", "China Telecom"},
		{"IDC China Telecommunications Corporation", "China Telecom"},
		{"China Telecom Next Generation Carrier Network", "China Telecom"},
		{"Qinghai Telecom", "China Telecom"},
		{"Guangdong Telecom", "China Telecom"},
		{"CHINANET Guangdong province network", "China Telecom"},
		// 移动：集团全称、拼写变体、省公司（不带 China）
		{"China Mobile Communications Group Co., Ltd.", "China Mobile"},
		{"China Mobile Communicaitons Corporation", "China Mobile"},
		{"China Mobile International Limited", "China Mobile"},
		{"Shandong Mobile Communication Company Limited", "China Mobile"},
		{"Henan Mobile Communications Co. Ltd", "China Mobile"},
		{"Hebei Mobile Communication Company Limited", "China Mobile"},
		{"HeiLongJiang Mobile Communication Company Limited", "China Mobile"},
		{"Shanghai Mobile Communications Co.,Ltd.", "China Mobile"},
		{"Tianjin Mobile Communication Company Limited", "China Mobile"},
		{"CMNET", "China Mobile"},
		// 联通：大小写、骨干网、省网、老网通
		{"CHINA UNICOM China169 Backbone", "China Unicom"},
		{"China Unicom China169 Backbone", "China Unicom"},
		{"China Unicom Beijing Province Network", "China Unicom"},
		{"UNICOM AnHui province network", "China Unicom"},
		{"China Netcom", "China Unicom"},
		{"CNC-BJ China Netcom Beijing", "China Unicom"},
		// 云 / IDC 主体：注册名不带 "Cloud" 也要认出
		{"HUAWEI CLOUDS", "Huawei Cloud"},
		{"Huawei Cloud Service Data Center", "Huawei Cloud"},
		{"Beijing Volcano Engine Technology Co. Ltd", "Volcano Engine"},
		{"Beijing Volcano Engine Technology Co., Ltd.", "Volcano Engine"},
	}
	for _, c := range cases {
		if got := CanonicalISP(c.org); got != c.want {
			t.Errorf("%q → %q，期望 %q", c.org, got, c.want)
		}
	}
}

// 收紧 needle 的回归：裸 TELECOM / NETCOM、或把 CHINANET 当任意子串，
// 会把海外运营商和普通企业名判成中国三大运营商。这些必须留空（不猜），
// 但 ASNOrgToISP 会把它们当普通英文 org 原样收下（见纯英测试）。
func TestCanonicalISPRejectsForeignNames(t *testing.T) {
	for _, org := range []string{
		"Korea Telecom", "SK Telecom", "TPG Telecom Limited",
		"British Telecommunications Limited", "Pakistan Telecommunication Company Limited",
		"Telecom Italia S.p.A.", "Telecom Argentina S.A.", "PJSC Rostelecom",
		"Saudi Telecom Company JSC", "Globe Telecom Inc.", "Claro NXT Telecomunicacoes Ltda",
		"China Networks Inter-Exchange",
		"T-Mobile USA Inc.", "Free Mobile SAS", "Mobile Business Group",
		"Mobile Communication Company of Iran PLC",
		"Arabian Internet & Communications Services Co.Ltd",
		"Middle East Internet Company Limited", "Inetcom Carrier LLC",
		"Userlinks Netcom Pvt. Ltd.", "NetCom-R LLC",
	} {
		if got := CanonicalISP(org); got != "" {
			t.Errorf("%q 不该归一成 %q（不是中国运营商）", org, got)
		}
	}
}

// ASNOrgToISP 必须走同一张表，两个 ASN 库的票才能和 TEO / WHOIS 计到一起。
func TestASNOrgToISPUsesCanonical(t *testing.T) {
	for _, org := range []string{
		"China Mobile Communications Group Co., Ltd.",
		"China Telecom (Group)",
		"Alibaba (US) Technology Co., Ltd.",
		"China Education and Research Network Center",
		"China Netcom",
	} {
		if got, want := ASNOrgToISP(org), CanonicalISP(org); got != want {
			t.Errorf("%q: ASNOrgToISP=%q 但 CanonicalISP=%q", org, got, want)
		}
	}
}

// isp 统一纯英：needle 表认不出的小厂 ASN 直接以英文 org 原名入库，
// 不再翻成中文、也不留空；非 ASCII、占位串、超长 descr 仍一律丢弃。
func TestCleanOrgNamePureEnglish(t *testing.T) {
	cases := []struct {
		org, want string
	}{
		{"United States DOD", "United States DOD"},
		{"Amazon.com, Inc.", "Amazon.com, Inc."},
		{"Korea Telecom", "Korea Telecom"},
		{"Zenlayer Inc", "Zenlayer Inc"},
		{"  Cloudflare,   Inc.  ", "Cloudflare, Inc."},
		{"Nanjing Jiangsu Province P.R.China.", "Nanjing Jiangsu Province P.R.China."},
		{"AS4134", "AS4134"},
		{"", ""},
		{"-", ""},
		{"This parameter is unavailable.", ""},
		{"江苏省南京市", ""},
		{strings.Repeat("A", 97), ""},
	}
	for _, c := range cases {
		if got := CleanOrgName(c.org); got != c.want {
			t.Errorf("CleanOrgName(%q) = %q，期望 %q", c.org, got, c.want)
		}
		if got := ASNOrgToISP(c.org); got != c.want {
			t.Errorf("ASNOrgToISP(%q) = %q，期望 %q", c.org, got, c.want)
		}
	}
	// 命中 needle 的仍优先归到统一标准名，不能把注册名原样写进 isp。
	if got := ASNOrgToISP("Alibaba (US) Technology Co., Ltd."); got != "Alibaba Cloud" {
		t.Errorf("大厂云应归一到标准名，得到 %q", got)
	}
}

// 压扁后短 needle 从别的词中间起跳，是系统性漏洞、不是华为云一家的特例。
// 下面全部来自 LEMON-ASN.mmdb 里 75591 个真实 org 名的审计结果，修复前
// 每一条都会误命中某个标准名；含中文的负例则覆盖没有词边界可锚的情况。
func TestCanonicalISPRejectsLookalikes(t *testing.T) {
	cases := []struct {
		org, why string
	}{
		// HUAWEI（6 字母）藏在 JINHUAWEIAN 里：idc.idcfx.com 被标成华为云的根因
		{"Jinhua Weian InfoTech Co., Ltd", "金华唯安，不是华为云"},
		{"JHWA Jinhua Weian InfoTech Co., Ltd", "带简称前缀也不能命中"},
		// CMNET（5 字母）藏在 ACM/ICM/LCM/WCM/JCM/TSCM/MCM + NET 里
		{"ACM NETWORKS", "ACM Networks 不是中国移动"},
		{"Grupo WCM net", "巴西 WCM net"},
		{"ICM Netsystems 2005 SL", "西班牙 ICM Netsystems"},
		{"JCM NET TELECOM LTDA", "巴西 JCM NET"},
		{"LCM NETWORKS", "LCM Networks"},
		{"Mcm Network Private Limited", "印度 MCM Network"},
		{"TSCM NET BRASIL TELECOMUNICACOES LTDA", "巴西 TSCM NET"},
		// 这个 CM 本身就是词首，词首锚定挡不住，靠 ispCanonicalRejects
		{"CM Net Servicos de Comunicacao Multimidia LTDA", "巴西 CM Net，拼起来正好是 CMNET"},
		// BAIDU / WASU / UNICOM 也能从人名、地名、公司名中间起跳
		{"Md Obaid Ullah Khan", "人名 oBAID Ullah 含 BAIDU"},
		{"PT Abhinawa Sumberdaya Asia", "印尼公司名含 WASU"},
		{"Princess of Naradhiwas University", "泰国大学名含 WASU"},
		{"Yunicom Ltd", "Yunicom 不是中国联通"},
		// 中文 needle 没有词边界，靠负例表
		{"阿里山", "山名含「阿里」"},
	}
	for _, c := range cases {
		if got := CanonicalISP(c.org); got != "" {
			t.Errorf("%q → %q，应该留空（%s）", c.org, got, c.why)
		}
	}
	// 掉到 needle 表之外的 ASN org 走纯英兜底，以注册名原样当 isp，
	// 不能悄悄变成 Huawei Cloud。
	if got, want := ASNOrgToISP("Jinhua Weian InfoTech Co., Ltd"), "Jinhua Weian InfoTech Co., Ltd"; got != want {
		t.Errorf("ASNOrgToISP = %q，期望纯英原名 %q", got, want)
	}
}

// 别国国家科研网不是中国教育网：EDUCATIONANDRESEARCH 这条 needle 太宽，
// 收紧成必须带 China 前缀，真 CERNET 仍由 CHINAEDUCATION / CERNET 认出。
func TestCanonicalISPCERNETNotForeign(t *testing.T) {
	for _, org := range []string{
		"BURUNDI EDUCATION AND RESEARCH NETWORK - BERNET",
		"Education and Research Network",
		"Indian Institute Of Science Education And Research",
		"Mayo Foundation for Medical Education and Research",
		"National Institute Of Science Education And Research Bhubaneswar",
		"Sri Ramachandra Institute Of Higher Education And Research",
		"TWD2 Education and Research Network",
		"Tanzania Education And Research Network",
		"Tertiary Education and Research Network of South Africa",
	} {
		if got := CanonicalISP(org); got == "CERNET" {
			t.Errorf("%q 不该归一成 CERNET", org)
		}
	}
	for _, org := range []string{
		"China Education and Research Network Center",
		"China Education and Research Network (CERNET)",
		"CERNET2 IX at Tsinghua University",
	} {
		if got := CanonicalISP(org); got != "CERNET" {
			t.Errorf("%q → %q，期望 CERNET", org, got)
		}
	}
}

// 结构性防回归：以后任何人往表里加新 needle，都不许再从词中间起跳。
// 造一个「单 token、needle 前面垫一个字母」的假串，词首锚定下所有 ASCII
// needle 都必须落空；哪天有人把 needleHits 改回裸 Contains，这里立刻红。
func TestCanonicalISPNoMidWordHitForAnyNeedle(t *testing.T) {
	for _, n := range ispCanonicalNeedles {
		ascii := true
		for _, r := range n.needle {
			if r > 127 {
				ascii = false
				break
			}
		}
		if !ascii {
			continue // 中文 needle 按设计走子串语义
		}
		fake := "Q" + n.needle + "ZZZ"
		if got := CanonicalISP(fake); got != "" {
			t.Errorf("needle %q 仍能从词中间命中：%q → %q", n.needle, fake, got)
		}
	}
}
