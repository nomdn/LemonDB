package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func mkISPSeg(t *testing.T, start, src, isp, sources string) segRec {
	t.Helper()
	if sources == "" {
		sources = "{}"
	}
	raw := fmt.Sprintf(`{"start":%q,"end":%q,"primary":{"src":%q,"isp":%q,"province":"江苏"},"sources":%s}`,
		start, start, src, isp, sources)
	var d segRec
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		t.Fatal(err)
	}
	return d
}

// 运营商只认 teo / whois / ip2locationasn / geoliteasn 四个可信源，改成投票：
// 各源原始文本先归一成英文标准名，票多者胜；平票按 ispVotePrio 裁决。
// 360 / bilibili / geocn / ip2region / zx 自带的 ISP 文本一律不投票。
//
// 每张票都要到齐，所以两个 ASN 查询器**必然都被调用**（旧实现会被 WHOIS 短路）。
func TestPickISP(t *testing.T) {
	oldPieces, oldIP2Loc, oldGeo := fPieces, lookupASNIP2Loc, lookupASNGeoLite
	defer func() {
		fPieces, lookupASNIP2Loc, lookupASNGeoLite = oldPieces, oldIP2Loc, oldGeo
	}()
	fPieces = []fPiece{
		{s: ipToBig("1.0.0.0"), e: ipToBig("1.0.0.255"), prov: "江苏", isp: "联通"},
		{s: ipToBig("1.0.1.0"), e: ipToBig("1.0.1.255"), prov: "江苏", isp: ""},
		{s: ipToBig("1.0.2.0"), e: ipToBig("1.0.2.255"), prov: "江苏", isp: "教育网"},
	}

	cases := []struct {
		name, ip, src, isp, sources, asnIP2Loc, asnGeo, wantISP string
	}{
		{
			name: "四源叫法不同，归一后 4 票同投联通", ip: "1.0.0.1", src: "teo", isp: "中国联通",
			asnIP2Loc: "China Unicom Beijing Province Network", asnGeo: "China Unicom",
			wantISP: "China Unicom",
		},
		{
			name: "2:1 多数胜：两个 ASN 盖过 WHOIS 孤票（旧实现会被短路）",
			ip:   "1.0.0.1", src: "360", isp: "电信",
			asnIP2Loc: "China Mobile Communications Group Co., Ltd.", asnGeo: "CMNET",
			wantISP: "China Mobile",
		},
		{
			name: "3:1 电信：TEO 全称 + 两个 ASN 英文注册名同票",
			ip:   "1.0.0.1", src: "teo", isp: "中国电信",
			asnIP2Loc: "China Telecom (Group)", asnGeo: "Chinanet",
			wantISP: "China Telecom",
		},
		{
			name: "平票 TEO 胜 WHOIS（实测优先）", ip: "1.0.0.1", src: "teo", isp: "中国移动",
			wantISP: "China Mobile",
		},
		{
			name: "平票 ASN 胜 WHOIS", ip: "1.0.0.1", src: "360", isp: "电信",
			asnIP2Loc: "China Mobile", wantISP: "China Mobile",
		},
		{
			name: "三票各一：按 ispVotePrio 取 IP2Location ASN", ip: "1.0.0.1", src: "360", isp: "电信",
			asnIP2Loc: "China Telecom", asnGeo: "China Mobile",
			wantISP: "China Telecom",
		},
		{
			name: "TEO 陪跑 teo_verify 也算一票", ip: "1.0.0.1", src: "360", isp: "电信",
			sources: `{"teo_verify":{"isp":"中国移动"}}`, wantISP: "China Mobile",
		},
		{
			name: "主源 bilibili 的 ISP 不算票，只采信 TEO 陪跑", ip: "2.0.0.1", src: "bilibili", isp: "电信",
			sources: `{"teo_conflict":{"isp":"中国联通"}}`, wantISP: "China Unicom",
		},
		{
			name: "WHOIS 孤票带教育网", ip: "1.0.2.1", src: "360", isp: "电信",
			wantISP: "CERNET",
		},
		{
			name: "floor ISP 空 → ASN 孤票", ip: "1.0.1.1", src: "360", isp: "电信",
			asnIP2Loc: "Alibaba (US) Technology Co., Ltd.",
			wantISP:   "Alibaba Cloud",
		},
		{
			name: "不可信库 geocn/ip2region/zx 全被挡", ip: "2.0.0.1", src: "ip2region", isp: "电信",
			sources: `{"geocn":{"isp":"移动"},"zx_city":{"isp":"联通"}}`,
			asnGeo:  "China Education and Research Network Center",
			wantISP: "CERNET",
		},
		{
			name: "四个可信源全空 → 留空", ip: "2.0.0.1", src: "360", isp: "电信",
			sources: `{"360_county":{"isp":"联通"},"bilibili_city":{"isp":"移动"}}`,
			wantISP: "",
		},
		{
			name: "教育网四种叫法归一后同票", ip: "1.0.2.1", src: "teo", isp: "教育网",
			asnIP2Loc: "China Education and Research Network Center", asnGeo: "CERNET2",
			wantISP: "CERNET",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			hitIP2Loc, hitGeo := false, false
			lookupASNIP2Loc = func(ip string) string {
				hitIP2Loc = true
				if ip != c.ip {
					t.Errorf("IP2Location ASN 收到的 IP = %q，期望 %q", ip, c.ip)
				}
				return c.asnIP2Loc
			}
			lookupASNGeoLite = func(ip string) string {
				hitGeo = true
				return c.asnGeo
			}
			d := mkISPSeg(t, c.ip, c.src, c.isp, c.sources)
			isp := pickISP(d, ipToBig(c.ip), c.ip)
			if isp != c.wantISP {
				t.Errorf("→ %q，期望 %q", isp, c.wantISP)
			}
			// 投票不能再短路：两个 ASN 库都得查，缺库只是少一票。
			if !hitIP2Loc || !hitGeo {
				t.Errorf("ASN 查询被调用 IP2Loc=%v GeoLite=%v，投票要求两者都调用", hitIP2Loc, hitGeo)
			}
		})
	}
}

// counts / bestPrio 都是 map，遍历顺序随机；裁决必须保证同一份输入结果固定。
func TestPickISPDeterministic(t *testing.T) {
	oldPieces, oldIP2Loc, oldGeo := fPieces, lookupASNIP2Loc, lookupASNGeoLite
	defer func() {
		fPieces, lookupASNIP2Loc, lookupASNGeoLite = oldPieces, oldIP2Loc, oldGeo
	}()
	fPieces = []fPiece{
		{s: ipToBig("1.0.0.0"), e: ipToBig("1.0.0.255"), prov: "江苏", isp: "China Unicom"},
	}
	lookupASNIP2Loc = func(string) string { return "China Mobile" }
	lookupASNGeoLite = func(string) string { return "China Telecom" }
	d := mkISPSeg(t, "1.0.0.1", "360", "电信", "")
	want := ""
	for i := 0; i < 200; i++ {
		isp := pickISP(d, ipToBig("1.0.0.1"), "1.0.0.1")
		if i == 0 {
			want = isp
		} else if isp != want {
			t.Fatalf("第 %d 次结果 %q，首次为 %q：裁决不确定", i, isp, want)
		}
	}
}

// bilibili 对 BGP / Anycast / 云上 IP 会随意返「移动 / 电信 / 联通」之一。
// 历史 seg 里主源、补市陪跑都可能带着这些脏值，这里钉住它们一张票都不算：
// 可信源全空时不猜；只剩 ASN 孤票时由 ASN 定案，不会被 bilibili 凑出的
// 「多数票」压过去。
func TestPickISPNoBilibiliBallot(t *testing.T) {
	oldPieces, oldIP2Loc, oldGeo := fPieces, lookupASNIP2Loc, lookupASNGeoLite
	defer func() {
		fPieces, lookupASNIP2Loc, lookupASNGeoLite = oldPieces, oldIP2Loc, oldGeo
	}()
	fPieces = []fPiece{
		{s: ipToBig("1.0.0.0"), e: ipToBig("1.0.0.255"), prov: "江苏", isp: "China Unicom"},
	}
	sources := `{"bilibili_city":{"isp":"电信"},"bilibili_verify":{"isp":"联通"},"bilibili":{"isp":"移动"}}`
	cases := []struct {
		name, asnIP2Loc, asnGeo, want string
	}{
		{"四可信源全空 → 留空", "", "", ""},
		{"只有 IP2Location ASN 孤票 → ASN 定案", "China Unicom", "", "China Unicom"},
		{"只有 GeoLite2 ASN 孤票 → ASN 定案", "", "China Unicom Beijing Province Network", "China Unicom"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			lookupASNIP2Loc = func(string) string { return c.asnIP2Loc }
			lookupASNGeoLite = func(string) string { return c.asnGeo }
			d := mkISPSeg(t, "2.0.0.1", "bilibili", "移动", sources)
			isp := pickISP(d, ipToBig("2.0.0.1"), "2.0.0.1")
			if isp != c.want {
				t.Errorf("→ %q，期望 %q（bilibili 的票必须不算）", isp, c.want)
			}
		})
	}
}

// isp 统一纯英：两个 ASN 库的小厂英文 org 原样计票；TEO / WHOIS 只能命中
// 归一表，不能借纯英兜底把 WHOIS descr 里的英文地名当成 isp 写进库。
func TestPickISPPureEnglishASN(t *testing.T) {
	oldPieces, oldIP2Loc, oldGeo := fPieces, lookupASNIP2Loc, lookupASNGeoLite
	defer func() {
		fPieces, lookupASNIP2Loc, lookupASNGeoLite = oldPieces, oldIP2Loc, oldGeo
	}()
	cases := []struct {
		name, src, segISP, floorISP, asnIP2Loc, asnGeo, want string
	}{
		{"两库小厂 org 一致 → 2 票定案", "360", "电信", "", "Amazon.com, Inc.", "Amazon.com, Inc.", "Amazon.com, Inc."},
		{"小厂孤票也采信", "360", "电信", "", "United States DOD", "", "United States DOD"},
		{"ASN 命中归一表时仍用标准名", "360", "电信", "", "Alibaba (US) Technology Co., Ltd.", "", "Alibaba Cloud"},
		{"WHOIS 的英文 descr 不走纯英兜底 → 留空", "360", "电信", "Guangdong", "", "", ""},
		{"TEO 中文归一成英文标准名", "teo", "中国移动", "", "", "", "China Mobile"},
		{"纯英小厂票平票时优先级低于 TEO", "teo", "中国联通", "", "Korea Telecom", "", "China Unicom"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fPieces = []fPiece{
				{s: ipToBig("1.0.0.0"), e: ipToBig("1.0.0.255"), prov: "江苏", isp: c.floorISP},
			}
			lookupASNIP2Loc = func(string) string { return c.asnIP2Loc }
			lookupASNGeoLite = func(string) string { return c.asnGeo }
			d := mkISPSeg(t, "1.0.0.1", c.src, c.segISP, "")
			isp := pickISP(d, ipToBig("1.0.0.1"), "1.0.0.1")
			if isp != c.want {
				t.Errorf("→ %q，期望 %q", isp, c.want)
			}
		})
	}
}

// 真·华为云注册段：APNIC 49.4.0.0/17 / 116.63.0.0/16 的 netname 是
// HWCSNET、descr 是 Huawei Public Cloud Service，TEO 实测也返回「华为云」；
// 两个 ASN 库记的是路由承载方（联通 / 电信）。2:2 平票由 TEO 优先裁决，
// 结果必须是 Huawei Cloud —— 别按「ASN 反证」给云厂商票降权，那会把注册
// 段改错。第二条锁定「唯安信息」修复：短 needle 不再把公司名判成华为云。
func TestPickISPRoutingCarrierCase(t *testing.T) {
	oldPieces, oldIP2Loc, oldGeo := fPieces, lookupASNIP2Loc, lookupASNGeoLite
	defer func() {
		fPieces, lookupASNIP2Loc, lookupASNGeoLite = oldPieces, oldIP2Loc, oldGeo
	}()
	cases := []struct {
		name, segISP, floorISP, asnIP2Loc, asnGeo, want string
	}{
		{
			"49.4.0.0/17 注册+实测双证 vs 路由承载方",
			"华为云", "Huawei Cloud",
			"China Unicom Liaoning Province Network", "China Telecom",
			"Huawei Cloud",
		},
		{
			"103.239.185.37 唯安信息不得判成华为云",
			"唯安信息", "",
			"Jinhua Weian InfoTech Co., Ltd", "Jinhua Weian InfoTech Co., Ltd",
			"", // 只校验不是华为云、且小厂 org 原样入库
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fPieces = []fPiece{
				{s: ipToBig("1.0.0.0"), e: ipToBig("1.0.0.255"), prov: "江苏", isp: c.floorISP},
			}
			lookupASNIP2Loc = func(string) string { return c.asnIP2Loc }
			lookupASNGeoLite = func(string) string { return c.asnGeo }
			isp := pickISP(mkISPSeg(t, "1.0.0.1", "teo", c.segISP, ""), ipToBig("1.0.0.1"), "1.0.0.1")
			if isp == "Huawei Cloud" && c.want != "Huawei Cloud" {
				t.Fatalf("短 needle 又从词中间起跳了：isp=%q", isp)
			}
			if c.want != "" {
				if isp != c.want {
					t.Errorf("→ %q，期望 %q", isp, c.want)
				}
			} else if !strings.Contains(isp, "Jinhua") {
				t.Errorf("小厂 org 应原样入库，得到 %q", isp)
			}
		})
	}
}

func TestISPVoteRank(t *testing.T) {
	for _, c := range []struct {
		a, b string
	}{
		{"teo", "whois"}, {"ip2locationasn", "whois"},
		{"geoliteasn", "whois"}, {"teo", "ip2locationasn"},
	} {
		if ispVoteRank(c.a) >= ispVoteRank(c.b) {
			t.Errorf("%s 的优先级应高于 %s", c.a, c.b)
		}
	}
}
