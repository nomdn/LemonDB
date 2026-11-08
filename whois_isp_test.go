package main

import "testing"

// floor 侧必须能认出 APNIC inetnum 的常见写法，否则 WHOIS 那张票大量为空，
// 四源投票会退化成「两个 ASN 库互相投票」。老实现 ispHintFrom 手写 switch
// 漏掉三大运营商，14 条里只命中 5 条；这里固化成回归。
// isp 统一纯英，期望值都是 CanonicalISP 的英文标准名。
func TestWhoisISPHint(t *testing.T) {
	cases := []struct {
		netname string
		descr   []string
		want    string
	}{
		{"CHINANET-JS", []string{"China Telecom", "Jiangsu Province"}, "China Telecom"},
		{"CHINANET", []string{"China Telecom"}, "China Telecom"},
		{"CHINATELECOM-GD", []string{"Guangdong Telecom"}, "China Telecom"},
		{"UNICOM-BJ", []string{"China Unicom Beijing"}, "China Unicom"},
		{"CNC-BJ", []string{"China Netcom", "Beijing"}, "China Unicom"},
		{"CMNET-GD", []string{"China Mobile", "Guangdong"}, "China Mobile"},
		{"CHINANET-BACKBONE", []string{"CHINANET backbone"}, "China Telecom"},
		{"CT-GD", []string{"CHINANET Guangdong province network"}, "China Telecom"},
		{"CERNET2", []string{"China Education and Research Network"}, "CERNET"},
		{"", []string{"China Telecom Group", "Guangdong"}, "China Telecom"},
		{"", []string{"Alibaba Cloud", "Hangzhou"}, "Alibaba Cloud"},
		{"TENCENT", []string{"Tencent Cloud", "Shenzhen"}, "Tencent Cloud"},
		// len==9 曾经触发 netname[8:10] 越界 panic（条件写成 len>8）
		{"CHINANET6", []string{"China Telecom IPv6"}, "China Telecom"},
		{"CHINANET6-CN", []string{"China Telecom IPv6"}, "China Telecom"},
		// descr 里的 "Education" 不能抢走电信
		{"", []string{"China Telecom", "Shenzhen Education City Network"}, "China Telecom"},
	}
	for _, c := range cases {
		_, got := matchProvince(c.netname, c.descr)
		if got != c.want {
			t.Errorf("netname=%q descr=%q → isp=%q，期望 %q", c.netname, c.descr, got, c.want)
		}
	}
}
