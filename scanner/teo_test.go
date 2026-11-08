package main

import "testing"

// 新 EO（siaas cgi/capi DescribeIPRegion）实测返回的 Region 写法，逐条钉住解析结果。
// 三段格式第 3 段可能是运营商（中国铁通 / 教育网 / 腾讯网络），四段格式第 3 段
// 可能是「未知」；省为「未知」或整串空白时整条丢弃，别把地名塞进 ISP。
func TestParseTEORegion(t *testing.T) {
	cases := []struct {
		region, prov, city, isp, extra string
		drop                           bool
	}{
		{"中国 江苏省 南京市 中国移动", "江苏", "南京市", "移动", "", false},
		{"中国 江苏省 宿迁市 中国移动", "江苏", "宿迁市", "移动", "", false},
		{"中国 北京市 中国移动", "北京", "", "移动", "", false},
		{"中国 北京市 中国联通", "北京", "", "联通", "", false},
		{"中国 北京市 中国铁通", "北京", "", "移动", "", false},
		{"中国 北京市 教育网", "北京", "", "教育网", "", false},
		{"中国 上海市 腾讯网络", "上海", "", "腾讯云", "", false},
		{"中国 广东省 广州市 腾讯网络", "广东", "广州市", "腾讯云", "", false},
		{"中国 福建省 未知 中国电信", "福建", "", "电信", "", false},
		{"中国 未知 未知 saiyutech.cn", "", "", "", "", true},
		{"中国 未知 未知 阿里巴巴", "", "", "", "", true},
		{"   ", "", "", "", "", true},
	}
	for _, c := range cases {
		a := parseTEORegion(c.region)
		if c.drop {
			if a.Src != "" {
				t.Errorf("%q 应整条丢弃，得到 %+v", c.region, a)
			}
			continue
		}
		if a.Src != "teo" || a.Province != c.prov || a.City != c.city || a.ISP != c.isp || a.Extra != c.extra {
			t.Errorf("%q → %+v，期望 prov=%q city=%q isp=%q extra=%q",
				c.region, a, c.prov, c.city, c.isp, c.extra)
		}
	}
}
