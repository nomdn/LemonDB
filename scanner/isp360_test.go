package main

import "testing"

// 360 不在四个可信 ISP 源（teo / whois / ip2locationasn / geoliteasn）里，
// 数据停在铁通/网通并入之前。这里钉住「360 不产 ISP」，同时确认省/市/县解析没丢。
func TestParse360AnswerNoISP(t *testing.T) {
	cases := []struct {
		in, prov, city, county string
	}{
		{"江苏省苏州市昆山市\t移动", "江苏", "苏州市", "昆山市"},
		{"海南省万宁市万宁市\t铁通", "海南", "", "万宁市"},
		{"广东省广州市\t电信", "广东", "广州市", ""},
		{"新疆和田地区和田县\t歌华有线", "新疆", "和田地区", "和田县"},
		{"北京市朝阳区\t东方有线", "北京", "北京市", "朝阳区"},
	}
	for _, c := range cases {
		a := parse360Answer(c.in)
		if a.ISP != "" {
			t.Errorf("%q 不该带 ISP，实际 %q", c.in, a.ISP)
		}
		if a.Src != "360" || a.Province != c.prov || a.City != c.city || a.County != c.county {
			t.Errorf("%q → (%q,%q,%q,%q)", c.in, a.Src, a.Province, a.City, a.County)
		}
	}
}
