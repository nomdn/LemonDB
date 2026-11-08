package main

import (
	"encoding/json"
	"fmt"
	"testing"
)

// bilibili 不在四个可信 ISP 源（teo / whois / ip2locationasn / geoliteasn）里：
// 它对 BGP / Anycast / 云上 IP 会随意返「移动 / 电信 / 联通」之一，等于给这类
// 段随机挂一个家宽运营商。这里钉住「bilibili 不产 ISP」，同时确认省 / 市没丢。
func TestParseBilibiliAnswerNoISP(t *testing.T) {
	cases := []struct {
		name, body, prov, city string
	}{
		{"BGP 段返移动", `{"code":0,"data":{"province":"江苏省","city":"南京市","isp":"移动"}}`, "江苏", "南京市"},
		{"BGP 段返电信", `{"code":0,"data":{"province":"广东省","city":"深圳市","isp":"电信"}}`, "广东", "深圳市"},
		{"BGP 段返联通", `{"code":0,"data":{"province":"北京市","city":"北京市","isp":"联通"}}`, "北京", "北京市"},
		{"isp 为空", `{"code":0,"data":{"province":"浙江省","city":"杭州市","isp":""}}`, "浙江", "杭州市"},
		{"isp 是脏值", `{"code":0,"data":{"province":"上海市","city":"上海市","isp":"BGP"}}`, "上海", "上海市"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var w biliReply
			if err := json.Unmarshal([]byte(c.body), &w); err != nil {
				t.Fatal(err)
			}
			if w.Data.ISP == "" && c.name != "isp 为空" {
				t.Fatalf("响应里的 isp 字段没解出来，测试样本失效")
			}
			a := parseBilibiliAnswer(w)
			if a.ISP != "" {
				t.Errorf("不该带 ISP，实际 %q", a.ISP)
			}
			if a.Src != "bilibili" || a.Province != c.prov || a.City != c.city {
				t.Errorf("→ (%q,%q,%q,%q)", a.Src, a.Province, a.City, a.ISP)
			}
		})
	}
}

// sig() 含 ISP，bilibili 那个随机值会把相邻同位置的格切成不同签名，
// 段表被无谓拆碎。掐掉 ISP 后，只有运营商字段不同的响应必须同签名。
func TestParseBilibiliSigStable(t *testing.T) {
	base := `{"code":0,"data":{"province":"江苏省","city":"南京市","isp":%q}}`
	var sigs []string
	for _, isp := range []string{"移动", "电信", "联通", ""} {
		var w biliReply
		if err := json.Unmarshal([]byte(fmt.Sprintf(base, isp)), &w); err != nil {
			t.Fatal(err)
		}
		sigs = append(sigs, parseBilibiliAnswer(w).sig())
	}
	for i := 1; i < len(sigs); i++ {
		if sigs[i] != sigs[0] {
			t.Errorf("isp 变化导致签名不同：%q vs %q", sigs[0], sigs[i])
		}
	}
}
