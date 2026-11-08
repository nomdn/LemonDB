package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func mustAddr(s string) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil {
		panic(err)
	}
	return a
}

// 三方裁决的真实案例：49.4.0.0/17 的 APNIC 注册原文是 HWCSNET /
// Huawei Public Cloud Service，TEO 实测也是华为云，两个 ASN 库却记联通。
// 旧审计把它算成「华为云冲突」，会让正确的库被 -isp-max-conflict 误杀。
func TestClassifyISP(t *testing.T) {
	cases := []struct {
		name, isp, reg, asn string
		want                ispVerdict
	}{
		{"华为云注册段：ASN 记承载方", "Huawei Cloud", "Huawei Cloud", "China Unicom", ispRouteDiff},
		{"电信段：注册与 ASN 一致", "China Telecom", "China Telecom", "China Telecom", ispRegSupport},
		{"注册支持、ASN 未知", "Huawei Cloud", "Huawei Cloud", "", ispRegSupport},
		{"ASN 支持、注册滞后", "Alibaba Cloud", "China Telecom", "Alibaba Cloud", ispRegLag},
		{"只有注册反对、ASN 未知", "Huawei Cloud", "China Telecom", "", ispRegLag},
		{"双源反证：注册+ASN 都指另一家", "Huawei Cloud", "China Telecom", "China Telecom", ispDoubleConflict},
		{"无参考", "Huawei Cloud", "", "", ispUnknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := classifyISP(c.isp, c.reg, c.asn); got != c.want {
				t.Errorf("classifyISP(%q,%q,%q) = %d，期望 %d", c.isp, c.reg, c.asn, got, c.want)
			}
		})
	}
}

func TestOppositeOf(t *testing.T) {
	if got := oppositeOf("Huawei Cloud", "China Telecom", "China Unicom"); got != "China Telecom" {
		t.Errorf("应优先报注册反对方，得到 %q", got)
	}
	if got := oppositeOf("Huawei Cloud", "", "China Unicom"); got != "China Unicom" {
		t.Errorf("注册无答案时应报 ASN 反对方，得到 %q", got)
	}
}

// floor.jsonl 有父子重叠记录，查最精确的一条（而不是先命中的父段）。
func TestFloorISPLookupOverlap(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "floor.jsonl")
	body := `{"start":"49.4.0.0","end":"49.4.127.255","province":"广东","isp":"Huawei Cloud"}` + "\n" +
		`{"start":"49.4.96.0","end":"49.4.96.255","province":"广东","isp":"China Unicom"}` + "\n" +
		`{"start":"116.63.0.0","end":"116.63.255.255","province":"广东","isp":""}` + "\n" +
		`{"start":"2409:8000::","end":"2409:8000:ffff::","province":"北京","isp":"China Mobile"}` + "\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	ix, err := loadFloorISP(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(ix.xs) != 3 {
		t.Fatalf("应跳过空 isp 的记录，得到 %d 条", len(ix.xs))
	}
	cases := []struct{ ip, want string }{
		{"49.4.1.1", "Huawei Cloud"},
		{"49.4.96.37", "China Unicom"},
		{"116.63.1.1", ""},
		{"2409:8000::1", "China Mobile"},
		{"8.8.8.8", ""},
	}
	for _, c := range cases {
		if got := ix.lookup(mustAddr(c.ip)); got != c.want {
			t.Errorf("lookup(%s) = %q，期望 %q", c.ip, got, c.want)
		}
	}
}
