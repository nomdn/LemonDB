package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
	maxminddb "github.com/oschwald/maxminddb-golang/v2"
)

// 两阶段契约的右半边：中间库 CN-LOCATION.mmdb 带 division_code，
// world 用它查完政府驻地坐标后，写进终库前必须剥掉。
func TestStripBuildOnly(t *testing.T) {
	rec := mmdbtype.Map{
		"isp":           mmdbtype.String("China Telecom"),
		"division_code": mmdbtype.Uint32(320102),
		"location": mmdbtype.Map{
			"latitude": mmdbtype.Float64(32.05),
		},
	}
	got := stripBuildOnly(rec)
	if _, ok := got["division_code"]; ok {
		t.Fatal("division_code 没被剥掉，终库会漏出构建期内部字段")
	}
	if got["isp"] != mmdbtype.String("China Telecom") {
		t.Fatal("isp 被误删")
	}
	if _, ok := got["location"]; !ok {
		t.Fatal("坐标被误删")
	}
	// 空记录也不能 panic（境外基底里有些段只有 country）
	if stripBuildOnly(mmdbtype.Map{}) == nil {
		t.Fatal("空 map 应原样返回")
	}
}

// 真的写两次 mmdb 再读回来：中间库带码（world 的 cnRec 读得到，
// 才能拿去查政府驻地坐标），终库连这个键都不存在，但坐标和 isp 都还在。
func TestTwoStageDivisionCode(t *testing.T) {
	newRec := func() mmdbtype.Map {
		return mmdbtype.Map{
			"isp":           mmdbtype.String("China Telecom"),
			"division_code": mmdbtype.Uint32(320102),
			"location": mmdbtype.Map{
				"latitude":  mmdbtype.Float64(32.05),
				"longitude": mmdbtype.Float64(118.79),
			},
		}
	}

	// ① 中间库：merge 原样写码
	dbMid, err := maxminddb.Open(writeProbeTree(t, newRec(), false))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for res := range dbMid.Networks() {
		var cn cnRec
		if err := res.Decode(&cn); err != nil {
			t.Fatal(err)
		}
		if cn.DivisionCode == 0 {
			continue // 空的填充网络
		}
		found = true
		if cn.DivisionCode != 320102 {
			t.Fatalf("中间库区划码不对: %d", cn.DivisionCode)
		}
	}
	dbMid.Close()
	if !found {
		t.Fatal("中间库读不到 division_code，world 会查不到政府驻地坐标")
	}

	// ② 终库：world 写入前剥码
	dbFin, err := maxminddb.Open(writeProbeTree(t, newRec(), true))
	if err != nil {
		t.Fatal(err)
	}
	defer dbFin.Close()
	nonEmpty := 0
	for res := range dbFin.Networks() {
		var got map[string]any
		if err := res.Decode(&got); err != nil {
			t.Fatal(err)
		}
		if len(got) == 0 {
			continue
		}
		nonEmpty++
		if _, ok := got["division_code"]; ok {
			t.Fatal("终库仍带 division_code")
		}
		if _, ok := got["isp"]; !ok {
			t.Fatal("isp 没写进终库")
		}
		if _, ok := got["location"]; !ok {
			t.Fatal("坐标没写进终库：剥码时把算好的经纬度也丢了")
		}
	}
	if nonEmpty == 0 {
		t.Fatal("库里没有任何非空记录")
	}
}

func writeProbeTree(t *testing.T, rec mmdbtype.Map, strip bool) string {
	t.Helper()
	tree, err := mmdbwriter.New(mmdbwriter.Options{
		DatabaseType:        "contract-test",
		Languages:           []string{"zh-CN", "en"},
		IPVersion:           6,
		DisableIPv4Aliasing: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strip {
		rec = stripBuildOnly(rec)
	}
	prefix := netip.MustParsePrefix("2400:cb00::/32")
	if err := tree.Insert(toIPNet(prefix), rec); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "out.mmdb")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tree.WriteTo(f); err != nil {
		t.Fatal(err)
	}
	f.Close()
	return path
}
