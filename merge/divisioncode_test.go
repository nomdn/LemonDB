package main

import (
	"testing"

	"github.com/maxmind/mmdbwriter/mmdbtype"
)

// 两阶段契约的左半边：merge 产出的 CN-LOCATION.mmdb 是中间产物，
// 必须带 division_code，world 才查得到政府驻地坐标。终库由 world 剥掉。
func TestBuildSegRecKeepsDivisionCode(t *testing.T) {
	rec := buildSegRec("江苏", "南京市", "玄武区", 320102, "China Telecom")
	if v, ok := rec["division_code"]; !ok || v != mmdbtype.Uint32(320102) {
		t.Fatalf("中间库记录没带正确的区划码: %v", rec["division_code"])
	}
	if _, ok := rec["type"]; ok {
		t.Fatal("type 已取消，不该跟着恢复")
	}
	if rec["isp"] != mmdbtype.String("China Telecom") {
		t.Fatal("isp 丢失")
	}
	if _, ok := rec["district"]; !ok {
		t.Fatal("区县名丢失")
	}
}

// 显式传 0 时按「省-市-县」重算，避免「县名 + 市码」把坐标落到市驻地。
// 这里不加载完整区划表，只确认不会 panic 且不会写出 0 码。
func TestBuildSegRecRecomputesWhenCodeZero(t *testing.T) {
	rec := buildSegRec("江苏", "南京市", "玄武区", 0, "China Telecom")
	if v, ok := rec["division_code"]; ok && v == mmdbtype.Uint32(0) {
		t.Fatal("不该写出 0 码")
	}
}

// v6 区县蒸馏出来的段也要带码，否则 world 给这些段挂不上境内坐标。
func TestRecToMapKeepsDivisionCode(t *testing.T) {
	m := mergeRec{ISP: "China Telecom", DivisionCode: 320102}
	rec := recToMap(m)
	if v, ok := rec["division_code"]; !ok || v != mmdbtype.Uint32(320102) {
		t.Fatalf("蒸馏记录没带区划码: %v", rec["division_code"])
	}
	if _, ok := rec["type"]; ok {
		t.Fatal("type 已取消")
	}
}
