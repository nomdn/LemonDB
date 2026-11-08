package main

import (
	"strings"
	"testing"

	"lemondb/divtable"
)

// 区划表换成上游 CSV 后，层级和父级都由 pid / deep 给出，不再靠码反推。
// 这份样本覆盖四个曾经推错的形状：省市同名的直辖市、重庆的伪市级行、
// 省直辖县（父级是省）、以及与省同名的吉林市。
const sampleCSV = `id,pid,deep,name,pinyin_prefix,pinyin,ext_id,ext_name
32,0,0,"江苏","j","jiang su","320000000000","江苏省"
3213,32,1,"宿迁","s","su qian","321300000000","宿迁市"
321324,3213,2,"泗洪","s","si hong","321324000000","泗洪县"
11,0,0,"北京","b","bei jing","110000000000","北京市"
1101,11,1,"北京","b","bei jing","110100000000","北京市"
110105,1101,2,"朝阳","c","chao yang","110105000000","朝阳区"
31,0,0,"上海","s","shang hai","310000000000","上海市"
3101,31,1,"上海","s","shang hai","310100000000","上海市"
310113,3101,2,"宝山","b","bao shan","310113000000","宝山区"
50,0,0,"重庆","c","chong qing","500000000000","重庆市"
5001,50,1,"重庆城区","c","chong qing cheng qu","500100000000","重庆城区"
5002,50,1,"重庆郊县","c","chong qing jiao xian","500200000000","重庆郊县"
500101,5001,2,"万州","w","wan zhou","500101000000","万州区"
22,0,0,"吉林","j","ji lin","220000000000","吉林省"
2202,22,1,"吉林","j","ji lin","220200000000","吉林市"
220202,2202,2,"昌邑","c","chang yi","220202000000","昌邑区"
46,0,0,"海南","h","hai nan","460000000000","海南省"
469021,46,1,"定安","d","ding an","469021000000","定安县"
`

func sampleDiv(t *testing.T) *divtable.Table {
	t.Helper()
	tb, err := divtable.Parse(strings.NewReader(sampleCSV))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return tb
}

// 市级码没有区县：早先 district 直接取同码的名字，于是 City 和 County 同值
// （「市落县」）。判据现在是表里的层级，不是码也不是名字。
//
// 直辖市另按代码判（不按名字）：地级层是虚的，市名统一取「省名+市」，
// 重庆的「重庆城区/重庆郊县」这类伪市级行更得靠这条挡住。
func TestDivAt(t *testing.T) {
	div := sampleDiv(t)
	cases := []struct {
		code                   int
		province, city, county string
		note                   string
	}{
		{321324, "江苏", "宿迁市", "泗洪县", "区县码"},
		{321300, "江苏", "宿迁市", "", "市级码：不能把市名当县"},
		{320000, "江苏", "", "", "省级码"},
		{110105, "北京", "北京市", "朝阳区", "直辖市区县"},
		{110100, "北京", "北京市", "", "直辖市本级"},
		{310113, "上海", "上海市", "宝山区", "直辖市区县"},
		{500101, "重庆", "重庆市", "万州区", "重庆：父码是「重庆城区」，市名仍取重庆市"},
		{500100, "重庆", "重庆市", "", "重庆城区不是真市"},
		{220202, "吉林", "吉林市", "昌邑区", "吉林市与省同名，不能被当省名清掉"},
		{220200, "吉林", "吉林市", "", "吉林省的吉林市"},
		{469021, "海南", "", "定安县", "省直辖县：父级是省，市为空"},
	}
	for _, c := range cases {
		p, ct, cy := divAt(div, c.code)
		if p != c.province || ct != c.city || cy != c.county {
			t.Errorf("%s code=%d → (%q,%q,%q)，期望 (%q,%q,%q)",
				c.note, c.code, p, ct, cy, c.province, c.city, c.county)
		}
	}
}

// isCityLevel：只有地级市（xx100）算市级，县级市（昆山市）不算，
// 否则合法的县级市会被当成「市落县」丢掉。
func TestIsCityLevel(t *testing.T) {
	s := &scanner{cityCode: map[string]int{
		"宿迁市": 321300, "北京市": 110100, "大理白族自治州": 532900, "阿坝藏族羌族自治州": 513200,
	}}
	cases := map[string]bool{
		"宿迁市": true, "宿迁": true, "北京市": true,
		"大理白族自治州": true, "大理": false,
		"市辖区": true, "省直辖县级行政区划": true,
		"泗洪县": false, "昆山市": false, "朝阳区": false, "": false,
	}
	for in, want := range cases {
		if got := s.isCityLevel(in); got != want {
			t.Errorf("isCityLevel(%q)=%v，期望 %v", in, got, want)
		}
	}
}

// buildCountyCity：省直辖县/县级市在区划里没有地级市父级（父是省），
// 不能当市名补出去，否则扫出来的段会带 City="海口市" 这种瞎填的值。
func TestBuildCountyCity(t *testing.T) {
	const csvData = `id,pid,deep,name,pinyin_prefix,pinyin,ext_id,ext_name
32,0,0,"江苏","j","jiang su","320000000000","江苏省"
3213,32,1,"宿迁","s","su qian","321300000000","宿迁市"
321324,3213,2,"泗洪","s","si hong","321324000000","泗洪县"
3205,32,1,"苏州","s","su zhou","320500000000","苏州市"
320583,3205,2,"昆山","k","kun shan","320583000000","昆山市"
46,0,0,"海南","h","hai nan","460000000000","海南省"
469021,46,1,"定安","d","ding an","469021000000","定安县"
469006,46,1,"万宁","w","wan ning","469006000000","万宁市"
42,0,0,"湖北","h","hu bei","420000000000","湖北省"
429021,42,1,"神农架林区","s","shen nong jia lin qu","429021000000","神农架林区"
`
	tb, err := divtable.Parse(strings.NewReader(csvData))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	got, _ := buildCountyCity(tb)
	if c := got["泗洪县|江苏"]; c != "宿迁市" {
		t.Errorf("泗洪县|江苏 = %q，期望 宿迁市", c)
	}
	if c := got["昆山市|江苏"]; c != "苏州市" {
		t.Errorf("昆山市|江苏 = %q，期望 苏州市", c)
	}
	for _, k := range []string{"定安县|海南", "万宁市|海南", "神农架林区|湖北"} {
		if c, ok := got[k]; ok {
			t.Errorf("%s 不应收录，得到 %q（省直辖单位没有地级父市）", k, c)
		}
	}
}
