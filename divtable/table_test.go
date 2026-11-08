package divtable

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 样本取自上游真实数据，覆盖四个曾经靠 code/100*100 猜错的形状：
// 直辖市省市同名、省直辖县级市、直筒子市补齐区县、港澳三层壳。
const sample = `id,pid,deep,name,pinyin_prefix,pinyin,ext_id,ext_name
11,0,0,"北京","b","bei jing","110000000000","北京市"
1101,11,1,"北京","b","bei jing","110100000000","北京市"
110101,1101,2,"东城","d","dong cheng","110101000000","东城区"
46,0,0,"海南","h","hai nan","460000000000","海南省"
469006,46,1,"万宁","w","wan ning","469006000000","万宁市"
469006000,469006,2,"万宁","w","wan ning","469006000000","万宁市"
44,0,0,"广东","g","guang dong","440000000000","广东省"
4419,44,1,"东莞","d","dong guan","441900000000","东莞市"
441900,4419,2,"东莞","d","dong guan","441900000000","东莞市"
81,0,0,"香港特别行政区","x","xiang gang","810000000000","香港特别行政区"
8100,81,1,"香港特别行政区","x","xiang gang","810000000000","香港特别行政区"
810000,8100,2,"香港特别行政区","x","xiang gang","810000000000","香港特别行政区"
91,0,0,"国外","g","guo wai","0","国外"
`

func load(t *testing.T) *Table {
	t.Helper()
	tb, err := Parse(strings.NewReader(sample))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return tb
}

func TestParseLevels(t *testing.T) {
	tb := load(t)
	// 110000 / 110100 / 110101 / 460000 / 469006 / 440000 / 441900 / 810000
	// 469006000 是补齐层、441900 与 4419 同码、港澳三层壳同码、91「国外」无 ext_id
	if tb.Len() != 8 {
		t.Fatalf("行数 = %d，期望 8", tb.Len())
	}
	cases := []struct {
		code   uint32
		lvl    Level
		name   string
		parent uint32
	}{
		{110000, Province, "北京市", 0},
		{110100, City, "北京市", 110000},
		{110101, County, "东城区", 110100},
		{469006, County, "万宁市", 460000}, // 上游 deep=1，但它是县级
		{441900, City, "东莞市", 440000},   // 补齐区县与市同码，留市级
		{810000, Province, "香港特别行政区", 0},
	}
	for _, c := range cases {
		r := tb.Get(c.code)
		if r == nil {
			t.Errorf("%d 不存在", c.code)
			continue
		}
		if r.Level != c.lvl || r.Name != c.name || r.Parent != c.parent {
			t.Errorf("%d = {%v %q p=%d}，期望 {%v %q p=%d}",
				c.code, r.Level, r.Name, r.Parent, c.lvl, c.name, c.parent)
		}
	}
	if tb.Name(469006000) != "" {
		t.Errorf("补齐层 469006000 不该入表")
	}
}

func TestParentCity(t *testing.T) {
	tb := load(t)
	// 省直辖县级市：父是省，没有地级市父级 → 0（补「海口市」比空着更糟）
	if got := tb.ParentCity(469006); got != 0 {
		t.Errorf("万宁 ParentCity = %d，期望 0", got)
	}
	if got := tb.ParentCity(110101); got != 110100 {
		t.Errorf("东城 ParentCity = %d，期望 110100", got)
	}
	// 直筒子市没有真区县
	if got := tb.ParentCity(441900); got != 0 {
		t.Errorf("东莞是市不是县，ParentCity 应为 0，得到 %d", got)
	}
	if got := tb.ParentProvince(110101); got != 110000 {
		t.Errorf("东城 ParentProvince = %d，期望 110000", got)
	}
}

func TestLookup(t *testing.T) {
	tb := load(t)
	// 「北京市」既是省也是市，两个都要能查到——旧的名→码表被省码遮住，
	// 父市过滤因此全部落空
	got := tb.Lookup("北京市")
	if len(got) != 2 {
		t.Fatalf("Lookup(北京市) = %d 条，期望 2", len(got))
	}
	if got[0].Level != Province || got[1].Level != City {
		t.Errorf("层级顺序不对: %v %v", got[0].Level, got[1].Level)
	}
	if n := len(tb.Lookup("北京")); n != 2 {
		t.Errorf("短名查询 = %d 条，期望 2", n)
	}
	if n := len(tb.Lookup("万宁")); n != 1 {
		t.Errorf("Lookup(万宁) = %d 条，期望 1", n)
	}
}

func TestRowsSorted(t *testing.T) {
	tb := load(t)
	rows := tb.Rows()
	for i := 1; i < len(rows); i++ {
		if rows[i-1].Code >= rows[i].Code {
			t.Fatalf("Rows 未按码升序: %d >= %d", rows[i-1].Code, rows[i].Code)
		}
	}
}

// TestRealTable 有 dbs/ok_data_level3.csv 时校验真表规模；没有就跳过。
func TestRealTable(t *testing.T) {
	path := filepath.Join("..", "dbs", "ok_data_level3.csv")
	if _, err := os.Stat(path); err != nil {
		t.Skip("无 dbs/ok_data_level3.csv")
	}
	tb, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	// 与 GeoCN full.txt 的 3595 个六位码逐一对应（换源不改码，只补层级）
	if tb.Len() != 3595 {
		t.Errorf("行数 = %d，期望 3595", tb.Len())
	}
	byLvl := map[Level]int{}
	for _, r := range tb.Rows() {
		byLvl[r.Level]++
	}
	// 与 full.txt 的旧口径（code%100==0 && code%10000!=0）逐数对齐：
	// 省级 34（含港澳台，不含「国外」占位）、地级 358（含台湾 20 个市县）
	if byLvl[Province] != 34 {
		t.Errorf("省级 = %d，期望 34", byLvl[Province])
	}
	if byLvl[City] != 358 {
		t.Errorf("地级 = %d，期望 358", byLvl[City])
	}
	// 抽查几个曾经踩坑的码
	for code, want := range map[uint32]string{
		469006: "万宁市", 419001: "济源市", 659001: "石河子市",
		320583: "昆山市", 441900: "东莞市", 500100: "重庆城区",
	} {
		if got := tb.Name(code); got != want {
			t.Errorf("%d = %q，期望 %q", code, got, want)
		}
	}
}
