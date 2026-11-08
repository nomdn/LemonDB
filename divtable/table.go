// Package divtable 读取 AreaCity-JsSpider-StatsGov 发布的 ok_data_level3.csv
// （省/市/区三级），产出「GB/T 2260 六位码 ↔ 名称 ↔ 父子关系」的区划表。
//
// 上游字段：id,pid,deep,name,pinyin_prefix,pinyin,ext_id,ext_name
//
//   - id / pid 是层级短号（省 2 位、市 4 位、区 6 位），**父子关系是显式给出的**
//   - ext_id 是 12 位原始编号，前 6 位就是 GB/T 2260 区划码（下游只认这个）
//   - deep 0/1/2 = 省/市/区
//
// 为什么不再用 GeoCN 的 full.txt：那份只有「码\t名」两列，父级得自己按
// code/100*100 推，而推出来的层级在三个地方必然错 ——
//
//	① 省直辖县级市在表里没有父行（469000 / 429000 / 419000 / 659000 一个都不存在），
//	   按码推父会推到一个不存在的市，补市时只能靠名字列表硬猜；
//	② 直辖市省与市同名（110000「北京市」/ 110100「北京市」），名→码表被省码先占
//	   住，按父市过滤同名区县会全部落空；
//	③ 直筒子市（东莞 4419、中山 4420、儋州 4604、嘉峪关 6202）的补齐区县与市同码，
//	   只能靠「末两位 00」判层级，判出来又没有区县。
//
// 上游把 pid / deep 直接给了，一次都不用猜。码集合与 full.txt 逐字节对齐
// （3595 个六位码，名称零差异），换源不改变任何码，只是补齐了层级信息。
package divtable

import (
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

// Level 对齐本库的口径，不是上游的 deep：
// 上游把省直辖县级市（万宁 469006、济源 419001、石河子 659001）放在 deep=1，
// 但库里它们属于**县字段**，市字段必须留空 —— 否则「海南省万宁市」会被当成
// 地级市写进库，下游按地级市查表直接落空（区划表里根本没有这条市级行）。
type Level uint8

const (
	Province Level = iota // 省 / 自治区 / 直辖市 / 特别行政区
	City                  // 地级市 / 自治州 / 地区 / 盟 / 直辖市本级伪市
	County                // 区县 / 县级市 / 旗，含省直辖县级市
)

func (l Level) String() string {
	switch l {
	case Province:
		return "省"
	case City:
		return "市"
	case County:
		return "县"
	}
	return "?"
}

// Row 一行区划。
type Row struct {
	Code   uint32 // GB/T 2260 六位码（ext_id 前六位）
	Parent uint32 // 父级六位码；省级为 0。县级指向省级 = 省直辖县级市
	Level  Level
	Name   string // 全名，如「武汉市」「红河哈尼族彝族自治州」
	Short  string // 短名，如「武汉」「红河」
}

// Table 区划表。零值不可用，用 Load / Parse 构造。
type Table struct {
	rows   []Row
	byCode map[uint32]int
	byName map[string][]int
}

// Load 读 ok_data_level3.csv。
func Load(path string) (*Table, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Parse(f)
}

// rawRow CSV 原始行（过滤前的中间形态）。
type rawRow struct {
	id, pid string
	deep    int
	short   string
	name    string
	code    uint32
}

// Parse 从 CSV 流构造表。
func Parse(r io.Reader) (*Table, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true

	head, err := cr.Read()
	if err != nil {
		return nil, fmt.Errorf("读取表头: %w", err)
	}
	col := make(map[string]int, len(head))
	for i, h := range head {
		// 上游文件带 UTF-8 BOM，会粘在第一列上
		col[strings.TrimPrefix(strings.TrimSpace(h), "\ufeff")] = i
	}
	for _, k := range []string{"id", "pid", "deep", "name", "ext_id", "ext_name"} {
		if _, ok := col[k]; !ok {
			return nil, fmt.Errorf("表头缺少 %q 列（实际表头：%v）", k, head)
		}
	}
	at := func(rec []string, key string) string {
		if i := col[key]; i < len(rec) {
			return strings.TrimSpace(rec[i])
		}
		return ""
	}

	var (
		raws    []rawRow
		id2code = map[string]uint32{}
	)
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			// 上游个别行引号异常，跳过坏行继续（整份表几千行，坏一行不值得中断构建）
			continue
		}
		ext := at(rec, "ext_id")
		if len(ext) != 12 {
			continue // 「国外」占位行 ext_id 是 "0"，不是区划
		}
		code, err := parseCode(ext[:6])
		if err != nil {
			continue
		}
		id := at(rec, "id")
		id2code[id] = code
		deep, _ := parseCode(at(rec, "deep"))
		raws = append(raws, rawRow{
			id:    id,
			pid:   at(rec, "pid"),
			deep:  int(deep),
			short: at(rec, "name"),
			name:  at(rec, "ext_name"),
			code:  code,
		})
	}

	t := &Table{
		rows:   make([]Row, 0, len(raws)),
		byCode: make(map[uint32]int, len(raws)),
		byName: make(map[string][]int, len(raws)),
	}
	for _, r := range raws {
		// 补齐层：省直辖县级市的下级是「上级 ID + 000」（419001000），ext_id 与
		// 父行完全相同，不是独立区划。正常 id 最长 6 位，更长的都是补齐。
		if len(r.id) > 6 {
			continue
		}
		lvl := County
		switch {
		case r.deep == 0:
			lvl = Province
		case r.deep == 1 && r.code%100 == 0:
			lvl = City
		}
		// 同码多行：港澳的省/市/区三层壳都是 810000，直筒子市的补齐区县与市同码
		// （东莞 441900）。留层级最浅的那条 —— 直辖市靠这条才能保住「省」与「市」
		// 两条，而不是被其中一条遮掉。
		if i, ok := t.byCode[r.code]; ok {
			if t.rows[i].Level <= lvl {
				continue
			}
			t.rows[i] = mkRow(r, lvl, id2code)
			continue
		}
		t.byCode[r.code] = len(t.rows)
		t.rows = append(t.rows, mkRow(r, lvl, id2code))
	}

	// 按码排序：下游建反查表时有「遍历顺序必须固定」的要求（同省同名县谁先写
	// 谁赢），排一次就不用每个调用点自己 sort
	sort.Slice(t.rows, func(i, j int) bool { return t.rows[i].Code < t.rows[j].Code })
	for i := range t.rows {
		t.byCode[t.rows[i].Code] = i
	}
	for i, r := range t.rows {
		t.byName[r.Name] = append(t.byName[r.Name], i)
		if r.Short != "" && r.Short != r.Name {
			t.byName[r.Short] = append(t.byName[r.Short], i)
		}
	}
	return t, nil
}

func mkRow(r rawRow, lvl Level, id2code map[string]uint32) Row {
	return Row{Code: r.code, Parent: id2code[r.pid], Level: lvl, Name: r.name, Short: r.short}
}

// parseCode 十进制字符串 → 数字，空串/非法得 0。
func parseCode(s string) (uint32, error) {
	var n uint64
	if s == "" {
		return 0, fmt.Errorf("空值")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("非数字: %q", s)
		}
		n = n*10 + uint64(c-'0')
		if n > 0xffffffff {
			return 0, fmt.Errorf("溢出: %q", s)
		}
	}
	return uint32(n), nil
}

// Len 行数。
func (t *Table) Len() int {
	if t == nil {
		return 0
	}
	return len(t.rows)
}

// Rows 全部行（按码升序，返回的是副本，改它不影响表）。
func (t *Table) Rows() []Row {
	if t == nil {
		return nil
	}
	out := make([]Row, len(t.rows))
	copy(out, t.rows)
	return out
}

// Get 取一行，没有返回 nil。
func (t *Table) Get(code uint32) *Row {
	if t == nil {
		return nil
	}
	if i, ok := t.byCode[code]; ok {
		return &t.rows[i]
	}
	return nil
}

// Name 码 → 全名，没有返回空串。
func (t *Table) Name(code uint32) string {
	if r := t.Get(code); r != nil {
		return r.Name
	}
	return ""
}

// Parent 父级码，没有返回 0。
func (t *Table) Parent(code uint32) uint32 {
	if r := t.Get(code); r != nil {
		return r.Parent
	}
	return 0
}

// ParentCity 县级码 → 地级市码。省直辖县级市（父级是省）返回 0：
// 它们在区划里没有地级市父级，补出个「海口市」比空着更糟。
func (t *Table) ParentCity(code uint32) uint32 {
	r := t.Get(code)
	if r == nil || r.Level != County {
		return 0
	}
	if p := t.Get(r.Parent); p != nil && p.Level == City {
		return p.Code
	}
	return 0
}

// ParentProvince 省/市/县码 → 省级码（省级返回自身）。
func (t *Table) ParentProvince(code uint32) uint32 {
	for i := 0; i < 3; i++ {
		r := t.Get(code)
		if r == nil {
			return 0
		}
		if r.Level == Province {
			return r.Code
		}
		code = r.Parent
	}
	return 0
}

// Lookup 名称 → 全部同名的行（全名、短名都认）。
// 同一名称可能跨层级（「北京市」既是省 110000 也是市 110100），调用方按 Level 挑。
func (t *Table) Lookup(name string) []Row {
	if t == nil {
		return nil
	}
	idx := t.byName[name]
	out := make([]Row, 0, len(idx))
	for _, i := range idx {
		out = append(out, t.rows[i])
	}
	return out
}
