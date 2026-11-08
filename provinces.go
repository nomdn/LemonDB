package main

import . "lemondb/norm"

import "strings"

// 省份识别字典：netname/descr → 省。
// 覆盖 CHINANET 缩写、中文全名、拼音/英文名、主要城市名。
// 覆盖率实测（APNIC inetnum 全量）：CN 对象 86 万，按地址量 79% 可标到省。

// matchProvince 从 netname+descr 挖省份；ispHint 运营商线索（可空）
func matchProvince(netname string, descr []string) (province, ispHint string) {
	// CHINANET-JS / CHINANET-JS-CITY 体系。isp 字段统一纯英，这里直接给英文标准名，
	// 与 CanonicalISP 的归一口径一致，floor.jsonl 里也不会混入中文。
	if strings.HasPrefix(netname, "CHINANET-") {
		seg := strings.SplitN(strings.TrimPrefix(netname, "CHINANET-"), "-", 2)[0]
		if p, ok := ProvinceByAbbr[seg]; ok {
			return p, "China Telecom"
		}
	}
	if strings.HasPrefix(netname, "CHINANET") && len(netname) >= 10 {
		if p, ok := ProvinceByAbbr[netname[8:10]]; ok {
			return p, "China Telecom"
		}
	}
	// 联通/移动的缩写体系（UNICOM-JS / CMNET-JS）
	for prefix, isp := range map[string]string{"UNICOM-": "China Unicom", "CMNET-": "China Mobile", "CU-": "China Unicom"} {
		if strings.HasPrefix(netname, prefix) {
			seg := strings.SplitN(strings.TrimPrefix(netname, prefix), "-", 2)[0]
			if p, ok := ProvinceByAbbr[seg]; ok {
				return p, isp
			}
		}
	}
	hay := netname + " " + strings.Join(descr, " ")
	// 英文省名（APNIC descr 惯例）
	for en, p := range ProvinceByEnglish {
		if strings.Contains(hay, en) {
			return p, ispHintFrom(hay)
		}
	}
	// 中文省名
	for full, p := range ProvinceFull {
		if strings.Contains(hay, full) {
			return p, ispHintFrom(hay)
		}
	}
	// 城市名 → 省
	for c, p := range CityToProvince {
		if strings.Contains(hay, c) {
			return p, ispHintFrom(hay)
		}
	}
	return "", ispHintFrom(hay)
}

// ispHintFrom 从 netname+descr 文本里归一运营商。
//
// 统一走 CanonicalISP：四个可信源对同一家运营商的叫法都不同，不归一就没法
// 一起投票。老实现手写的 switch 只认教育网 / 鹏博士 / 华数 / 广电 / 四大云，
// 三大运营商全靠 matchProvince 开头的 netname 前缀，实测 14 条 APNIC 常见
// 写法只命中 5 条（CHINANET 骨干、CHINATELECOM-GD、纯 descr "China Telecom"
// 全丢）；而且裸 "EDU" 子串会把含 "Education" 的电信段误判成教育网。
func ispHintFrom(hay string) string {
	return CanonicalISP(hay)
}
