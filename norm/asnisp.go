package norm

// ASNOrgToISP 把 ASN 的组织名归一成 isp，供两个 ASN 库查完直接投票。
//
// 归一规则统一收进 canonical_isp.go 的 CanonicalISP：四个可信源对同一家
// 运营商的叫法都不一样，只有共用一张有序规则表，票才能计到一起。
//
// 与 CanonicalISP 的区别只在「认不出怎么办」：这里允许纯英文 org 原名直接
// 作为 isp（CleanOrgName）。needle 表只能覆盖有限的中国运营商和云厂商，
// 而小厂 ASN 的候选集是无限的 —— isp 既然统一纯英，英文注册名就是有效值，
// 不必硬翻成中文，也不该白白丢票。非英文文本仍一律留空。
func ASNOrgToISP(org string) string {
	if s := CanonicalISP(org); s != "" {
		return s
	}
	return CleanOrgName(org)
}
