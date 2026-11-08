package norm

import "testing"

// 用例里的 org 全部是 GeoLite2-ASN / IP2Location LITE ASN 的真实返回文本
// （少数标点差异两个库各有一份）。isp 统一纯英，标准名也是英文。
func TestASNOrgToISP(t *testing.T) {
	cases := []struct {
		org, want string
	}{
		// 归一表一级就能认出的
		{"China Unicom Beijing Province Network", "China Unicom"},
		{"China Mobile Communications Group Co., Ltd.", "China Mobile"},
		{"China Telecom (Group)", "China Telecom"},
		{"China Next Generation Internet CERNET2", "CERNET"},
		{"Tencent Building, Kejizhongyi Avenue", "Tencent Cloud"},
		{"Huawei Cloud Service", "Huawei Cloud"},
		// ASN 专用别名补的
		{"Alibaba (US) Technology Co., Ltd.", "Alibaba Cloud"},
		{"Alibaba (US) Technology Co. Ltd.", "Alibaba Cloud"},
		{"China Education and Research Network Center", "CERNET"},
		{"Great Wall Broadband Network Service Co., Ltd.", "Dr. Peng"},
		{"China Broadcasting Network Co., Ltd.", "China Broadnet"},
		{"Beijing ByteDance Technology Co., Ltd.", "Volcano Engine"},
		{"Beijing Jingdong Century Trading Co., Ltd.", "JD Cloud"},
		{"Beijing Kuaishou Technology Co., Ltd.", "Kuaishou"},
		{"Wasu Media Network Co., Ltd.", "Wasu"},
		// 认不出的纯英 org 原样入库（小厂 ASN 也参与投票）
		{"Nanjing Jiangsu Province P.R.China.", "Nanjing Jiangsu Province P.R.China."},
		{"Guangdong", "Guangdong"},
		{"Zenlayer Inc", "Zenlayer Inc"},
		{"Google LLC", "Google LLC"},
		{"Cloudflare, Inc.", "Cloudflare, Inc."},
		{"United States DOD", "United States DOD"},
		// 占位串 / 非英文仍留空
		{"", ""},
		{"-", ""},
		{"This parameter is unavailable.", ""},
		{"江苏省南京市", ""},
	}
	for _, c := range cases {
		if got := ASNOrgToISP(c.org); got != c.want {
			t.Errorf("%q → %q，期望 %q", c.org, got, c.want)
		}
	}
}
