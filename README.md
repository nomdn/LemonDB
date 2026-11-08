# LemonDB

全球 IP 归属地 + ASN 离线库构建器，中国大陆是高精度层（省 / 市 / 区县 + 运营商），境外由 GeoLite2 / dbip / IP2Location 打底。输入 APNIC WHOIS + 若干在线/离线数据源，输出可直接查询的 mmdb：

| 产物 | 内容 | 覆盖 |
|---|---|---|
| `LEMON-LOCATION.mmdb` | 全球：国家 / 省 / 市 / 区县 + 经纬度（**统一 WGS-84**，境内境外一个坐标系，上高德底图由读方自转 GCJ）；中国大陆含英文运营商 | 575 万条 maxmind 打底 + CN 高精度层覆盖 |
| `LEMON-ASN.mmdb` | 全球自治系统号 + 组织名 | GeoLite2-ASN 打底 + APNIC CN 精修，约 117 万前缀 |

`CN-LOCATION.mmdb` / `CN-ASN.mmdb` 是构建中间产物（仅中国大陆、CN 层原始形态），不对外发布。

单树双栈，读取侧用任意标准 mmdb 库即可（`maxminddb-golang`、`maxminddb`、`libmaxminddb`），零适配。

**输出字段**：`country`（含 `iso_code` / `names`）、`subdivisions`、`city`、`district`、`isp`、`location`。`type` 已废弃、不入库。`isp` 统一纯英（见下文「运营商只认四个可信源」）。

`division_code`（GB/T 2260）是**构建期内部字段**，两阶段处理：`merge` 写进中间产物 `CN-LOCATION.mmdb`，`world` 拿它查政府驻地坐标，写入终库前由 `stripBuildOnly` 从所有记录里剥掉。所以对外的 `LEMON-LOCATION.mmdb` 不带码，境内坐标照常有；坐标不会再因「先把码一刀切掉」而丢。

## 架构

```
APNIC whois dump ──► floor（WHOIS 底线：省 + 运营商 + 类型）
                     ├─► china.txt / china6.txt（CN 公告段清单，同一份 dump 生成）
                     └─► CN-ASN.mmdb（APNIC 区域 ASN）
                                  │
                                  ▼
                       scan（多源采样 + 投票 + 合并段）
                         v4 /24 一格、v6 /36 一格
                                  │ seg-v4*.jsonl / seg-v6*.jsonl
                                  ▼
                       merge（底线 + 扫描段 → CN-LOCATION.mmdb）
                         直辖市补市 / 有县无市投票补市 / 假县清洗 / 宽段按县切分 / adcode 内部消歧
                                  │
                                  ▼
                       world（maxmind 打底 + ip2location 补坐标 + CN 覆盖）
                                  │
                                  ▼
                       LEMON-LOCATION.mmdb ──► check（覆盖面 + 独立回查）

CN-ASN.mmdb ──► asn（GeoLite2-ASN 打底 + dbip 补漏 + APNIC CN 精修）──► LEMON-ASN.mmdb
```

关键原则：**一个主源 + 多个陪跑源 + 同省投票仲裁**，不是链式兜底。每个采样点查全部源、全部写入 `sources`，同省票多者胜、平票按源优先级。这样任何单一源的抖动都不会直接污染结果。

## 数据源与角色

| 源 | 类型 | 粒度 | 参与方式 | 限制 |
|---|---|---|---|---|
| **360** | 在线 | 省/市/**县** | v4 主源 | 唯一远程县级源；**仅 v4**；高频会 403，间隔 ≥120ms；**ISP 数据过老，不采信** |
| **bilibili** | 在线 | 省/市 | v4/v6 主源 | 给市最准（v6 85.8%），但只覆盖 41.3% 的段；`x/web-interface/zone` 已失效，用 `api.live` 那个；**ISP 不采信**：对 BGP / Anycast / 云上 IP 一律返「移动 / 电信 / 联通」之一 |
| **TEO** | 在线 | 省/市 + 运营商 | 已退出 CI | 覆盖最广但只 38.2% 给到市；依赖控制台 cookie 会过期。CI 不再使用，本地扫描可通过 `-teo-conf` 自选启用；**ISP 是四个可信源之一** |
| **GeoCN** | 本地 | 省/市/**县** | 陪跑 + 回填 | v6 部分 75% 只到省；宽段拆分的主力；**ISP 不采信** |
| **ZX ipv6wry** | 本地 | 省/市 | v6 补市 | 省一致才采纳，绝不用它改省（会把移动大段判错） |
| **ip2region** | 本地 | 省/市 | 陪跑 | v6 布局无区县字段，对移动大段一律给"北京市"；**ISP 不采信** |
| **LBS（腾讯位置）** | 在线 | 省/市 | 仅兜底 | v6 实测返回 382 无法定位；v4 省一致仅 60%，不参与投票 |
| **GeoLite2 / dbip / ip2location** | 本地 | 世界 | world / asn 层 | 中国只到国家级，不参与 CN 层；ASN 层给全球打底；**GeoLite2-ASN / IP2Location LITE ASN 的组织名是 ISP 可信源** |

## 目录

```
main.go               floor：APNIC → floor.jsonl / CN-ASN.mmdb / china*.txt
scanner/              scan：采样、多源查询、投票、合并段
  run_all.sh          v6/v4 各 N 片并行入口
  run_v4_final.sh     v6 跑完后把槽位接管给 v4，切 12 片续跑
merge/                merge：底线 + 段 → CN-LOCATION.mmdb
  split.go            宽段按区县变化点切分
world/                world：全球库分层合并 → LEMON-LOCATION.mmdb
asn/                  asn：全球 ASN 分层合并 → LEMON-ASN.mmdb
check/                验收：覆盖面 + 独立回查
lookup/               单 IP 查询
stats/                覆盖率统计
rescan/               定向补扫（逐 /24 查 360，供宽段重算用）
filter/               用 GeoLite2 清洗公告段里的境外段
divtable/             区划表：AreaCity 省/市/区三级 CSV → 码 / 名称 / 父级 / 层级
mmdbls.py             纯 Python 的 mmdblookup 替代（打印结构 / --json）
scripts/fetch-dbs.sh  依赖库下载（CI 与本地共用，链接同 ipw-cn src/ipdb）
build.sh              一键流水线
```

## 构建

### 本地

```bash
# 1. 拉依赖库（链接取自 ipw-cn src/ipdb 的同款下载表；国内可加 GH_PROXY 加速前缀）：
./build.sh dbs
#    或 GH_PROXY=https://gh-proxy.com ./build.sh dbs
#    可选库（dbip-asn-lite / dbip-city / qqwry）：./scripts/fetch-dbs.sh dbs --optional

# 2. 把 APNIC dump 解压到根目录：
#    inetnum inet6num aut-num route route6

# 3. 全流程
./build.sh all

# 或分阶段
./build.sh floor     # WHOIS 底线（5 分钟，顺带生成 china.txt / china6.txt）
./build.sh scan      # 在线扫描（4 小时量级，可反复执行，状态续跑）
./build.sh merge     # 合并扫描段（20 秒）
./build.sh world     # 全球库（7 分钟）
./build.sh asn       # 全球 ASN（7 秒）
./build.sh check     # 验收
```

`scan` 可以随时中断重跑：每个分片有 `st*.json` 状态文件，已完成的前缀不会重扫。

### CI

`.github/workflows/build.yml` 每月 1 号自动跑，也可以手动触发（支持 `skip_scan` 只重建底线）。

**不再需要手工准备 release**：依赖库由 `.github/actions/fetch-dbs` 调
`scripts/fetch-dbs.sh` 直接下载——就是 ipw-cn 仓库 `src/ipdb/ipdb.go` 里生产环境
日更用的那张下载表（GeoLite2-City / GeoLite2-ASN、GeoCN.mmdb、ip2region v4/v6、
IP2Location DB11、ZX ipv6wry 等），按月缓存（`dbs-YYYYMM`），月初自动换新。
ZX 的 `ipv6wry.db` 来自 https://ip.zxinc.org/ip.7z（该库 2021 年后停更，仅用来给
v6 补市，解压工具缺失或站点不可达时自动跳过）。

**区划表不再取 GeoCN 的 `full.txt`**，直接下
[xiangyuecn/AreaCity-JsSpider-StatsGov](https://github.com/xiangyuecn/AreaCity-JsSpider-StatsGov)
release 里的 `ok_data_level3-4.csv.7z`，解出三级的 `ok_data_level3.csv`
（7z 里还有四级的乡镇表，不用）。理由：`full.txt` 只有「码 + 名」两列，父级得
按 `code/100*100` 推，推出来必然错三处——省直辖县级市（万宁 `469006`）会推到
根本不存在的 `469000`、直辖市省与市同名（`110000` / `110100` 都是「北京市」）
让名→码表被省码遮住、直筒子市（东莞 `441900`）的补齐区县与市同码。上游 CSV
把 `pid` / `deep` 直接给了，层级和父级一次都不用猜。**两边码集合逐字节对齐**
（3595 个六位码、名称零差异），换源不改变任何一条记录的码。

区划表是每月重新下载的，需要 7z（`apt install p7zip-full`；Windows 用
`winget install 7zip`，脚本也会去探 `C:\Program Files\7-Zip\7z.exe`）。

`china.txt` / `china6.txt` 同样不用手工维护：floor 阶段从同一份 APNIC dump 生成
（按 `country: CN` 收全量、合并重叠区间后转 CIDR，约 4237 段 / 334.7M 地址），
通过 `cover` artifact 传给 scan 和 publish。

**只发布全球版**：release 里是 `LEMON-LOCATION.mmdb` + `LEMON-ASN.mmdb`；
`CN-LOCATION.mmdb` / `CN-ASN.mmdb` 是中间产物，不进 release。

**TEO 已退出 CI**（cookie 会过期，不适合无人值守）。CI 只靠 360 / bilibili / 本地库投票，本地扫描想加回 TEO 用 `-teo-conf` 指定会话文件即可。

> CI 跑在海外 runner 上，360 / bilibili 的可用性和国内不一致，量大的构建建议本地跑、CI 只做兜底重建。

## 各阶段要点

### floor（WHOIS 底线）

从 APNIC `inetnum` / `inet6num` 挖省名：`CHINANET-XX` / `CMNET-XX` / `UNICOM-XX` 缩写、中英文省名、城市名映射；再从 `netname` / `descr` 归一出英文运营商。不再产 `type`（该字段已取消）。

产出 `floor.jsonl` 作为"兜底段"：扫描拿不到答案的地址用它填省和运营商。**省市县不覆盖扫描结果**（只在空白处生效），运营商由下面那套独立口径决定。

**运营商只认四个可信源，改成投票定案**（不再是「谁先给非空值谁赢」）。`merge` 的 `pickISP` 把四张票全收齐，先归一到同一套**英文标准名**，票多者胜；四个源都不给值就留空。最终 `isp` 字段统一纯英：大厂 / 三大运营商归到 `China Telecom` / `China Mobile` / `China Unicom` / `Alibaba Cloud` 这类标准名，归一表认不出的小厂 ASN 直接写英文 org 原名（`United States DOD`、`Amazon.com, Inc.`）。理由很简单：小厂候选集是无限的，硬翻成中文才会引入噪声；字段本身是纯英时，英文注册名就是有效值，也不存在中英混排。

| 票源 | 通道 | 典型叫法 |
|---|---|---|
| `teo` | 扫描段里唯一采信的 ISP 文本（腾讯 EO 实测），主源或 `teo_verify` / `teo_conflict` 陪跑；同一实测源只算一票。TEO 已退出 CI，本地 `-teo-conf` 启用时才有 | 中国移动 / 中国电信 |
| `whois` | `floorAt`：APNIC WHOIS 底线，`provinces.go` 从 `netname`/`descr` 归一出来 | 移动 / 电信 / CHINANET |
| `ip2locationasn` | `dbs/IP2LOCATION-LITE-ASN.IPV6.BIN`，按段起始 IP 查 `As`（ASN 组织名） | China Mobile Communications Group Co., Ltd. |
| `geoliteasn` | `dbs/GeoLite2-ASN.mmdb`，查 `autonomous_system_organization` | Chinanet / China Unicom Beijing Province Network |

其余一律不采信：360 / bilibili / geocn / ip2region / zx 自带的 ISP 文本都是二手快照（GeoCN 本身就是「扫公开免费 API」的离线快照、ZX 2022 年停更、360 停在铁通 / 网通并入之前，实测还会把省名、企业名当运营商返）。**bilibili 尤其不能进 ASN / ISP 投票**：它对 BGP / Anycast / 云上 IP 会随意返「移动 / 电信 / 联通」之一，等于给这类段随机挂一个家宽运营商。`scanner` 侧 360（`parse360Answer`）与 bilibili（`parseBilibiliAnswer`）的 answer 都直接不带 ISP，连 `sig()` 都不会被这种抖动切碎段；`merge` 侧扫描段白名单 `trustedISPSources` 只有 `teo` 一项，历史 seg 里的脏值也挡在外面 —— 另外三个不走 `Sources`，各有自己的通道。**只剔除 ISP，地理投票仍用 bilibili**（给市最准）。

**命名归一**（`norm/canonical_isp.go` 的 `CanonicalISP`）：各库对同一家运营商的叫法完全不同，不先归一就会把「四票都投移动」算成四个不同运营商。标准名是英文（`China Telecom` / `China Mobile` / `China Unicom` / `CERNET` / `Alibaba Cloud` …），所以 TEO 的中文、WHOIS 的简称、两个 ASN 库的英文注册名都能计到同一个键上。它是一张有序 needle 表：先拦老网通（`China Netcom` 压扁后是 `CHINANETCOM`，含 `CHINANET`，不拦会误判成电信），再用 `CERNET` / `CHINAEDUCATION` 这类完整词而不是裸 `EDU`（否则电信段 descr 里的 `Education` 会被判成教育网）。`norm.ASNOrgToISP` 与 floor 的 `ispHintFrom` 都委派到它；顺带把 floor 侧三大运营商只能靠 `netname` 前缀的漏判补上（14 条常见 APNIC 写法实测从 5 条命中提到全中），并修掉 `netname[8:10]` 在 9 字符 netname 上的越界崩溃。

**叫法差异按真实库对齐**：抽样 22800 个 IP 查两个 ASN 库，`Chinanet` / `China Telecom` / `China Telecom (Group)` / `CHINATELECOM … 5G Network` / `Qinghai Telecom` 等 82 种写法全部落到「电信」；`Shandong / Henan / Hebei / Shanghai / Tianjin / HeiLongJiang Mobile Communication …` 这类**不带 China 的省公司名**用「中国省名拼音前缀」规则兜底（否则 246 次全漏票）。反过来不能用裸 `TELECOM` / `NETCOM`，也不能把 `CHINANET` 当任意子串：`Korea Telecom`（1579 次）、`British Telecommunications`、`China Networks Inter-Exchange`（压扁后同样以 `CHINANET` 开头）、`Arabian Internet & Communications`（含 `NETCOM`）都会误判成中国运营商。收紧后「电信」写法从 354 种降到 82 种，「移动」从 9 种升到 18 种；海外 / 企业名不再误判成中国三大运营商，它们若来自 ASN 库则按纯英口径保留英文 org 原文。`CleanOrgName` 只拦非 ASCII、占位串和超长 descr。

**纯英兜底只对 ASN 两票生效**：`ballotISP` 里 `ip2locationasn` / `geoliteasn` 走 `ASNOrgToISP`（归一表未命中 → 英文 org 原名），`teo` / `whois` 只走 `CanonicalISP`。原因是 WHOIS 的 `descr` 里常有 `Guangdong`、`Nanjing Jiangsu Province` 这类英文地名，让它们借兜底入库只会把地名写成运营商。两个 ASN 查询器因此返回**原始 org**，归一统一放到投票层做。

**裁决**：票数降序 → 平票按 `ispVotePrio`（`teo` > `ip2locationasn` > `geoliteasn` > `whois`）→ 再按名字字典序，保证同一份输入结果固定（沿用 `scanner.arbitrate` / `voteCityByCounty` 的口径）。WHOIS 排最后，因为 `netname` 是注册时填的历史归属，最容易被地址重组 / 转售覆盖。改成投票同时修掉了旧实现「WHOIS 一有值就短路」的问题：两个 ASN 库现在必然都查，一致即可盖过 WHOIS 的孤票；两个库虽源自同一批注册数据，但实测 1.6% 的位置连 ASN 号都不同，各给一票正好让单库噪声被另一库消掉。ASN 参数 `-asn-ip2loc` / `-asn-geolite`，缺库不致命，只是少一票。

### scan（采样 + 投票）

- v4 按 `/24` 一格（一个市/县级分配单元），v6 按 `/36` 一格；`/7` 及更宽的公告段把格宽放大到 `L+16`，上限 65536 格。
- 每格取中点，查全部源 → 同省投票 → 平票按优先级 `360 > bilibili > teo > zx > ip2region > geocn`。这是**地理**投票，bilibili 照常参与；ISP 走上面那套独立口径，不在这里投。
- 相邻同签名的格合并成段，段里保留全部源的原始答案（`sources` 字段），供 merge 阶段回填。
- 并发：12 个进程共用一条出口 IP，360 会被限流，基准间隔 40ms 起、失败自动降速；被封时用 `-no-360` 跑完剩余前缀。

### merge（合成 CN 库）

按顺序做五件事，每一步都对应一个曾经踩过的坑：1. **底线入库**，直辖市「省即市」补 `city`（源对北京只给省，`city` 为空会让下游误判缺市）
2. **扫描段入库**，按 span 从大到小插，小段自然覆盖粗段
3. **假县清洗**：`county == city` 是市级回落产物（`宿迁市/宿迁市`），先清空**再**从陪跑源回填真县——顺序反了会把真县挡在门外（`36.149.123.193` 丢泗洪县就是这么来的）
4. **宽段按县变化点切分**：有县且跨多个 `/24` 的段，逐 `/24` 查 GeoCN 重算区县，连续同结果的并成一个区间。段内普遍跨 2–6 个区县（哈尔滨一个 `/19` 里有南岗/双城/松北/通河/香坊），保留段代表值等于对多数地址给错
5. **adcode**：同名区县（`南山区` 在鹤岗也在深圳）按父市匹配（父级直接取区划表的 `pid`，不再按 `c/100*100` 推），不能只按名字取首个。父市按「地级市」单独查表——直辖市省与市同名（`110000 北京市` / `110100 北京市`），查「名→码」会拿到省码，父市过滤就全落空，`上海宝山区` 会被兜底成 `230506`（双鸭山）。县不在该市下时只在**同省**里找唯一候选（海南的省直辖县级市 `澄迈县 469023` 在区划里的父级是省 `460000`，没有地级市这一层），同省还有多个同名或一个都不在本省就退回市码——**绝不用别的市/别的省的同名县码**。同省多个市共用同一县名（`铁西区` 在沈阳也在鞍山、`鼓楼区` 在南京也在徐州）无法只看名字定市，「县→市」反查表直接不收录（宁缺勿错）。**县级市**（`江苏省徐州市新沂市`、`云南省红河哈尼族彝族自治州个旧市`）必须落在**县字段**而不是市字段：360 就这么返回，实测占真实样本 16.5%（533 条里 88 条），旧规则（县只认 `县/区/旗`）会让这 88 条整段丢掉，只剩「到市」精度。省直辖县级市（`海南省万宁市万宁市`）的重复写法说明前一个不是地级市，市字段要主动让出来——否则 `万宁市` 会当地级市写进库，下游按地级市查表直接落空；这类单位在区划表里的父级是省（`pid` 指向省，没有地级市这一层），合并侧补市必须校验「候选在区划表里是地级市」。**有县无市**（360 对省直辖县级行政区只给县不给市，还会把县名拼两遍：`海南省定安县定安县`）先做县名归一——对半重复折叠、剥掉混入的地级名前缀（`和田地区和田县` → `和田县`），再从陪跑源的市解析里投票补市；**候选市必须真的下辖这个县**（scanner 侧 `cityHasCounty`、merge 侧同口径），投标不出就保持市为空：海南定安/湖北神农架本来就没有地级市，硬填「海口市」比空着更糟。scanner 写段阶段补市也走这条闸，且不会用候选源的空县覆盖主源已有的县
6. **v6 区县蒸馏**（`-prev 上一版库`）：TEO 退出 CI 后新扫描产不出 v6 县，逐个遍历上一版**带县的 v6 前缀**（约 5000 个），到新版查同一位置——新版已有县不碰；省不一致、市冲突、**上一版自己缺市**（县的归属无从确认）、**县不在该市下**（按行政区划表校验）一律放弃（宁缺勿错）；新版完全没数据的位置整条从上一版搬。补县后按「省-市-县」**内部校验并修正区划码**（否则会出现「县名 + 市码」，新版有市无县的记录里 82.7% 带市码）；这个码写进中间库供 world 查坐标，不进终库。`-prev` 指上一版 `CN-LOCATION.mmdb` 时能直接沿用旧码，指 `LEMON-LOCATION.mmdb`（无码）则按名字重算，两者都可用。`-prev` 与 `-out` 同路径直接报错退出。
   CI 的蒸馏源按 `latest tag → GitHub 最新 release → 最近若干月度 tag` 顺序回退，只认带 `LEMON-LOCATION.mmdb` 的版本；全都拿不到时会 `::warning::`，源库里一条带县 v6 都没有时也会告警——`latest` 只是个可变别名，被删或建歪了不能让它静默失效，否则 v6 县每代净流失一次。

### world（世界库）

`GeoLite2 打底 → IP2Location 补坐标/城市 → CN 层覆盖`。

CN 段覆盖时，用中间库 `CN-LOCATION.mmdb` 带来的 `division_code` 查 `divcoords/division-coords.json` 拿政府驻地坐标：区县级 5 km、市级 15 km（取最小编号区县，即主城区）、省级 100 km（省会）。**不给 CN 段挂 maxmind 坐标**——GeoLite2 对中国只有国家级默认点，挂上去会和省级结果打架。码只服务于这一步：`world` 的 `insert` 在写终库前统一调 `stripBuildOnly` 剥掉它，所以 `LEMON-LOCATION.mmdb` 不带码但带坐标。读没有码的旧库时自动退化为不挂境内坐标，仍兼容。

### asn（全球 ASN）

`dbip-asn-lite 补漏 → GeoLite2-ASN 主力 → APNIC CN 精修`（后写的覆盖同前缀）。

三个源都是 GeoLite2 兼容的 `autonomous_system_number` / `autonomous_system_organization` 两个键，直接搬运不重编码。APNIC 只覆盖亚太，境外全靠 GeoLite2/dbip；CN 段的组织名（中英文）由 floor 从 WHOIS 挖出，比 GeoLite2 准，所以盖在最上面。

### check（验收）

```bash
./check/check -mmdb CN-LOCATION.mmdb -cover dbs/china.txt -n 800           # 公告段覆盖
./check/check -mmdb CN-LOCATION.mmdb -segs "scanner/seg-*.jsonl" -n 300 -w 8  # 独立回查
```

比对口径要注意：市名用「省即市 + 互为前缀」宽松比较，严格相等会把直辖市和自治州判成不一致。

## 当前基线

```
LEMON-LOCATION.mmdb 57.4 MB  maxmind 5,757,408 条 + CN 层 373,732 段
LEMON-ASN.mmdb      13 MB    GeoLite2-ASN 1,101,739 + APNIC CN 68,277 前缀
CN-LOCATION.mmdb     3.17 MB  v4 288,035 前缀（省 100% / 市 99.5% / 县 70.9%）
                             v6  90,266 前缀（省 100% / 市 88.1% / 县  5.6%）
CN-ASN.mmdb          1.5 MB  v4 46,405 / v6 21,873 前缀，去重 11,862 个 ASN
```

验收：独立回查 301 段，省 99.0%、市 100%、县 68.1%；公告段抽样 v4 96.6%、v6 86.3% 有记录（缺口是公告段里混入的境外/anycast 段）。

## 已知限制

| 项 | 现状 | 原因 |
|---|---|---|
| v6 县 5.6% | 上限约 9.6% | GeoCN 的 v6 数据 75% 只到省，`/48` 再采样也挖不出；360 不支持 v6 |
| v6 市 88.1% | 剩余 12% 是移动骨干 anycast + 四源全空 | `2409:2000::/24` 抽 20 点有 12 个返回"亚太地区"，给市反而是错的 |
| 区县准确率 ~50% | 天花板 | 抽 50 个有县前缀用 360 反查：区县完全命中 46%、同市异县 52%、跨市 2%。两个独立源在同一个 `/24` 上对区县也只有 52% 共识 |
| ASN 源月更 | GeoLite2-ASN / dbip 是月级快照 | 免费源没有日更通道，商业库是最终出路 |
| 境外城市中文名 | 部分是英文 | IP2Location 补的城市没有中文映射表 |

## 工具

```bash
# 查任意 IP（树状 + 类型标注）
python mmdbls.py LEMON-LOCATION.mmdb 8.8.8.8 --meta
# JSON 输出
python mmdbls.py CN-LOCATION.mmdb 114.114.114.114 223.5.5.5 --json
# Go 版单点查询
go run ./lookup -mmdb CN-LOCATION.mmdb 8.8.8.8
# 覆盖率统计
go run ./stats -mmdb CN-LOCATION.mmdb
```

`mmdbls.py` 是自己解析 MMDB 二进制的（Windows 没有官方 `mmdblookup` 二进制），保留值的原始类型，输出与 `mmdblookup` 对齐，已和官方 `maxminddb` 库交叉验证一致。

## 维护提示

- **360 会封 IP**，12 进程 × 40ms 被封过；6 进程 × 120ms 是实测安全值。被封后用 `-no-360` 收尾，那批前缀没有县级数据（约 0.11%）——可以用 `scanner/r4list.txt` 的生成方式（收集缺 360 源的 /24）+ 独立 state 补扫，段会以 `seg-v4r-*.jsonl` 并入 merge。
- **坐标表 `divcoords`** 是外部仓库，每月更新；重跑 world 即可更新坐标，不用重扫。
- **改 merge 的清洗逻辑时**，记得同时看 `check` 侧的比对口径——两边都用严格相等会互相骗过。
