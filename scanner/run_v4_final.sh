#!/usr/bin/env bash
# v4 收尾守护：等 v6 分片退出，把它们占用的进程槽位挪给 v4，
# 并把 v4 重切成 V4B_SHARDS 片。旧分片的已完成前缀用 -done-extra 继承，不重扫。
#
# 为什么要切：v4 前缀按 index%6 分片时负载极不均（有一个分片 249 个、另一个 0 个），
# 多分能把长尾摊薄。切完剩下的前缀已经被前一轮扫掉一部分，所以这轮只是补尾。
#
# 退出条件（三者任一，缺一个就会挂到 job 超时）：
#   1. done 数达到清单总数
#   2. run_all.sh 落下 .v6-done 标记（v6 全部退出：跑完 / 触顶 max-minutes / 被杀）
#   3. 总预算 TOTAL_BUDGET_MIN 用尽
set -uo pipefail
cd "$(dirname "$0")"

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) BIN=./scan16.exe; WIN=1 ;;
  *) BIN=./scan16; WIN= ;;
esac

DBS=${DBS:-../dbs}
V6_LIST=${V6_LIST:-$DBS/china6.txt}
SHARDS=${V4B_SHARDS:-12}          # 收尾分片数，与第一轮的 V4_SHARDS 分开，互不干扰
MAX_MIN=${MAX_MIN:-240}           # 第一轮单分片上限（用来推算兜底预算）
BUDGET_MIN=${TOTAL_BUDGET_MIN:-0} # 整个 scan 步骤的扫描预算，0=不限制
POLL=${POLL_SEC:-20}              # 轮询间隔（秒）

# 预算起点：run_all.sh 启动时写入；没有就按现在算
START=$(cat .scan-start 2>/dev/null || true)
[[ $START =~ ^[0-9]+$ ]] || START=$(date +%s)
# 没给总预算（本地直接跑）就退化成「第一轮上限 + 10 分钟宽限」，同样不会挂死
EFF_BUDGET=$BUDGET_MIN
[ "$EFF_BUDGET" -le 0 ] && EFF_BUDGET=$(( MAX_MIN + 10 ))
remain_sec() {
  local left=$(( EFF_BUDGET * 60 - ( $(date +%s) - START ) ))
  [ "$left" -lt 0 ] && left=0
  echo "$left"
}

# v6 是否已全部退出：由 run_all.sh 落标记，不依赖 pgrep（Git Bash 就没有这个命令）
rm -f .v6-done
v6_done() { [ -f .v6-done ]; }

# v6 完成数：所有 st6-*.json 的 done 并集大小（不是简单相加，分片间可能重叠）
count_done() {
  local py
  py=$(command -v python3 || command -v python)
  [ -n "$py" ] || { echo 0; return; }
  "$py" - <<'EOF'
import glob, json
s = set()
for f in glob.glob("st6-*.json"):
    try:
        s |= set(json.load(open(f)).get("done", {}))
    except Exception:
        pass
print(len(s))
EOF
}

# 清单必须先确认可用：TOTAL 算错会让下面的循环永远凑不满
TOTAL=0
if [ -s "$V6_LIST" ]; then
  TOTAL=$(grep -cvE '^[[:space:]]*$' "$V6_LIST" || true)
  [[ ${TOTAL:-} =~ ^[0-9]+$ ]] || TOTAL=0
fi
if [ "$TOTAL" -le 0 ]; then
  echo "::error::v6 清单缺失或为空（$V6_LIST），放弃本轮 v4 收尾" >&2
  exit 1
fi
echo "v6 前缀总数 $TOTAL，等待扫描完成……（预算 ${EFF_BUDGET} 分钟，收尾 $SHARDS 片）"

while :; do
  n=$(count_done)
  [[ $n =~ ^[0-9]+$ ]] || n=0
  if [ "$n" -ge "$TOTAL" ]; then
    echo "v6 全部完成 $n/$TOTAL"
    break
  fi
  if v6_done; then
    echo "::warning::v6 分片已退出但只完成 $n/$TOTAL 个前缀（触顶 max-minutes 或崩溃），直接进入 v4 收尾"
    break
  fi
  if [ "$(remain_sec)" -le 0 ]; then
    echo "::warning::总预算 ${EFF_BUDGET} 分钟用尽（v6 完成 $n/$TOTAL），强制进入 v4 收尾"
    break
  fi
  sleep "$POLL"
done

echo "v6 已完成 $n 个前缀，切换到 v4 $SHARDS 分片"
if [ -n "$WIN" ]; then
  taskkill //F //IM scan16.exe >/dev/null 2>&1
else
  pkill -f 'scan16 -dbs' >/dev/null 2>&1
  # scanner 收到 TERM 会把当前前缀跑完、刷盘后再退，最多等 60 秒；
  # 一直不退（卡在某个前缀）也照常往下走，不能把整轮收尾拖死
  for _ in $(seq 1 30); do
    pkill -0 -f 'scan16 -dbs' >/dev/null 2>&1 || break
    sleep 2
  done
fi

# 第二轮只能用剩下的预算，别把 job 顶穿
RMIN=$(( $(remain_sec) / 60 ))
[ "$RMIN" -gt "$MAX_MIN" ] && RMIN=$MAX_MIN
if [ "$RMIN" -lt 5 ]; then
  echo "::warning::剩余预算不足 5 分钟，跳过 v4 补尾（本轮只有第一轮的 v4 段）"
  exit 0
fi
echo "v4 补尾上限 ${RMIN} 分钟"

TEO_CONF=${TEO_CONF:-../teo-conf.json}
TEO_ARG=""
[ -f "$TEO_CONF" ] && TEO_ARG="-teo-conf $TEO_CONF"

EXTRA=$(ls st4-*.json 2>/dev/null | paste -sd, -)
for i in $(seq 0 $((SHARDS - 1))); do
  $BIN -dbs "$DBS" $TEO_ARG -only v4 -shard "$i/$SHARDS" \
    -lbs-budget 300 -done-extra "$EXTRA" -max-minutes "$RMIN" \
    -out "seg-v4b-$i.jsonl" -state "st4b-$i.json" > "log-v4b-$i.txt" 2>&1 &
done
wait
echo "v4 全部结束"
