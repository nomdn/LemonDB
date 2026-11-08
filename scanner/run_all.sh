#!/usr/bin/env bash
# 扫描入口：v6 与 v4 各起 N 片并行，跑完退出。
# v6 分片全部退出后会落 .v6-done 标记（跑完 / 触顶 max-minutes / 被收尾守护杀掉都算），
# run_v4_final.sh 靠这个标记接管槽位，所以这两个脚本要一起用，build.sh scan 已经串好了。
set -uo pipefail
cd "$(dirname "$0")"

# 记录起跑时刻：run_v4_final.sh 用剩下的预算决定收尾能跑多久
date +%s > .scan-start
rm -f .v6-done

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) BIN=./scan16.exe ;;
  *) BIN=./scan16 ;;
esac

DBS=${DBS:-../dbs}
V6_SHARDS=${V6_SHARDS:-6}
V4_SHARDS=${V4_SHARDS:-6}
MAX_MIN=${MAX_MIN:-240}
LBS_BUDGET=${LBS_BUDGET:-450}

# TEO 控制台会话是可选源：没有凭据就退化成 bilibili/360/本地库
TEO_CONF=${TEO_CONF:-../teo-conf.json}
TEO_ARG=""
[ -f "$TEO_CONF" ] && TEO_ARG="-teo-conf $TEO_CONF"

EXTRA_ARG=""
[ -n "${NO360:-}" ] && EXTRA_ARG="$EXTRA_ARG -no-360"
[ -n "${GAP360:-}" ] && EXTRA_ARG="$EXTRA_ARG -360-gap $GAP360"

echo "== v6 $V6_SHARDS 片 + v4 $V4_SHARDS 片并行（每片上限 ${MAX_MIN} 分钟）=="
V6_PIDS=()
for i in $(seq 0 $((V6_SHARDS - 1))); do
  $BIN -dbs "$DBS" $TEO_ARG -only v6 -shard "$i/$V6_SHARDS" -lbs-budget "$LBS_BUDGET" \
    -out "seg-v6-$i.jsonl" -state "st6-$i.json" -max-minutes "$MAX_MIN" $EXTRA_ARG \
    > "log-v6-$i.txt" 2>&1 &
  V6_PIDS+=($!)
done
V4_PIDS=()
for i in $(seq 0 $((V4_SHARDS - 1))); do
  $BIN -dbs "$DBS" $TEO_ARG -only v4 -shard "$i/$V4_SHARDS" -lbs-budget "$LBS_BUDGET" \
    -out "seg-v4-$i.jsonl" -state "st4-$i.json" -max-minutes "$MAX_MIN" $EXTRA_ARG \
    > "log-v4-$i.txt" 2>&1 &
  V4_PIDS+=($!)
done

# 先只等 v6：它们一退出就落标记，收尾守护才知道该接管了
for p in "${V6_PIDS[@]}"; do wait "$p" 2>/dev/null || true; done
date +%s > .v6-done
echo "v6 分片已全部退出"

for p in "${V4_PIDS[@]}"; do wait "$p" 2>/dev/null || true; done
echo "全部结束"
