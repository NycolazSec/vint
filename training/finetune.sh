#!/bin/sh
# Fine-tune again from a pretrained model, then run every test at the
# three effort levels. Runs on its own; results land in runs/.
#
#   nohup training/finetune.sh runs/sft2 > runs/finetune.log 2>&1 &
#   training/finetune.sh runs/sft3 runs/cpt data/cpt   # out, base model, replay text
cd "$(dirname "$0")/.." || exit 1
OUT=${1:-runs/sft2}
INIT=${2:-runs/pre}
REPLAY=${3:-data}
NAME=$(basename "$OUT")
echo "$(date '+%F %T') fine-tuning $INIT into $OUT"
caffeinate -ims .venv/bin/python training/train.py sft --init "$INIT" --out "$OUT" --data data/sft.jsonl \
  --batch 4 --accum 8 --lr 2e-4 --epochs 2 --replay 0.15 --replay-data "$REPLAY" --eval-every 50 --save-every 50 > "runs/$NAME.log" 2>&1 || exit 1
echo "$(date '+%F %T') fine-tuning done, evaluating"
caffeinate -ims .venv/bin/python training/eval.py --run "$OUT" > "runs/eval-$NAME.txt" 2>&1
for e in low medium high max; do
  caffeinate -ims .venv/bin/python training/hardtest.py --run "$OUT" --effort $e > "runs/hardtest-$NAME-$e.txt" 2>&1
done
echo "$(date '+%F %T') all done"
