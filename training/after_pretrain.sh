#!/bin/sh
# After pretraining: fine-tune for conversation, then evaluate. Runs on its
# own, so the chain completes even if nobody is watching.
#
#   nohup training/after_pretrain.sh > runs/after_pretrain.log 2>&1 &
cd "$(dirname "$0")/.." || exit 1
while pgrep -f "train.py pretrain" > /dev/null; do sleep 60; done
if ! grep -q '^done' runs/pre.log; then
  echo "$(date '+%F %T') pretraining stopped before the end: resume it with train.py pretrain, then rerun this script"
  exit 1
fi
echo "$(date '+%F %T') pretraining done, fine-tuning"
caffeinate -ims .venv/bin/python training/train.py sft --init runs/pre --out runs/sft --data data/sft.jsonl \
  --batch 4 --accum 8 --lr 2e-4 --epochs 4 --eval-every 50 --save-every 50 > runs/sft.log 2>&1 || exit 1
echo "$(date '+%F %T') fine-tuning done, evaluating"
caffeinate -ims .venv/bin/python training/eval.py > runs/eval.txt 2>&1
echo "$(date '+%F %T') all done"
