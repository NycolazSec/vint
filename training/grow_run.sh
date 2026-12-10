#!/bin/sh
# Grow the model to 18 layers (grow.py), continue pretraining it on
# data/cpt, then fine-tune it and run every test. Waits for running tests
# first. Runs on its own; results land in runs/.
#
#   nohup training/grow_run.sh 350e6 > runs/grow_run.log 2>&1 &
#
# Run it again after a stop: training resumes where it was.
cd "$(dirname "$0")/.." || exit 1
TOKENS=${1:-350e6}
while pgrep -f "finetune[.]sh|hardtest[.]py|training/eval[.]py" > /dev/null; do sleep 30; done
[ -f runs/grow/weights.safetensors ] || .venv/bin/python training/grow.py runs/cpt runs/grow 18 || exit 1
echo "$(date '+%F %T') pretraining the grown model into runs/big ($TOKENS tokens)"
caffeinate -ims .venv/bin/python training/train.py pretrain --init runs/grow --out runs/big --data data/cpt \
  --tokens "$TOKENS" --batch 4 --accum 8 --lr 3e-4 --warmup 500 --eval-every 500 --save-every 250 \
  >> runs/big.log 2>&1 || { echo "$(date '+%F %T') pretraining stopped, see runs/big.log"; exit 1; }
echo "$(date '+%F %T') pretraining done"
training/finetune.sh runs/big-sft runs/big data/cpt
