#!/bin/sh
# Continued pretraining of runs/pre on fresh text (data/cpt), then a new
# fine-tune from it and every test. Runs on its own; results land in runs/.
#
#   nohup training/long_run.sh 165e6 > runs/long_run.log 2>&1 &
#
# Run it again after a stop: training resumes where it was.
cd "$(dirname "$0")/.." || exit 1
TOKENS=${1:-165e6}
echo "$(date '+%F %T') continued pretraining into runs/cpt ($TOKENS tokens)"
caffeinate -ims .venv/bin/python training/train.py pretrain --init runs/pre --out runs/cpt --data data/cpt \
  --tokens "$TOKENS" --batch 4 --accum 8 --lr 3e-4 --warmup 300 --eval-every 500 --save-every 250 \
  >> runs/cpt.log 2>&1 || { echo "$(date '+%F %T') continued pretraining stopped, see runs/cpt.log"; exit 1; }
echo "$(date '+%F %T') continued pretraining done"
training/finetune.sh runs/sft3 runs/cpt data/cpt
