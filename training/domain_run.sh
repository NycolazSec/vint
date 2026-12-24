#!/bin/sh
# Domain stage of the clean rebuild: once training/clean_run.sh has finished
# runs/clean-big, continue it on human-written networking, system
# administration and defensive security documentation (corpus-domain/, see
# corpus-domain/SOURCES.yaml), with a replay of the clean corpus.
#
#   1. tokenize corpus-domain/ with the clean tokenizer   -> data-domain/
#   2. wait for runs/clean-big/.done
#   3. measure runs/clean-big on data-domain (baseline)  -> runs/eval-loss-clean-big.json
#   4. continued pretraining from runs/clean-big          -> runs/clean-dom
#   5. measure runs/clean-dom on the same windows        -> runs/eval-loss-clean-dom.json
#
# Nothing here touches runs/clean-*, data-clean/ or the current model.
#
#   unsetopt bg_nice; nohup training/domain_run.sh > runs/domain_run.log 2>&1 &
#
# Run it again after a stop: every step resumes or is skipped once done.
cd "$(dirname "$0")/.." || exit 1
PY=.venv/bin/python
TOK=data-clean/tokenizer.json
OUT=runs/clean-dom
BUDGET=${BUDGET:-250e6}
log() { echo "$(date '+%F %T') $*"; }

caffeinate -ims -w $$ &  # keep the Mac awake as long as this script runs

mkdir -p data-domain
touch data-domain/.metadata_never_index
if [ ! -f data-domain/.tokenized ]; then
  names=$(cd corpus-domain && ls ./*.txt | sed 's|^\./||')
  [ -n "$names" ] || { log "no corpus-domain/*.txt: run training/build_domain_corpus.py"; exit 1; }
  log "tokenizing corpus-domain: $(echo $names)"
  # shellcheck disable=SC2086
  $PY training/tokenize_corpus.py $TOK corpus-domain data-domain $names > runs/domain-tokenize.log 2>&1 ||
    { log "tokenizing failed, see runs/domain-tokenize.log"; exit 1; }
  for f in rfc_clean wiki_fr_tech wiki_fr_general wiki_en_tech wiki_en_general; do
    for s in train val; do ln -sf "../data-clean/$f.$s.bin" "data-domain/$f.$s.bin"; done
  done
  for s in train val; do ln -sf "../data-clean/cpt/wiki_fr_general2.$s.bin" "data-domain/wiki_fr_general2.$s.bin"; done
  touch data-domain/.tokenized
fi

while [ ! -f runs/clean-big/.done ]; do
  if ! pgrep -f "training/clean_run.sh" > /dev/null; then
    log "training/clean_run.sh is not running and runs/clean-big is not finished: stopping"
    exit 1
  fi
  sleep 300
done

tokens=$($PY training/plan_domain_mix.py data-domain "$BUDGET" 2>> runs/domain-tokenize.log) || exit 1
log "mix written to data-domain/mix.json, budget $tokens tokens"

if [ ! -s runs/eval-loss-clean-big.json ]; then
  log "baseline: runs/clean-big on data-domain"
  $PY training/eval_loss.py runs/clean-big data-domain > runs/eval-loss-clean-big.json 2>> runs/domain-tokenize.log ||
    log "baseline failed (training goes on)"
fi

if [ ! -f "$OUT/.done" ]; then
  log "training $OUT"
  caffeinate -ims $PY training/train.py pretrain --out "$OUT" --init runs/clean-big --tokenizer $TOK \
    --data data-domain --tokens "$tokens" --batch 4 --accum 8 --lr 2e-4 --warmup 300 \
    --eval-every 500 --save-every 250 >> runs/clean-dom.log 2>&1 ||
    { log "$OUT stopped, see runs/clean-dom.log"; exit 1; }
  touch "$OUT/.done"
  log "$OUT done"
fi

$PY training/eval_loss.py "$OUT" data-domain > runs/eval-loss-clean-dom.json 2>> runs/domain-tokenize.log
$PY - <<'EOF'
import json
a = json.load(open("runs/eval-loss-clean-big.json"))
b = json.load(open("runs/eval-loss-clean-dom.json"))
print(f"{'source':20} {'clean-big':>9} {'clean-dom':>9} {'change':>7}")
for k in b:
    if k in ("run", "data") or k not in a:
        continue
    print(f"{k:20} {a[k]:9.3f} {b[k]:9.3f} {b[k] - a[k]:+7.3f}")
EOF
log "domain stage ready in $OUT"
