#!/bin/sh
# Rebuild Vint's base model from human-written public text only: the RFCs
# and Wikipedia, without corpus/tcpcat.txt (tcpcat's docs and dictionary,
# much of it written with an AI assistant). Same recipe as the current base:
#
#   1. a tokenizer trained without tcpcat.txt (data-clean/tokenizer.json);
#   2. pretraining, 10 layers, 480M tokens          -> runs/clean-pre
#   3. continued pretraining on wiki_fr_general2, 215M tokens -> runs/clean-cpt
#   4. grown to 18 layers, 350M tokens              -> runs/clean-big
#
# Nothing here touches the current model, tokenizer or data: everything goes
# to corpus-clean/, data-clean/ and runs/clean-*. It stops before
# fine-tuning: that needs conversations rewritten without AI-written text
# (see REBUILD.md).
#
#   unsetopt bg_nice; nohup training/clean_run.sh > runs/clean_run.log 2>&1 &
#
# Run it again after a stop: every step resumes or is skipped once done.
cd "$(dirname "$0")/.." || exit 1
PY=.venv/bin/python
SOURCES="rfc_clean.txt wiki_fr_tech.txt wiki_fr_general.txt wiki_en_tech.txt wiki_en_general.txt"
log() { echo "$(date '+%F %T') $*"; }

mkdir -p corpus-clean data-clean/cpt runs
touch corpus-clean/.metadata_never_index data-clean/.metadata_never_index
for f in $SOURCES wiki_fr_general2.txt; do
  [ -f "corpus/$f" ] || { log "missing corpus/$f"; exit 1; }
  ln -sf "../corpus/$f" "corpus-clean/$f"
done
[ ! -e corpus-clean/tcpcat.txt ] || { log "corpus-clean/tcpcat.txt must not exist"; exit 1; }

if [ ! -f data-clean/tokenizer.json ]; then
  log "training the tokenizer without tcpcat.txt"
  $PY training/train_tokenizer.py corpus-clean data-clean/tokenizer.json.tmp > runs/clean-tokenizer.log 2>&1 &&
    mv data-clean/tokenizer.json.tmp data-clean/tokenizer.json || { log "tokenizer failed, see runs/clean-tokenizer.log"; exit 1; }
fi
TOK=data-clean/tokenizer.json

if [ ! -f data-clean/.tokenized ]; then
  log "tokenizing the corpus"
  # shellcheck disable=SC2086
  $PY training/tokenize_corpus.py $TOK corpus-clean data-clean $SOURCES > runs/clean-tokenize.log 2>&1 &&
    $PY training/tokenize_corpus.py $TOK corpus-clean data-clean/cpt wiki_fr_general2.txt >> runs/clean-tokenize.log 2>&1 ||
    { log "tokenizing failed, see runs/clean-tokenize.log"; exit 1; }
  for f in data-clean/*.bin; do ln -sf "../$(basename "$f")" "data-clean/cpt/$(basename "$f")"; done
  $PY training/plan_mix.py data-clean 480e6 >> runs/clean-tokenize.log 2>&1 || exit 1
  # The continued-pretraining mix of runs/cpt, without tcpcat.
  cat > data-clean/cpt/mix.json <<'EOF'
{
 "wiki_fr_general2": 0.37,
 "rfc_clean": 0.20,
 "wiki_en_tech": 0.15,
 "wiki_fr_tech": 0.10,
 "wiki_en_general": 0.10,
 "wiki_fr_general": 0.08
}
EOF
  touch data-clean/.tokenized
fi
if ls data-clean/tcpcat.* data-clean/cpt/tcpcat.* > /dev/null 2>&1; then
  log "tcpcat tokens found in data-clean"; exit 1
fi

# stage <out> <train.py arguments...>: skipped once <out>/.done exists.
stage() {
  out=$1; shift
  [ -f "$out/.done" ] && return 0
  log "training $out"
  caffeinate -ims $PY training/train.py pretrain --out "$out" --tokenizer $TOK "$@" \
    >> "runs/$(basename "$out").log" 2>&1 || { log "$out stopped, see runs/$(basename "$out").log"; exit 1; }
  touch "$out/.done"
  log "$out done"
}

stage runs/clean-pre --data data-clean --tokens 480e6 --batch 4 --accum 8
stage runs/clean-cpt --init runs/clean-pre --data data-clean/cpt --tokens 215e6 --batch 4 --accum 8 \
  --lr 3e-4 --warmup 300 --eval-every 500 --save-every 250
[ -f runs/clean-grow/weights.safetensors ] || $PY training/grow.py runs/clean-cpt runs/clean-grow 18 || exit 1
stage runs/clean-big --init runs/clean-grow --data data-clean/cpt --tokens 350e6 --batch 4 --accum 8 \
  --lr 3e-4 --warmup 500 --eval-every 500 --save-every 250
log "clean base model ready in runs/clean-big"
