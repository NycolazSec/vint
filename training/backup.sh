#!/bin/sh
# Push the latest checkpoints to the GitHub release "backup" of a private
# repository (NycolazSec/vint-backup, or VINT_BACKUP_REPO), at most every 2
# hours while training runs, and once more when it stops. Never this public
# repository: the checkpoints are not a release.
#
#   nohup training/backup.sh > runs/backup.log 2>&1 &
cd "$(dirname "$0")/.." || exit 1
BACKUP_REPO="${VINT_BACKUP_REPO:-NycolazSec/vint-backup}"

upload() {
  for run in pre sft sft2 cpt sft3 sft4 sft5 big big-sft big-sft2; do
    [ -f "runs/$run/state.json" ] || continue
    stamp="runs/$run/.uploaded"
    if [ -f "$stamp" ] && [ ! "runs/$run/state.json" -nt "$stamp" ]; then
      continue  # nothing new since the last upload
    fi
    if [ "$1" != final ] && [ -n "$(find "$stamp" -mmin -120 2>/dev/null)" ]; then
      continue  # uploaded less than 2 hours ago
    fi
    staging="runs/$run/.staging"
    rm -rf "$staging" && mkdir -p "$staging"
    for f in weights.safetensors optimizer.safetensors state.json config.json log.jsonl; do
      [ -f "runs/$run/$f" ] && cp "runs/$run/$f" "$staging/$run-$f"
    done
    cp vint/data/tokenizer.json "$staging/tokenizer.json"
    if gh release upload backup "$staging"/* --clobber -R "$BACKUP_REPO"; then
      touch "$stamp"
      echo "$(date '+%F %T') $run uploaded (step $(sed 's/.*"step": \([0-9]*\).*/\1/' "runs/$run/state.json"))"
    else
      echo "$(date '+%F %T') $run upload failed, will retry"
    fi
    rm -rf "$staging"
  done
}

while pgrep -f "train\.py (pretrain|sft)|after_pretrain\.sh|long_run\.sh|grow_run\.sh" > /dev/null; do
  upload
  sleep 600
done
upload final
echo "$(date '+%F %T') training stopped, last upload done"
