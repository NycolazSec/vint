#!/bin/sh
# Bring the checkpoints back from the GitHub release "backup" of the private
# repository NycolazSec/vint-backup (or VINT_BACKUP_REPO), after a disk loss
# or on a new machine, then training can resume:
#
#   training/restore.sh && .venv/bin/python training/train.py pretrain --out runs/pre --tokens 480e6
cd "$(dirname "$0")/.." || exit 1
BACKUP_REPO="${VINT_BACKUP_REPO:-NycolazSec/vint-backup}"
for run in pre sft; do
  tmp="runs/.restore-$run"
  rm -rf "$tmp" && mkdir -p "$tmp" "runs/$run"
  gh release download backup -R "$BACKUP_REPO" -p "$run-*" -D "$tmp" 2>/dev/null || { rm -rf "$tmp"; continue; }
  for f in "$tmp"/*; do
    mv "$f" "runs/$run/$(basename "$f" | sed "s/^$run-//")"
  done
  rm -rf "$tmp"
  echo "runs/$run restored"
done
gh release download backup -R "$BACKUP_REPO" -p tokenizer.json -O vint/data/tokenizer.json --clobber
