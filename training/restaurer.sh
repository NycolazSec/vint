#!/bin/sh
# Bring the checkpoints back from the private GitHub release "sauvegarde"
# (after a disk loss or on a new machine), then training can resume:
#
#   training/restaurer.sh && .venv/bin/python training/train.py pretrain --out runs/pre --tokens 480e6
cd "$(dirname "$0")/.." || exit 1
for run in pre sft; do
  tmp="runs/.restore-$run"
  rm -rf "$tmp" && mkdir -p "$tmp" "runs/$run"
  gh release download sauvegarde -p "$run-*" -D "$tmp" 2>/dev/null || { rm -rf "$tmp"; continue; }
  for f in "$tmp"/*; do
    mv "$f" "runs/$run/$(basename "$f" | sed "s/^$run-//")"
  done
  rm -rf "$tmp"
  echo "runs/$run restored"
done
gh release download sauvegarde -p tokenizer.json -O vint/data/tokenizer.json --clobber
