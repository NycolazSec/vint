# Entraîner Vint

Tout se lance depuis la racine du dépôt, sur un Mac Apple Silicon (MLX).

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[train]"
```

## 1. Corpus

```bash
rsync -a rsync.rfc-editor.org::rfcs-text-only/ corpus/rfc/
.venv/bin/python training/clean_rfc.py corpus/rfc corpus/rfc_clean.txt
.venv/bin/python training/wiki_dump.py fr corpus/wiki_fr_tech.txt corpus/wiki_fr_general.txt 0.035 --min-terms 7
.venv/bin/python training/wiki_dump.py en corpus/wiki_en_tech.txt corpus/wiki_en_general.txt 0.004 --min-terms 9
```

Wikipédia vient des dumps Parquet de `wikimedia/wikipedia` : un fichier à la
fois, filtré puis supprimé. N'aspirez pas l'API de Wikipédia, elle limite le
débit.

Le dictionnaire de tcpcat et l'index des RFC (depuis un clone de tcpcat où ce
dépôt vit dans `.local/brain`) :

```bash
go run ./.local/brain/training/tcpcat/export > .local/brain/vint/data/dictionary.json
curl -o corpus/rfc-index.xml https://www.rfc-editor.org/rfc-index.xml
.venv/bin/python training/build_rfc_index.py corpus/rfc-index.xml
.venv/bin/python training/build_tcpcat_corpus.py <tcpcat> vint/data/dictionary.json corpus/tcpcat.txt
```

## 2. Tokenizer et tokens

```bash
.venv/bin/python training/train_tokenizer.py corpus vint/data/tokenizer.json
.venv/bin/python training/tokenize_corpus.py vint/data/tokenizer.json corpus data
.venv/bin/python training/plan_mix.py data 480e6
```

## 3. Pré-entraînement (environ 11 h sur un M5)

```bash
nohup caffeinate -ims .venv/bin/python training/train.py pretrain --out runs/pre \
  --tokens 480e6 --batch 4 --accum 8 > runs/pre.log 2>&1 &
```

Il reprend tout seul là où il s'était arrêté : relancez la même commande.

## 4. Conversation

```bash
.venv/bin/python training/gen_sft.py data/sft_tools.jsonl
.venv/bin/python training/gen_knowledge.py data/sft_knowledge.jsonl
.venv/bin/python training/build_sft.py data/sft.jsonl
nohup training/suite.sh > runs/suite.log 2>&1 &   # affinage puis évaluation, après le pré-entraînement
```

`gen_sft.py` a besoin de l'outil d'identification :
`go build -o .local/brain/bin/identify ./.local/brain/training/tcpcat/identify`.

## Suivre, sauvegarder, publier

- `training/tableau.py` : tableau de bord sur http://127.0.0.1:8765.
- `training/sauvegarde.sh` : envoie les points de sauvegarde dans la release
  `sauvegarde` toutes les 2 heures au plus ; `training/restaurer.sh` les
  récupère.
- `training/eval.py` : 20 questions jamais vues, notées automatiquement.
- `training/export_weights.py runs/sft dist` : les poids en float16 pour la
  release `v<version>` que `vint` télécharge.
