# Training Vint

Run everything from the repository root, on an Apple Silicon Mac (MLX).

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

Wikipedia comes from the Parquet dumps of `wikimedia/wikipedia`, one file at a
time: each is filtered, then deleted. Do not scrape the Wikipedia API, it is
rate-limited.

tcpcat's service dictionary and the RFC index (from a tcpcat clone where this
repository lives in `.local/brain`):

```bash
go run ./.local/brain/training/tcpcat/export > .local/brain/vint/data/dictionary.json
curl -o corpus/rfc-index.xml https://www.rfc-editor.org/rfc-index.xml
.venv/bin/python training/build_rfc_index.py corpus/rfc-index.xml
.venv/bin/python training/build_tcpcat_corpus.py <tcpcat> vint/data/dictionary.json corpus/tcpcat.txt
```

## 2. Tokenizer and tokens

```bash
.venv/bin/python training/train_tokenizer.py corpus vint/data/tokenizer.json
.venv/bin/python training/tokenize_corpus.py vint/data/tokenizer.json corpus data
.venv/bin/python training/plan_mix.py data 480e6
```

## 3. Pretraining (about 12 hours on an M5)

```bash
nohup caffeinate -ims .venv/bin/python training/train.py pretrain --out runs/pre \
  --tokens 480e6 --batch 4 --accum 8 > runs/pre.log 2>&1 &
```

It resumes where it stopped: run the same command again.

## 4. Conversation

```bash
.venv/bin/python training/gen_sft.py data/sft_tools.jsonl
.venv/bin/python training/gen_knowledge.py data/sft_knowledge.jsonl
.venv/bin/python training/build_sft.py data/sft.jsonl
nohup training/after_pretrain.sh > runs/after_pretrain.log 2>&1 &   # fine-tuning, then evaluation
```

`gen_sft.py` needs the banner identification helper:
`go build -o .local/brain/bin/identify ./.local/brain/training/tcpcat/identify`.

The tool conversations are generated in French and English, each one in a
single language, tool results included. The hand-written knowledge lives in
`training/knowledge/<lang>/` (French for now).

## Monitor, back up, publish

- `training/dashboard.py`: training dashboard on http://127.0.0.1:8765.
- `training/backup.sh`: uploads the checkpoints to the private `backup`
  release, at most every 2 hours; `training/restore.sh` downloads them again.
- `training/eval.py`: 40 unseen questions (20 per language), scored automatically.
- `training/export_weights.py runs/sft dist`: float16 weights for the
  `v<version>` release that `vint` downloads.
