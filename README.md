# Louis

L'IA de tcpcat : un petit modèle de langage spécialisé en réseau et sécurité, écrit et entraîné
de zéro sur un Mac (Apple Silicon, MLX). Projet privé.

Son nom rend hommage à Louis Pouzin, l'ingénieur français dont le réseau
CYCLADES a inventé le datagramme, l'idée sur laquelle TCP/IP a été bâti.

- **Architecture** : transformer décodeur (la même famille que les grands
  assistants) avec RMSNorm, RoPE, attention à têtes groupées, SwiGLU et
  embeddings liés. 46 M de paramètres, contexte de 1024 tokens.
- **Tokenizer** : BPE au niveau octet, 32 000 tokens ; les chiffres sont
  découpés un par un (ports, adresses, numéros de RFC).
- **Lectures (pré-entraînement)** : toutes les RFC, Wikipédia (articles réseau
  et sécurité en français et en anglais, plus du français général), la
  documentation et le dictionnaire de services de tcpcat.
- **Conversation (affinage)** : il réfléchit (`<|think|>`), appelle des outils
  (`<|tool_call|>`) et répond en français.
- **Outils** : `port`, `port_udp`, `service` (dictionnaire de tcpcat),
  `banniere` (analyseur de bannières de tcpcat), `reseau` (calcul de
  sous-réseaux), `rfc` et `cherche_rfc` (index officiel des RFC).

## Parler avec lui

```
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python scripts/chat.py
.venv/bin/python scripts/chat.py "C'est quoi le port 6379 ?"
.venv/bin/python scripts/eval.py
```

Les poids ne sont pas dans git (trop gros) : ils sont dans la release
`sauvegarde` de ce dépôt, mise à jour automatiquement pendant l'entraînement.

```
gh release download sauvegarde -p 'pre-*' -D runs/pre
gh release download sauvegarde -p 'sft-*' -D runs/sft
```

Les fichiers téléchargés s'appellent `pre-weights.safetensors`,
`pre-optimizer.safetensors`, `pre-state.json`, `pre-config.json` : retirez le
préfixe (`pre-` ou `sft-`) avant de lancer `chat.py` ou de reprendre
l'entraînement (voir `scripts/restaurer.sh`).

L'outil `banniere` utilise `bin/identify`, compilé depuis `identify/` dans le
dépôt tcpcat (ce dossier vit dans `tcpcat/.local/brain`) :
`go build -o .local/brain/bin/identify ./.local/brain/identify`.

## Tout reconstruire

1. Corpus :
   - `rsync -a rsync.rfc-editor.org::rfcs-text-only/ corpus/rfc/` puis
     `scripts/clean_rfc.py` ;
   - `scripts/wiki_dump.py fr corpus/wiki_fr_tech.txt corpus/wiki_fr_general.txt 0.035 --min-terms 7` ;
   - `scripts/wiki_dump.py en corpus/wiki_en_tech.txt corpus/wiki_en_general.txt 0.004 --min-terms 9` ;
   - `go run ./.local/brain/export > corpus/dictionary.json` (depuis tcpcat),
     puis `scripts/build_tcpcat_corpus.py`.
2. `scripts/train_tokenizer.py corpus tokenizer.json`, puis
   `scripts/tokenize_corpus.py tokenizer.json corpus data`, puis
   `scripts/plan_mix.py data 480e6`.
3. `scripts/train.py pretrain --out runs/pre --tokens 480e6` (environ 10 h ;
   reprend tout seul où il s'était arrêté).
4. `scripts/gen_sft.py data/sft_tools.jsonl`,
   `scripts/gen_knowledge.py data/sft_knowledge.jsonl`,
   `scripts/build_sft.py data/sft.jsonl`, puis
   `scripts/train.py sft --init runs/pre --out runs/sft --data data/sft.jsonl`.

## Limites

46 M de paramètres, c'est des milliers de fois moins qu'un grand assistant :
il connaît le vocabulaire et les notions, mais il peut se tromper hors de ses
outils. Vérifiez toute information importante à la source.
