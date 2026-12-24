Measured card (2026-12-23 20:44, 100 evaluation questions written by an AI for evaluation only)

Weights: shared with the four other profiles (big-sft2). What differs is the work
done per answer, not the knowledge.
Backend: mlx.

  answers with no defect        48/100
  intent recognised             33/78 (read from the written goal in 0)
  strict (intent and answer)    20/78
  turns stating something the tools never returned   1/109, shown without a warning 0
  verified / unconfirmed / abstained   58 / 7 / 0 of 109 turns
  tries per turn                1.0
  time per question             median 0.8 s, max 3.6 s
  generation                    196 tokens/s, 94 tokens per turn
  peak memory                   427 MB

Limits: the same knowledge as every profile; the intent is only readable when the
answer writes its goal or starts with it; the questions test ports, not online search.
