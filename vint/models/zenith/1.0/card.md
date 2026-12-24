Measured card (2026-12-24 09:37, 100 evaluation questions written by an AI for evaluation only)

Weights: shared with the four other profiles (big-sft2). What differs is the work
done per answer, not the knowledge.
Backend: mlx.

  answers with no defect        61/100
  intent recognised             36/78 (read from the written goal in 6)
  strict (intent and answer)    20/78
  turns stating something the tools never returned   0/109, shown without a warning 0
  verified / unconfirmed / abstained   32 / 1 / 9 of 109 turns
  tries per turn                3.7
  time per question             median 1.4 s, max 15.4 s
  generation                    319 tokens/s, 521 tokens per turn
  peak memory                   428 MB

Limits: the same knowledge as every profile; the intent is only readable when the
answer writes its goal or starts with it; the questions test ports, not online search.
