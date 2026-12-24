Measured card (2026-12-23 20:55, 100 evaluation questions written by an AI for evaluation only)

Weights: shared with the four other profiles (big-sft2). What differs is the work
done per answer, not the knowledge.
Backend: mlx.

  answers with no defect        53/100
  intent recognised             34/78 (read from the written goal in 28)
  strict (intent and answer)    22/78
  turns stating something the tools never returned   0/109, shown without a warning 0
  verified / unconfirmed / abstained   68 / 4 / 0 of 109 turns
  tries per turn                3.2
  time per question             median 1.5 s, max 5.4 s
  generation                    413 tokens/s, 514 tokens per turn
  peak memory                   436 MB

Limits: the same knowledge as every profile; the intent is only readable when the
answer writes its goal or starts with it; the questions test ports, not online search.
