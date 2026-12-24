Measured card (2026-12-23 20:58, 100 evaluation questions written by an AI for evaluation only)

Weights: shared with the four other profiles (big-sft2). What differs is the work
done per answer, not the knowledge.
Backend: mlx.

  answers with no defect        53/100
  intent recognised             33/78 (read from the written goal in 13)
  strict (intent and answer)    17/78
  turns stating something the tools never returned   0/109, shown without a warning 0
  verified / unconfirmed / abstained   67 / 1 / 13 of 109 turns
  tries per turn                4.0
  time per question             median 1.1 s, max 10.3 s
  generation                    374 tokens/s, 566 tokens per turn
  peak memory                   432 MB

Limits: the same knowledge as every profile; the intent is only readable when the
answer writes its goal or starts with it; the questions test ports, not online search.
