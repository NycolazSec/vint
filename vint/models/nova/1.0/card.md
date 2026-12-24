Measured card (2026-12-24 09:30, 100 evaluation questions written by an AI for evaluation only)

Weights: shared with the four other profiles (big-sft2). What differs is the work
done per answer, not the knowledge.
Backend: mlx.

  answers with no defect        63/100
  intent recognised             40/78 (read from the written goal in 25)
  strict (intent and answer)    26/78
  turns stating something the tools never returned   0/109, shown without a warning 0
  verified / unconfirmed / abstained   29 / 6 / 0 of 109 turns
  tries per turn                2.5
  time per question             median 1.5 s, max 6.5 s
  generation                    407 tokens/s, 400 tokens per turn
  peak memory                   432 MB

Limits: the same knowledge as every profile; the intent is only readable when the
answer writes its goal or starts with it; the questions test ports, not online search.
