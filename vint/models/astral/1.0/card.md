Measured card (2026-12-24 09:33, 100 evaluation questions written by an AI for evaluation only)

Weights: shared with the four other profiles (big-sft2). What differs is the work
done per answer, not the knowledge.
Backend: mlx.

  answers with no defect        63/100
  intent recognised             42/78 (read from the written goal in 26)
  strict (intent and answer)    27/78
  turns stating something the tools never returned   0/109, shown without a warning 0
  verified / unconfirmed / abstained   31 / 7 / 0 of 109 turns
  tries per turn                3.1
  time per question             median 1.8 s, max 6.0 s
  generation                    333 tokens/s, 514 tokens per turn
  peak memory                   443 MB

Limits: the same knowledge as every profile; the intent is only readable when the
answer writes its goal or starts with it; the questions test ports, not online search.
