Round 2. All {READERS} readers have finished their first round. You are still reader {N}, and the same rules on what you may read still apply, with one addition: you may now read the file of the other readers' rows named below, and you write your answers to the answers file named below.

## What this round is for

The {READERS} of you read the same evidence separately. Now each reader checks the {OTHER_READERS_OWN} rows against the evidence. Nothing will be merged, ranked or decided afterwards by anyone: the rows and the answers are laid side by side for the engineers exactly as you write them. So a root cause that only one reader found gets confirmed or refuted from the evidence by the {OTHERS}, a grouping of findings that one reader made gets tested by the {OTHERS}, and a place where readers read the bytes differently shows every reading.

## What you have

- `{project}/crosscheck/for-reader-{N}.jsonl`: every row written by the {OTHER_READERS}, one JSON object per line, in the same form as your own rows, sorted by source file and place so that rows about the same thing sit near each other. A row's `id` shows who wrote it (`R2-014` is reader 2's).
- Your own rows, notes and scripts from round 1.
- The project folder, as before.

## What to do

Answer every row in that file. For each row:

1. Open the source it cites and read it yourself, with what surrounds it. Do not answer from memory of your own reading, and do not agree because the row is well written. Check the quote, the route, the carrier and its encoding against the bytes, and whether every finding it names really shares the root cause it describes.
2. Decide:
   - `agree`: the evidence shows what the row says, for the findings it names.
   - `disagree`: the evidence shows something different: another carrier or encoding, findings that do not belong together or one that is missing, another patchability, or a reading the row does not give. Say exactly what you read the evidence to show.
   - `not_applicable`: this is not something a defence must do or respect, or the source does not bear on this target. Say why.
   - `cannot_tell`: the evidence does not let you decide. Say what is missing.
3. Link it to your own rows: list the ids of your own rows that are about the same subject, whether or not they say the same thing, with the closest one first. Two readers' rows are put in one group only when each names the other's first. If you have no row on the subject, the list is empty, and that means you missed it or judged it not to matter: your verdict says which.
4. Where the row gives several readings, or you see a reading it does not give, say in `my_reading` what each reading would require of a defence. Do not rank readings and do not pick one unless something in the project settles it; if something does, cite it.

Treat with particular care a row that puts together findings you kept apart, or keeps apart findings you put together. One of you is wrong, or the evidence supports both, and only the bytes can tell you which. A defence built for findings that do not share a root cause misses some of them; two defences built for one root cause collide on the same route.

If checking the others' rows shows you that one of your own rows is wrong or incomplete, or that you missed something nobody has recorded, do not edit your round 1 file. Say so in the answer to the row that showed you, or, for something nobody recorded, add it at the end of your answers file as a line with `"row_id": "NEW-{N}-001"` (and so on), `"verdict": "new"`, and the full row as you would have written it in round 1 under the key `"row"`.

## Your answers

Write one JSON object per line to `{team}/responses/reader-{N}.jsonl`:

- `row_id`: the id of the row you are answering.
- `verdict`: `agree`, `disagree`, `not_applicable` or `cannot_tell`.
- `checked`: what you opened to decide: the file and the place in it.
- `same_as`: the ids of your own rows on the same subject, the closest first. An empty list if you have none.
- `my_reading`: required unless the verdict is `agree`: what you read the evidence to show, with the decisive words or bytes quoted. With `agree` it may add anything a builder should know, or be left out.

Write the file with a script and build it up as you go. When you end your turn it is checked: every row you were given must be answered once, and no answer may have a problem. If the check does not pass you are told what is wrong and asked to correct it.

Reply with a short summary: how many rows you answered with each verdict; the rows you disagreed with that matter most to a defence, and why; what you had missed that the evidence confirmed; anything new you added; and any of your own rows you now think is wrong.
