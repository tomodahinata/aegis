# What to do with the Aegis PR comment

The comment lists who can newly read or write what after the pull request. It reports what changed, not
whether you meant it.

| Verdict | What it means | The job |
| --- | --- | --- |
| `action-required` | Someone gets access to rows or data they did not have, or a risky change could not be interpreted | fails |
| `attention` | Access changed, and it looks limited, or Aegis cannot tell how many rows it opens: a user's own rows, a condition such as `deleted_at is null`, a changed helper function. It can still let every signed-in user read the whole table, so read each row before you merge | passes with a warning (fails with `strict: true`) |
| `neutral` | Access got narrower or stayed the same | passes |
| `no-change` | No access change found in the SQL that Aegis models. There is no comment, unless one was already there | passes |
| `unknown` | The comparison was incomplete, or its result could not be read. Never treat it as clear | passes with a warning (fails with `strict: true`, except on a directory you allowed to be empty) |

## Read the rows

- **`anon`** is anyone with your app's public key, without signing in.
- **`authenticated`** is every signed-in user, not only the owner of the row. If anyone can sign up, that is
  anyone.

## Nobody asked for this access

Change the migration in the pull request and push again. The comment is updated.

| The row says | Look at |
| --- | --- |
| `SELECT ALL rows` on a table with an owner column | Replace the open policy; policies are combined with OR, so one added beside it changes nothing. For example: `create policy … for select to authenticated using ((select auth.uid()) = user_id)` |
| `ships WITHOUT Row Level Security` | `alter table … enable row level security;` and a policy for each operation the app needs |
| `unverifiable predicate` | The helper function the policy calls. If you have reviewed it, trust it by name: `policy-diff-trust: public.is_member` |

If the migration has already run, do not edit it: add a new one that drops the policy, revokes the grant or enables RLS. If
the table is open in production, close it there first, then check your logs for reads you did not expect.

## The access is intended

A public blog or price list is a widening too. Write in the pull request who gets access and why, and have a
second person agree. Then merge. The change is now part of the base branch, so later pull requests do not
report it again.

**After the merge, Aegis does not report new columns or new rows in that table.** Keep private data in another
table, or grant `SELECT` on the public columns only.

The check stays red on that one pull request, and there is no way to mark a change as accepted. So choose who
can merge past a red check:

- **Comment only:** do not make the job a required check.
- **Gate:** make it required, and let an administrator merge an intended widening. Also turn on "Require
  branches to be up to date before merging": the result is as of the last run, and GitHub does not run the
  check again when the base branch moves.

## Not sure

Do not merge yet. Ask whoever owns the table, then test it: signed in as user B, can you read user A's row?

## The verdict looks wrong

[Open an issue](https://github.com/tomodahinata/aegis/issues/new) with a small SQL example that uses made-up
names. Do not post real schemas, data or keys, and do not describe a hole that is still open.

A green check is not a guarantee of safety: see
[what `aegis diff` cannot see](../README.md#what-aegis-diff-cannot-see).

If the question is larger than one row, such as whether your whole authorization design holds, the author
reviews it as paid work: <https://tomodahinata.com/en/aegis/audit>

## 日本語

このコメントは、その PR のあとに誰が何を読める・書けるようになるかを示します。意図した変更かどうかは判断しません。
`anon` はログインしていない人、`authenticated` はログインした全員です（行の持ち主だけではありません）。
`attention` はジョブが通りますが、ログインした全員が表を丸ごと読める変更も含みます。行を1つずつ読んでください。
`unknown` は比較できなかったという意味で、問題なしではありません。

- **意図していない:** マイグレーションを直して push します。適用済みなら編集せず、ポリシーの削除、GRANT の取り消し、
  RLS の有効化を新しいマイグレーションで行います。本番で開いているなら、先に本番を閉じ、想定外の読み取りがないかログを確かめます。
- **意図した公開:** 誰に、なぜ開けるのかを PR に書き、もう1人に確認してもらってからマージします。承認済みにする機能は
  ないので、その PR のチェックは赤のままです。マージ後の PR には同じ変更は出ません。**その表に後から足した列や行も
  出ない**ので、非公開のデータは別の表に置きます。まずコメントだけ使うなら、このジョブを必須チェックにしないでください。
- **分からない:** まだマージしないでください。表の担当者に聞き、ユーザー B でログインしてユーザー A の行が読めるかを試します。

緑のチェックは安全の保証ではありません。1行の判断ではなく権限設計の全体を見てほしいときは、作者が有料で承ります:
<https://tomodahinata.com/aegis/audit>
