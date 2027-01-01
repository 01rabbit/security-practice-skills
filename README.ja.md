# security-practice-skills

[English](README.md) | 日本語

セキュリティの日常業務に使う、Claude用の7つのスキルです。診断や攻撃の所見を扱うもの、防御側の業務を進めるもの、人材の役割を整理するもの、第三者製スキルを審査するものがあります。

## スキル一覧

### 所見を確かめ、検知に変え、修正を確かめる

| スキル | 使う場面 | 同梱物 |
|---|---|---|
| [finding-validation-gate](skills-ja/finding-validation-gate/SKILL.md) | 診断、SOCのアラート、AIの発見事項を報告前に確かめる | CVSS v3.1基本値の計算と照合 |
| [attack-to-detection](skills-ja/attack-to-detection/SKILL.md) | 所見や手口を、ログ要件、ルール、試験、初動手順に変える | Sigmaの相関ルールの例 |
| [remediation-retest](skills-ja/remediation-retest/SKILL.md) | 修正が本当に効いたかを確かめ、所見を終了してよいか決める | 再診断の記録から判定するスクリプト |

### 防御側の業務を進める

| スキル | 使う場面 | 同梱物 |
|---|---|---|
| [blue-team-workflow](skills-ja/blue-team-workflow/SKILL.md) | 情報収集、検知、ハンティング、一次判定、封じ込めの計画、報告を、共通の証拠と承認の規則で進める | 段階ごとの参照文書 |
| [sigma-rule-finder](skills-ja/sigma-rule-finder/SKILL.md) | SigmaHQの既存ルールを探し、使えるかを確かめる | 弱い除外条件も示す検索スクリプト |

### 人材と役割を整理する

| スキル | 使う場面 | 同梱物 |
|---|---|---|
| [security-role-mapper](skills-ja/security-role-mapper/SKILL.md) | 国の人材フレームワークで、担当者の役割、兼務の負担、不足を整理する | 項目の抽出と不足の集計スクリプト |

### 第三者製スキルを審査する

| スキル | 使う場面 | 同梱物 |
|---|---|---|
| [external-skill-intake](skills-ja/external-skill-intake/SKILL.md) | 公開スキルを選び、導入してよいかを判断する | 静的な点検スクリプト、106件の台帳 |

## 組み合わせ方

- 診断の所見を検知につなげる: `finding-validation-gate` で確定し、`attack-to-detection` でルールと試験に変える
- 修正の連絡を受けたら: `remediation-retest` で確かめる。所見そのものが疑わしいときは `finding-validation-gate` に戻る
- アラートやハンティングから始める: `blue-team-workflow` で進め、診断の所見と同じ厳しさで確かめたいものは `finding-validation-gate` に渡す
- ルールを書く前: `sigma-rule-finder` で既存のルールを探す

`attack-to-detection` は個々の攻撃の所見から始めるときに、`blue-team-workflow` は情報収集から報告までの業務を通して進めるときに使います。どのスキルも単体で使えます。

## 導入

Claude Codeでは、使うフォルダをコピーします。

```sh
cp -r skills-ja/* ~/.claude/skills/
```

claude.aiでは、zipを作り、Claudeの設定画面のスキルの追加からアップロードします。日英どちらも同じ名前で入るので、スキルごとに一方を選んでください。

```sh
python3 scripts/package.py   # dist/<スキル名>.zip と dist/<スキル名>-ja.zip ができる
```

スクリプトはPython 3の標準ライブラリだけで動きます。`sigma-rule-finder` で検索するときは、先にSigmaHQのルールを取得します。

```sh
git clone --depth 1 https://github.com/SigmaHQ/sigma
python3 -I skills-ja/sigma-rule-finder/scripts/find_sigma.py sigma -t T1003.001 --product windows
```

`security-role-mapper` を使うときは、[国家サイバー統括室のページ](https://www.cyber.go.jp/council/csjinzai/index.html)から、人材フレームワーク2026の本体（xlsx）を取得します。

## 開発

```sh
python3 scripts/check.py     # 形式、日英の構造、スクリプトの動作を検査
```

GitHub Actionsでも同じ検査を行います。`v` で始まるタグをpushすると、zipを付けたリリースを公開します。

## 限界

- 点検スクリプトは、読むべき場所を示すだけです。安全の証明にはなりません
- 台帳の結果は、記載したコミットに対するものです。106件の多くは機械点検だけで、本文を読んだものには備考があります
- Sigmaの例は、Splunk向けの変換までを確かめました。実際のログでは試していません
- `sigma-rule-finder` の除外条件の指摘は、見直す候補です。欠陥の判定ではありません。SigmaHQのルール自体は収録していません
- `blue-team-workflow` は、稼働中のSOCでは試していません。引用した研究には査読前のものがあります
- `security-role-mapper` のタスクと知識・スキルの対応は、AIによる提案です。公式の対応ではなく、人事の決定に使うものでもありません。フレームワークの項目は収録していません
- `remediation-retest` と `security-role-mapper` は、実際の案件や職場ではまだ使っていません
- 攻撃コードは含みません。許可を得た対象だけを試験してください

## 成り立ち

`external-skill-intake`、`finding-validation-gate`、`attack-to-detection` は、公開されているセキュリティ系Claudeスキルの一覧 [The Hacking Skills Book](https://hacking-skills-book.apps.grok.bot/)（ecapridev、2026年）をきっかけに作りました。掲載された106件を18の掲載元リポジトリから取得し、2026-12-31に点検した結果をもとにしています。

`blue-team-workflow` と `sigma-rule-finder` のきっかけは、同じ著者の [The AI Blue Team Agents Book](https://ai-blue-team-agents-book.apps.grok.bot/)（2027年）です。掲載元のスキルの一部と、検知、ハンティング、インシデント対応に関する標準文書や論文を読み、手順を書き起こしました。使った資料は、各スキルの「出典」にあります。

`security-role-mapper` は、国家サイバー統括室の「サイバーセキュリティ人材フレームワーク2026」と手引きから作りました。`remediation-retest` は、修正の失敗に関する研究と侵入テストの指針をもとに、このリポジトリになかった再診断を補うために作りました。

## ライセンス

[MIT](LICENSE)です。参考にしたスキルは [NOTICE.md](NOTICE.md) に記載しています。書籍の著者や掲載元のリポジトリとは関係がありません。
