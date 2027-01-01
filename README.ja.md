# security-practice-skills

[English](README.md) | 日本語

セキュリティの日常業務に使う、Claude用の5つのスキルです。第三者製スキルの審査、発見事項の報告前の検証、攻撃の所見の検知への変換、ブルーチーム業務の進行、既存のSigmaルールの検索を扱います。

最初の3つのきっかけは、公開されているセキュリティ系Claudeスキルの一覧 [The Hacking Skills Book](https://hacking-skills-book.apps.grok.bot/)（ecapridev、2026年）です。掲載された106件を18の掲載元リポジトリから取得し、2026-12-31に点検しました。そこで見つかった問題と、残す価値のある手順をもとに作っています。

ブルーチーム向けの2つは、[The AI Blue Team Agents Book](https://ai-blue-team-agents-book.apps.grok.bot/)（ecapridev、2027年）をきっかけに作りました。エージェント、MCPサーバー、スキル、Sigmaルールを合わせて5,783件載せた一覧です。掲載元のスキルの一部と、検知、ハンティング、インシデント対応に関する標準文書や論文を読み、手順を新しく書き起こしています。

## スキル一覧

| スキル | 使う場面 | 同梱物 |
|---|---|---|
| [external-skill-intake](skills-ja/external-skill-intake/SKILL.md) | 公開スキルを選び、導入してよいかを判断する | 静的な点検スクリプト、106件の台帳 |
| [finding-validation-gate](skills-ja/finding-validation-gate/SKILL.md) | 診断、SOCのアラート、AIの発見事項を報告前に確かめる | CVSS v3.1基本値の計算と照合 |
| [attack-to-detection](skills-ja/attack-to-detection/SKILL.md) | 所見や手口を、ログ要件、ルール、試験、初動手順に変える | Sigmaの相関ルールの例 |
| [blue-team-workflow](skills-ja/blue-team-workflow/SKILL.md) | 情報収集、検知、ハンティング、一次判定、封じ込めの計画、報告を、共通の証拠と承認の規則で進める | 段階ごとの参照文書 |
| [sigma-rule-finder](skills-ja/sigma-rule-finder/SKILL.md) | SigmaHQの既存ルールを探し、使えるかを確かめる | 弱い除外条件も示す検索スクリプト |

`skills/` が英語版、`skills-ja/` が日本語版です。ペネトレーションテストの所見を検証し、確定したものを検知に引き渡す、という順でつなげて使えます。`attack-to-detection` は攻撃の所見から始め、`blue-team-workflow` は防御側の日々の業務を扱います。どちらでも、ルールを書く前に `sigma-rule-finder` で既存のルールを探せます。

## 導入

Claude Codeでは、使うフォルダをコピーします。

```sh
cp -r skills-ja/* ~/.claude/skills/
```

claude.aiでは、zipを作り、Claudeの設定画面のスキルの追加からアップロードします。日英どちらも同じ名前で入るので、スキルごとに一方を選んでください。

```sh
python3 scripts/package.py   # dist/<スキル名>.zip と dist/<スキル名>-ja.zip ができる
```

スクリプトはPython 3の標準ライブラリだけで動きます。

## 開発

```sh
python3 scripts/check.py     # 形式、日英の構造、スクリプトの動作を検査
```

GitHub Actionsでも同じ検査を行います。`v` で始まるタグをpushすると、zipを付けたリリースを公開します。

## 限界

- 点検スクリプトは、読むべき場所を示すだけです。安全の証明にはなりません
- 台帳の結果は、記載したコミットに対するものです。106件の多くは機械点検だけで、本文を読んだものには備考があります
- Sigmaの例は、Splunk向けの変換までを確かめました。実際のログでは試していません
- `sigma-rule-finder` を使うには、SigmaHQ/sigmaを手元に取得する必要があります。ルール自体は収録していません
- `blue-team-workflow` は、稼働中のSOCでは試していません。引用した研究には査読前のものがあります
- 攻撃コードは含みません。許可を得た対象だけを試験してください

## ライセンス

[MIT](LICENSE)です。参考にしたスキルは [NOTICE.md](NOTICE.md) に記載しています。書籍の著者や掲載元のリポジトリとは関係がありません。
