# security-practice-skills

[English](README.md) | 日本語

セキュリティの日常業務に使う、Claude用の3つのスキルです。第三者製スキルの審査、発見事項の報告前の検証、攻撃の所見の検知への変換を扱います。

きっかけは、公開されているセキュリティ系Claudeスキルの一覧 [The Hacking Skills Book](https://hacking-skills-book.apps.grok.bot/)（ecapridev、2026年）です。掲載された106件を18の掲載元リポジトリから取得し、2026-12-31に点検しました。そこで見つかった問題と、残す価値のある手順をもとに作っています。

## スキル一覧

| スキル | 使う場面 | 同梱物 |
|---|---|---|
| [external-skill-intake](skills-ja/external-skill-intake/SKILL.md) | 公開スキルを選び、導入してよいかを判断する | 静的な点検スクリプト、106件の台帳 |
| [finding-validation-gate](skills-ja/finding-validation-gate/SKILL.md) | 診断、SOCのアラート、AIの発見事項を報告前に確かめる | CVSS v3.1基本値の計算と照合 |
| [attack-to-detection](skills-ja/attack-to-detection/SKILL.md) | 所見や手口を、ログ要件、ルール、試験、初動手順に変える | Sigmaの相関ルールの例 |

`skills/` が英語版、`skills-ja/` が日本語版です。ペネトレーションテストの所見を検証し、確定したものを検知に引き渡す、という順でつなげて使えます。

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
- 攻撃コードは含みません。許可を得た対象だけを試験してください

## ライセンス

[MIT](LICENSE)です。参考にしたスキルは [NOTICE.md](NOTICE.md) に記載しています。書籍の著者や掲載元のリポジトリとは関係がありません。
