# chat-masker

ChatWork のチャットをAIに渡す前に、人名・パスワード・メールアドレスなどの機密情報を置き換えるツールです。
同じ人は常に同じ記号（例：堂本さん → DMさん）に変換されるので、誰の発言かは分かったまま要約などに使えます。

## 準備
1. Python 3 をインストール
2. `config/*.example.*` をコピーして `.example` を外したファイル名にする
   - `names.csv` … 人名と置換後の記号
   - `keywords.csv` … 会社名・プロジェクト名など
   - `allow_domains.txt` … マスクせずに残すURLのドメイン

## 使い方
- テキストファイルを `mask.bat` にドラッグ＆ドロップ → `〜_masked.txt`（AIに渡す）と `〜_masked_report.txt`（置換一覧）ができる
- AIの回答を `restore.bat` にドロップ → 記号を元の名前に戻す

コマンドの場合:
```
python masker.py mask chat.txt
python masker.py restore summary.txt
```

## 置き換える対象
人名（辞書＋ChatWorkの発言者を自動検出）、ChatWorkのアカウントID・ルームID、パスワード、APIキー、
メールアドレス、電話番号、URL、IPアドレス、郵便番号、住所、クレジットカード番号、会社名

## 注意
- `mapping/mapping.json`（実名と記号の対応表）とレポートは実名を含むため、外部に出さないこと
- 自動検出は完全ではありません。レポートの「要確認」を見て、AIに渡す前に必ず目で確認してください
