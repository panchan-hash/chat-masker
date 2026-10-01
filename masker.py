"""ChatWork のテキストから個人情報・機密情報をマスクする / 元に戻すツール.

使い方:
  python masker.py mask    input.txt [-o output.txt]
  python masker.py restore summary.txt [-o restored.txt]
"""
import argparse
import csv
import json
import re
import sys
from pathlib import Path

BASE = Path(__file__).parent
NAMES_CSV = BASE / "config" / "names.csv"
KEYWORDS_CSV = BASE / "config" / "keywords.csv"
ALLOW_DOMAINS = BASE / "config" / "allow_domains.txt"
MASK_DOMAINS = BASE / "config" / "mask_domains.txt"
MAPPING_JSON =BASE / "mapping" / "mapping.json"

MASK = "●●"
HONORIFICS = ["さん", "様", "さま", "くん", "君", "ちゃん", "氏", "殿",
              "部長", "課長", "係長", "主任", "社長", "専務", "常務", "室長", "リーダー", "先生"]

# ── 入出力 ─────────────────────────────────────────────

def read_text(path):
    data = Path(path).read_bytes()
    # メモ帳の「UTF-16 LE / BE」保存（BOM付き）
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16")
    # BOMなしUTF-16（半角文字の間に 0x00 が大量に入る）
    if data and data.count(0) > len(data) // 4:
        return data.decode("utf-16-le" if data[1:2] == b"\x00" else "utf-16-be", errors="replace")
    for enc in ("utf-8-sig", "cp932"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            pass
    return data.decode("utf-8", errors="replace")


def load_mapping():
    if MAPPING_JSON.exists():
        return json.loads(MAPPING_JSON.read_text(encoding="utf-8"))
    return {}


def save_mapping(mapping):
    MAPPING_JSON.parent.mkdir(exist_ok=True)
    MAPPING_JSON.write_text(json.dumps(mapping, ensure_ascii=False, indent=2), encoding="utf-8")


def load_names():
    """names.csv → [(正規名, [表記...], 置換後)]"""
    people = []
    if not NAMES_CSV.exists():
        return people
    with NAMES_CSV.open(encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            canon = (row.get("正規名") or "").strip()
            if not canon or canon.startswith("#"):
                continue
            aliases = [a.strip() for a in (row.get("表記ゆれ") or "").split("|") if a.strip()]
            people.append((canon, aliases, (row.get("置換後") or "").strip()))
    return people


def load_keywords():
    kws = []
    if not KEYWORDS_CSV.exists():
        return kws
    with KEYWORDS_CSV.open(encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            src = (row.get("元") or "").strip()
            if src and not src.startswith("#"):
                kws.append((src, (row.get("置換後") or "").strip()))
    return kws

# ── 置換表 ─────────────────────────────────────────────

class Codebook:
    """同じ値には常に同じ記号を返す（mapping.json に永続化）."""

    def __init__(self, mapping):
        self.m = mapping

    def get(self, category, value, prefix, fmt="{p}{n}"):
        table = self.m.setdefault(category, {})
        if value not in table:
            used = set(table.values())
            n = len(table) + 1
            while (code := fmt.format(p=prefix, n=n)) in used:
                n += 1
            table[value] = code
        return table[value]

    def person(self, canon, preferred=""):
        table = self.m.setdefault("person", {})
        if canon in table:
            return table[canon]
        if preferred and preferred not in table.values():
            table[canon] = preferred
            return preferred
        base = preferred or "人物"   # P+数字は社内のPC名(P161等)と衝突するため使わない
        n = 2 if preferred else 1
        while f"{base}{n}" in table.values():
            n += 1
        table[canon] = f"{base}{n}"
        return table[canon]

# ── 検出ルール ─────────────────────────────────────────

# 英単語の途中（例: Y3WPW の PW）は目印にしない
PW_KEYWORDS = r"(?<![A-Za-z0-9])(?:パスワード|パスコード|暗証番号|password|passwd|pass|pwd|pw|PIN)(?![A-Za-z])"
RE_PASSWORD = re.compile(
    PW_KEYWORDS + r"(?P<sep>\s*(?:は|が|を|：|:|=|＝)?\s*[「『\"'`]?)(?P<val>[!-~]{3,})",
    re.IGNORECASE)
# ライセンスキー: ABCDE-12345-FGH6J-KLMNP のように英大文字と数字のブロックが3つ以上
RE_LICENSE = re.compile(r"(?<![A-Za-z0-9])(?=[A-Z0-9-]*[A-Z])[A-Z0-9]{4,6}(?:-[A-Z0-9]{4,6}){2,}(?![A-Za-z0-9])")
# ログインID: 「IDはyamada」「ユーザー名: staff」→ ID1（本文中の同じ値も同じ記号に）
RE_LOGIN_ID = re.compile(
    r"(?<![A-Za-z0-9])(?:ログインID|ユーザーID|ユーザID|アカウントID|ID|ＩＤ|ユーザー名|ユーザ名|アカウント名)"
    r"(?P<sep>\s*(?:は|が|：|:|=|＝)\s*[「『\"'`]?)(?P<val>[A-Za-z0-9._@\-]{2,})(?![A-Za-z0-9._@\-])")
# アカウント名: 「example.tanakaさん」のように英数字に敬称が付くもの → ACCT1
RE_ACCOUNT = re.compile(r"(?<![A-Za-z0-9._@\-/])([A-Za-z][A-Za-z0-9._\-]{2,})(?=[ 　]?(?:さん|様|氏))")
RE_TOKENS = [
    re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}"),            # OpenAI / Anthropic 等
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),         # GitHub
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),                 # AWS
    re.compile(r"\bxox[abpr]-[A-Za-z0-9\-]{10,}"),       # Slack
    re.compile(r"\b(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{32,}\b"),  # 長いランダム文字列
]
RE_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
RE_URL = re.compile(r"https?://[^\s<>「」()（）\[\]]+")
RE_PHONE = re.compile(r"(?<![\d\-])(?:0\d{1,4}[-‐ー−(（]\d{1,4}[-‐ー−)）]\d{3,4}|0[5789]0\d{8}|0\d{9})(?![\d\-])")
RE_ZIP = re.compile(r"〒\s?\d{3}-?\d{4}")
RE_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
RE_CARD = re.compile(r"(?<!\d)(?:\d{4}[- ]?){3}\d{1,4}(?!\d)")
RE_ADDRESS = re.compile(
    r"(?:東京都|北海道|(?:京都|大阪)府|.{2,3}県)[^\s、。,]{1,20}?[市区町村郡][^\s、。,]{0,25}?\d+(?:[-－ー丁目番地号の]\d*)*")

# ChatWork タグ
RE_CW_TO = re.compile(r"\[To:(\d+)\]\s*([^\[\n]*?)(さん|様)?(?=\s|\[|$)", re.MULTILINE)
RE_CW_AID = re.compile(r"(\[(?:rp|返信|qtmeta|引用)[^\]]*?\baid=)(\d+)")
# [To:aid]名前さん / [返信 aid=… to=…] 名前 さん から aid と人物を紐づける
RE_CW_AID_NAME = re.compile(r"\[(?:To:|(?:rp|返信)\s+aid=)(\d+)[^\]]*\]\s*([^\n\[]{2,20}?)\s*(?:さん|様)")
RE_CW_PICON = re.compile(r"(\[pi(?:c)?on(?:name)?:)(\d+)(\])")
RE_CW_RID = re.compile(r"(\bto=)(\d+)-(\d+)")
RE_CW_ROOM_URL = re.compile(r"https?://(?:www\.)?chatwork\.com/#!rid\d+(?:-\d+)?")

# ChatWork 画面からコピーした形式:
#   「(前の発言の時刻)(日付区切り)(未読メッセージ)名前 会社名 本文」が1行につながる
TIME = r"\d{1,2}月\d{1,2}日\s?\d{1,2}:\d{2}"
ORG_GENERIC = (r"(?:[ァ-ヶーA-Za-zＡ-Ｚａ-ｚ0-9・&＆.]+(?:株式会社|有限会社|合同会社|合資会社)"
               r"|(?:株式会社|有限会社|合同会社|合資会社)[ァ-ヶーA-Za-zＡ-Ｚａ-ｚ0-9・&＆.]+)")
RE_TRAILING_TIME = re.compile(r"\s*(" + TIME + r")\s*$")


def chatwork_header_regex(known_orgs):
    org = "|".join([re.escape(o) for o in sorted(known_orgs, key=len, reverse=True)] + [ORG_GENERIC])
    return re.compile(
        r"^(?:未読メッセージ)?(?P<time>" + TIME + r")?(?:未読メッセージ)?"
        r"(?P<date>\d{4}年\d{1,2}月\d{1,2}日)?(?:未読メッセージ)?"
        r"(?P<name>[一-龥々〆ヶぁ-んァ-ヶーA-Za-z]{2,12}?)[ 　]?(?P<org>" + org + r")",
        re.MULTILINE)


def parse_chatwork_copy(text, known_orgs=()):
    """コピー形式を [{date, time, name, org, body}] に分解. 該当しなければ None."""
    heads = list(chatwork_header_regex(known_orgs).finditer(text))
    if not heads:
        return None
    msgs = []
    for i, h in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
        body = text[h.end():end]
        # 送信時刻は次のメッセージの先頭に付いている
        time = heads[i + 1].group("time") if i + 1 < len(heads) else None
        if time is None:
            t = RE_TRAILING_TIME.search(body)
            if t:
                time, body = t.group(1), body[:t.start()]
        msgs.append({"date": h.group("date"), "time": time or "",
                     "name": h.group("name"), "org": h.group("org"), "body": body.strip()})
    return msgs


def format_messages(msgs):
    out = []
    for m in msgs:
        if m["date"]:
            out.append(f"──── {m['date']} ────\n")
        stamp = f"[{m['time']}] " if m["time"] else ""
        out.append(f"{stamp}{m['name']}（{m['org']}）\n{m['body']}\n")
    return "\n".join(out)


# 発言者行の推定: 次の非空行が日時なら「名前行」とみなす
RE_DATETIME_LINE = re.compile(
    r"^\s*(?:\d{4}[年/\-.]\d{1,2}[月/\-.]\d{1,2}日?(?:\s*\(.\))?\s*)?\d{1,2}:\d{2}(?::\d{2})?\s*$"
    r"|^\s*\d{4}[年/\-.]\d{1,2}[月/\-.]\d{1,2}日?(?:\s*\(.\))?\s*$")
RE_BRACKET_SPEAKER = re.compile(r"^\s*\[[^\]]*\d{1,2}:\d{2}[^\]]*\]\s*([^:：\[\]]{1,20}?)\s*[:：]")


# 品番: 行頭の8桁に空白なしで続く文字（リアクション数・リンクプレビュー）を削除
HINBAN_DIGITS = 8
RE_HINBAN = re.compile(r"^(\d{%d})(?![\s\-/:.年月日時分])\S.*$" % HINBAN_DIGITS, re.MULTILINE)


def trim_hinban(text):
    return RE_HINBAN.sub(r"\1", text)


def load_allow_domains(path=ALLOW_DOMAINS):
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8-sig").splitlines()
    return [l.strip().lower() for l in lines if l.strip() and not l.strip().startswith("#")]


def url_allowed(url, domains):
    host = re.sub(r"^https?://", "", url).split("/")[0].split("#")[0].split("?")[0].split(":")[0].lower()
    return any(host == d or host.endswith("." + d) for d in domains)


def luhn_ok(digits):
    s, alt = 0, False
    for d in reversed(digits):
        n = int(d)
        if alt:
            n = n * 2 - 9 if n * 2 > 9 else n * 2
        s += n
        alt = not alt
    return s % 10 == 0

# ── マスク本体 ─────────────────────────────────────────

class Masker:
    def __init__(self, mapping):
        self.cb = Codebook(mapping)
        self.slots = []        # 置換済み文字列を一時退避（二重置換防止）
        self.log = []          # (種別, 元, 置換後)
        self.speakers = []     # コピー形式から取り出した発言者
        self.orgs = []         # 同・会社名

    def _hold(self, kind, original, replacement):
        self.log.append((kind, original, replacement))
        self.slots.append(replacement)
        return f"{len(self.slots) - 1}"

    def _finalize(self, text):
        return re.sub("(\\d+)", lambda m: self.slots[int(m.group(1))], text)

    # 発言者の自動抽出
    @staticmethod
    def detect_speakers(text):
        lines = text.splitlines()
        found = []
        for i, line in enumerate(lines):
            m = RE_BRACKET_SPEAKER.match(line)
            if m:
                found.append(m.group(1).strip())
                continue
            name = line.strip()
            if not name or len(name) > 20 or RE_DATETIME_LINE.match(name) or re.search(r"[。、！？!?:：\[\]]", name):
                continue
            nxt = next((l for l in lines[i + 1:i + 3] if l.strip()), "")
            if RE_DATETIME_LINE.match(nxt):
                found.append(name)
        return list(dict.fromkeys(found))

    def build_people(self, text):
        """[(表記, 置換後)] を長い順に返す."""
        people = load_names()
        known = {c for c, _, _ in people} | {a for _, al, _ in people for a in al}
        for sp in self.speakers or self.detect_speakers(text):
            if sp not in known and re.sub(r"[\s　]", "", sp) not in known:
                people.append((sp, [], ""))
                print(f"[自動検出] 発言者「{sp}」を追加しました（config/names.csv に登録推奨）", file=sys.stderr)

        variants = {}
        for canon, aliases, preferred in people:
            code = self.cb.person(canon, preferred)
            for f in {canon, *aliases}:
                key = re.sub(r"[\s　]", "", f)
                if len(key) >= 2:
                    variants[key] = code
        # 文字間の空白（全角・半角）の有無を問わずマッチさせる: 堂本太郎 / 堂本 太郎 / 堂本　太郎
        return [(re.compile(r"[ 　]?".join(map(re.escape, k)), re.IGNORECASE), k, c)
                for k, c in sorted(variants.items(), key=lambda x: -len(x[0]))]

    def mask(self, text, normalize=True):
        text = trim_hinban(text)
        keywords = load_keywords()
        msgs = parse_chatwork_copy(text, [k for k, _ in keywords if "会社" in k]) if normalize else None
        if msgs:
            text = format_messages(msgs)
            self.speakers = list(dict.fromkeys(m["name"] for m in msgs))
            self.orgs = list(dict.fromkeys(m["org"] for m in msgs))
        people = self.build_people(text)
        name_to_code = {k: c for _, k, c in people}
        cb = self.cb

        # 1) ChatWork タグ（宛先・返信の後ろの名前から aid と人物を紐づける）
        for m in RE_CW_AID_NAME.finditer(text):
            code = name_to_code.get(re.sub(r"[\s　]", "", m.group(2)))
            if code:
                cb.m.setdefault("chatwork_aid", {})[m.group(1)] = code

        def cw_to(m):
            aid, hon = m.group(1), m.group(3) or ""
            code = name_to_code.get(re.sub(r"[\s　]", "", m.group(2).strip())) or cb.get("chatwork_aid", aid, "AID")
            return self._hold("ChatWork宛先", m.group(0), f"[To:{code}]{code}{hon}")
        text = RE_CW_TO.sub(cw_to, text)
        text = RE_CW_AID.sub(lambda m: m.group(1) + self._hold("ChatWorkID", m.group(2), cb.get("chatwork_aid", m.group(2), "AID")), text)
        text = RE_CW_PICON.sub(lambda m: m.group(1) + self._hold("ChatWorkID", m.group(2), cb.get("chatwork_aid", m.group(2), "AID")) + m.group(3), text)
        text = RE_CW_RID.sub(lambda m: m.group(1) + self._hold("ルームID", m.group(0), cb.get("room", m.group(2), "ROOM")), text)  # メッセージIDは捨てる
        text = RE_CW_ROOM_URL.sub(lambda m: self._hold("ルームURL", m.group(0), cb.get("room", m.group(0), "ROOM_URL")), text)

        # 2) パスワード・トークン（元に戻さないので置換表に残さない）
        text = RE_LICENSE.sub(lambda m: self._hold("ライセンスキー", m.group(0), MASK), text)
        text = RE_PASSWORD.sub(lambda m: m.group(0)[:m.start("val") - m.start()] + self._hold("パスワード", m.group("val"), MASK), text)
        for rx in RE_TOKENS:
            text = rx.sub(lambda m: self._hold("トークン", m.group(0), MASK), text)

        # 3) 連絡先など
        text = RE_EMAIL.sub(lambda m: self._hold("メール", m.group(0), cb.get("email", m.group(0), "user", "{p}{n}@example.com")), text)
        allowed = load_allow_domains()
        # 伏せるドメイン: example.co.jp → DOMAIN1（www.example.co.jp1 のような後続数字も許容）
        domains = [(re.compile(r"(?<![A-Za-z0-9\-])" + re.escape(d) + r"(?![A-Za-z\-]|\.[A-Za-z])", re.IGNORECASE),
                    cb.get("domain", d, "DOMAIN")) for d in load_allow_domains(MASK_DOMAINS)]

        def url(m):
            u = m.group(0)
            if url_allowed(u, allowed):
                # 残すURLでも、伏せるドメインと中に含まれる名前（例: yamada）は置き換える
                kept = u
                for rx, code in domains:
                    kept = rx.sub(code, kept)
                for rx, _, code in people:
                    kept = rx.sub(code, kept)
                return self._hold("URL(許可)", u, kept) if kept != u else u
            return self._hold("URL", u, cb.get("url", u, "URL"))
        text = RE_URL.sub(url, text)
        for rx, code in domains:
            text = rx.sub(lambda m, c=code: self._hold("ドメイン", m.group(0), c), text)

        # ログインID（URLを退避した後に行う）
        for m in RE_LOGIN_ID.finditer(text):
            cb.get("login_id", m.group("val"), "ID")
        for val, code in sorted(cb.m.get("login_id", {}).items(), key=lambda x: -len(x[0])):
            text = re.sub(r"(?<![A-Za-z0-9._@\-])" + re.escape(val) + r"(?![A-Za-z0-9._@\-])",
                          lambda m, c=code: self._hold("ログインID", m.group(0), c), text)
        text = RE_ZIP.sub(lambda m: self._hold("郵便番号", m.group(0), "〒" + MASK), text)
        text = RE_ADDRESS.sub(lambda m: self._hold("住所", m.group(0), cb.get("address", m.group(0), "住所")), text)
        text = RE_IP.sub(lambda m: self._hold("IP", m.group(0), cb.get("ip", m.group(0), "IP")), text)
        text = RE_CARD.sub(lambda m: self._hold("カード番号", m.group(0), MASK)
                           if luhn_ok(re.sub(r"\D", "", m.group(0))) else m.group(0), text)
        text = RE_PHONE.sub(lambda m: self._hold("電話", m.group(0), cb.get("phone", m.group(0), "TEL")), text)

        # 4) 会社名・プロジェクト名など
        known = {k for k, _ in keywords}
        keywords += [(o, cb.m.get("keyword", {}).get(o) or cb.get("keyword", o, "会社"))
                     for o in self.orgs if o not in known]
        for src, dst in sorted(keywords, key=lambda x: -len(x[0])):
            code = dst or cb.get("keyword", src, "KW")
            cb.m.setdefault("keyword", {})[src] = code
            text = text.replace(src, self._hold("キーワード", src, code))

        # 5) 人名（長い表記から）
        for rx, _, code in people:
            text = rx.sub(lambda m, c=code: self._hold("人名", m.group(0), c), text)

        # 6) 辞書にない英数字のアカウント名（〜さん）
        text = RE_ACCOUNT.sub(lambda m: self._hold("アカウント", m.group(1), cb.get("account", m.group(1), "ACCT")), text)

        return self._finalize(text)

    def suspicious(self, masked):
        """マスクされずに残った「〇〇さん」などを要確認として返す."""
        hon = "|".join(HONORIFICS)
        rx = re.compile(r"([一-龥々ァ-ヶー]{2,6}|[A-Z][a-z]+)(?:" + hon + r")")
        codes = set(self.cb.m.get("person", {}).values())
        return sorted({m.group(0) for m in rx.finditer(masked) if m.group(1) not in codes})

# ── AI用の指示文 ───────────────────────────────────────

PROMPT_TEMPLATE = BASE / "config" / "prompt_template.txt"
CODE_LABELS = [  # (置換表の種別, 説明)
    ("person", "人物の仮名"),
    ("chatwork_aid", "ChatWorkアカウントの仮名"),
    ("keyword", "会社名・固有名詞の伏せ字"),
    ("email", "メールアドレスの伏せ字"),
    ("url", "URLの伏せ字"),
    ("phone", "電話番号の伏せ字"),
    ("ip", "IPアドレスの伏せ字"),
    ("address", "住所の伏せ字"),
    ("room", "チャットルームの伏せ字"),
    ("login_id", "ログインIDの伏せ字"),
    ("account", "アカウント名の伏せ字"),
    ("domain", "ドメインの伏せ字"),
]


def build_prompt(masked, mapping, masked_name):
    """マスク済みテキストに実際に出てくる記号だけを列挙した指示文を作る."""
    def appears(code):
        return re.search(r"(?<![A-Za-z0-9_@.])" + re.escape(code) + r"(?![A-Za-z0-9_])", masked)

    person_codes = set(mapping.get("person", {}).values())
    rules = []
    for cat, label in CODE_LABELS:
        codes = sorted({c for c in mapping.get(cat, {}).values() if appears(c)},
                       key=lambda c: [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", c)])
        if cat == "chatwork_aid":
            codes = [c for c in codes if c not in person_codes]   # 人物と同じ記号は重複させない
        if codes:
            rules.append(f"- {'、'.join(codes)} … {label}")
    if MASK in masked:
        rules.append(f"- {MASK} … パスワード・ライセンスキー・APIキー・カード番号などを削除した箇所")
    if not rules:
        rules.append("- （今回は置換された表記はありません）")

    template = (PROMPT_TEMPLATE.read_text(encoding="utf-8-sig") if PROMPT_TEMPLATE.exists()
                else "{匿名表記ルール}\n\n---\n（この下に {マスク済みファイル名} の内容を貼り付けてください）\n")
    return template.replace("{匿名表記ルール}", "\n".join(rules)).replace("{マスク済みファイル名}", masked_name)

# ── 復元 ───────────────────────────────────────────────

def restore(text, mapping):
    pairs = []
    person = mapping.get("person", {})
    for cat in ("person", "keyword", "email", "url", "phone", "ip", "address", "room",
                "login_id", "account", "domain"):
        for orig, code in mapping.get(cat, {}).items():
            pairs.append((code, orig))
    for aid, code in mapping.get("chatwork_aid", {}).items():
        if code not in person.values():
            pairs.append((code, aid))
    # 長い記号から置換（DM2 を DM より先に）。英数字の途中にはマッチさせない
    for code, orig in sorted(pairs, key=lambda x: -len(x[0])):
        text = re.sub(r"(?<![A-Za-z0-9_])" + re.escape(code) + r"(?![A-Za-z0-9_])", lambda _: orig, text)
    return text

# ── CLI ────────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser(description="ChatWork テキストの機密情報マスクツール")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("mask", "restore"):
        p = sub.add_parser(name)
        p.add_argument("input")
        p.add_argument("-o", "--output")
        if name == "mask":
            p.add_argument("--raw", action="store_true", help="ChatWork のメッセージ整形を行わない")
    args = ap.parse_args()

    src = Path(args.input)
    text = read_text(src)
    mapping = load_mapping()

    if args.cmd == "mask":
        mk = Masker(mapping)
        out = mk.mask(text, normalize=not args.raw)
        save_mapping(mapping)
        dst = Path(args.output) if args.output else src.with_name(src.stem + "_masked.txt")
        dst.write_text(out, encoding="utf-8")

        report = dst.with_name(dst.stem + "_report.txt")
        with report.open("w", encoding="utf-8") as f:
            f.write("■ 置換一覧（このファイルは外部に出さないこと）\n")
            for kind, orig, rep in dict.fromkeys(mk.log):
                shown = "(非表示)" if rep == MASK or rep == "〒" + MASK else orig
                f.write(f"{kind}\t{shown}\t→ {rep}\n")
            sus = mk.suspicious(out)
            f.write("\n■ 要確認（マスクされていない可能性がある人名）\n")
            f.write("\n".join(sus) + "\n" if sus else "なし\n")
        prompt = src.with_name("prompt.txt")  # 最新の変換に合わせて毎回上書き
        prompt.write_text(build_prompt(out, mapping, dst.name), encoding="utf-8")
        print(f"マスク済み: {dst}\n指示文   : {prompt}\nレポート : {report}")
        if sus:
            print(f"要確認 {len(sus)} 件: {', '.join(sus[:10])}")
    else:
        out = restore(text, mapping)
        dst = Path(args.output) if args.output else src.with_name(src.stem + "_restored.txt")
        dst.write_text(out, encoding="utf-8")
        print(f"復元済み: {dst}")


if __name__ == "__main__":
    main()
