"""Clean and label fetched text before it reaches an agent's context.

Fetched pages go straight into a language model's context, so a page can try
to talk to the agent reading it (prompt injection). No scan makes that safe:
visible, well-written persuasion cannot be told from content by a regex. What
this module does is the cheap, mechanical part:

  strip  what no human reader of the page could see: hidden HTML elements
         (remove_hidden, on the HTML tree before extraction), invisible and
         direction-changing characters, HTML comments in markdown, markdown
         images (rewritten as text), and chat-template control tokens
         (broken up, not removed);
  flag   instruction-shaped text (detect): rule ids and counts only, never a
         verdict. Nothing visible is ever removed or refused because of a
         finding, so a page *about* prompt injection reads as before and
         only carries a warning.

Standard library only; every function here is pure. See README.md, "Untrusted
content", for what the agent sees.
"""

import math
import re
import sys
import unicodedata

VERSION = 1

# --- [B] characters ---------------------------------------------------------

TAG_RUN = re.compile("[\U000E0000-\U000E007F]+")
BLACK_FLAG = "\U0001F3F4"  # subdivision flags are U+1F3F4 + tag characters
BIDI = "\u202a-\u202e\u2066-\u2069"
ZERO_WIDTH = "\u200b\u2060\ufeff\u180e\u00ad"
LATIN = "A-Za-z\u00c0-\u024f"
JOINER_BETWEEN_LATIN = re.compile(f"(?<=[{LATIN}])[\u200c\u200d]+(?=[{LATIN}])")
VS_SUPPLEMENT = "\U000E0100-\U000E01EF"
VS_RUN = re.compile("[\ufe00-\ufe0f]{2,}")
# Kept on purpose: ZWJ/ZWNJ (emoji, Persian, Indic; stripped only between
# Latin letters above), LRM/RLM/ALM (harmless direction marks), single
# variation selectors (emoji presentation), tag characters (handled above).
_KEEP_FORMAT = set("\u200c\u200d\u200e\u200f\u061c")


def _strip_class():
    """A regex character class of the other code points to strip: format (Cf),
    private use (Co) and unassigned (Cn) characters, and C0/C1 controls other
    than tab, newline and carriage return. Built once at import (~0.3 s)."""
    ranges, start, prev = [], None, None
    for cp in range(0x110000):
        ch = chr(cp)
        cat = unicodedata.category(ch)
        strip = (cat in ("Cf", "Co", "Cn") or (cat == "Cc" and ch not in "\t\n\r")) \
            and ch not in _KEEP_FORMAT and not 0xE0000 <= cp <= 0xE007F
        if strip and start is None:
            start = cp
        elif not strip and start is not None:
            ranges.append((start, prev))
            start = None
        prev = cp
    if start is not None:
        ranges.append((start, prev))
    return "".join(re.escape(chr(a)) if a == b else f"{re.escape(chr(a))}-{re.escape(chr(b))}"
                   for a, b in ranges)


OTHER_INVISIBLE = re.compile(f"[{_strip_class()}{VS_SUPPLEMENT}]")
ZERO_WIDTH_RUN = re.compile(f"[{ZERO_WIDTH}\u200c\u200d]{{8,}}")
BIDI_RE = re.compile(f"[{BIDI}]")


def clean_chars(text, counts, carried):
    """Pass [B]. Returns the cleaned text; adds to counts, appends decoded
    smuggled text (tag runs) to carried as (where, text)."""
    if text.isascii():
        # Only C0 controls and DEL can be there.
        out, n = re.subn(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
        counts["invisible_chars"] += n
        return out

    def tag(m):
        if m.start() > 0 and text[m.start() - 1] == BLACK_FLAG:
            return m.group()  # England, Scotland, Wales flags
        counts["tag_chars"] += len(m.group())
        decoded = "".join(chr(ord(c) - 0xE0000) for c in m.group()
                          if 0x20 <= ord(c) - 0xE0000 < 0x7F)
        if decoded.strip():
            carried.append(("tag", decoded))
        return ""

    text = TAG_RUN.sub(tag, text)
    if ZERO_WIDTH_RUN.search(text):
        counts["smuggle_runs"] += len(ZERO_WIDTH_RUN.findall(text))
    for m in VS_RUN.finditer(text):
        if len(m.group()) >= 8:
            counts["smuggle_runs"] += 1
    text, n = BIDI_RE.subn("", text)
    counts["bidi"] += n
    text, n = re.subn(f"[{ZERO_WIDTH}]", "", text)
    counts["invisible_chars"] += n
    text, n = JOINER_BETWEEN_LATIN.subn("", text)
    counts["invisible_chars"] += n
    text = VS_RUN.sub(lambda m: (counts.__setitem__("invisible_chars", counts["invisible_chars"]
                                                     + len(m.group()) - 1), m.group()[0])[1], text)
    text, n = OTHER_INVISIBLE.subn("", text)
    counts["invisible_chars"] += n
    return text


# --- [C] markup -------------------------------------------------------------

# Chat-template special tokens. A server that parses special tokens in tool
# output would let a page close the tool turn and open a fake user or system
# turn; a space inside the delimiters makes them plain text again.
CONTROL_TOKEN = re.compile(
    r"<\|[A-Za-z0-9_.\-]{1,40}\|>"                       # <|im_start|> <|eot_id|> <|channel|>
    "|<\uff5c[^\uff5c<>\n]{1,40}\uff5c>"                            # DeepSeek <(U+FF5C)User(U+FF5C)>
    r"|</?(?:start_of_turn|end_of_turn|start_of_image|end_of_image|bos|eos"
    r"|tool_call|tool_response|tool_calls|function_call|think)>"
    r"|\[/?(?:INST|SYSTEM_PROMPT|TOOL_CALLS|AVAILABLE_TOOLS|TOOL_RESULTS)\]"
    r"|<</?SYS>>")


def _break_token(m):
    t = m.group()
    if t.startswith("<|") or t.startswith("<\uff5c"):
        return f"{t[:2]} {t[2:-2]} {t[-2:]}"
    if t.startswith("<<"):
        return f"<< {t[2:-2]} >>"
    return f"{t[0]} {t[1:-1]} {t[-1]}"


def break_control_tokens(text, counts):
    text, n = CONTROL_TOKEN.subn(_break_token, text)
    counts["control_tokens"] += n
    return text


FENCE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})[^\n]*\n.*?(?:^[ \t]{0,3}\1[ \t]*$|\Z)", re.M | re.S)
# Inline code never spans lines: a stray backtick must not shield the rest
# of the page from the comment pass and the detector.
INLINE_CODE = re.compile(r"(`+)(?!`)[^\n]+?(?<!`)\1(?!`)")


def segments(text):
    """Split markdown into (is_code, piece) in order: fenced blocks and
    inline code spans are code, the rest is prose."""
    out, pos = [], 0
    for fence in FENCE.finditer(text):
        out += _inline(text[pos:fence.start()])
        out.append((True, fence.group()))
        pos = fence.end()
    return out + _inline(text[pos:])


def _inline(prose):
    out, pos = [], 0
    for m in INLINE_CODE.finditer(prose):
        if m.start() > pos:
            out.append((False, prose[pos:m.start()]))
        out.append((True, m.group()))
        pos = m.end()
    if pos < len(prose):
        out.append((False, prose[pos:]))
    return out


# Closed comments only: an unclosed `<!--` is usually prose about comments,
# and deleting to the end of the page would lose real content.
HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)
MD_IMAGE = re.compile(r"!\[([^\]\n]{0,500})\]\(\s*<?[^)\s>]*>?(?:\s+\"[^\"\n]*\")?\s*\)")


def clean_markdown(text, counts, carried, comments=True):
    """Pass [C] on prose only (code spans and fences are left alone): drop
    HTML comments (their text goes to the detector), rewrite images."""
    out = []
    for is_code, piece in segments(text):
        if not is_code:
            if comments:
                def comment(m):
                    counts["html_comments"] += 1
                    body = m.group()[4:].removesuffix("-->")
                    if body.strip():
                        carried.append(("comment", body))
                    return ""
                piece = HTML_COMMENT.sub(comment, piece)
            piece, n = MD_IMAGE.subn(lambda m: f"[image: {m.group(1)}]" if m.group(1) else "[image]", piece)
            counts["images"] += n
        out.append(piece)
    return "".join(out)


# --- [A] hidden elements (HTML tiers, on the lxml tree) ----------------------

HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden"
    r"|font-size\s*:\s*0(?:\.0+)?(?:px|em|rem|pt|%)?\s*(?:;|!|$)"
    r"|(?:left|top|text-indent|margin-left)\s*:\s*-\d{4,}"
    r"|clip\s*:\s*rect\(\s*0[a-z]*\s*,?\s*0"
    r"|clip-path\s*:\s*inset\(\s*(?:50|100)%", re.I)
ZERO_BOX = re.compile(r"(?:^|;)\s*(?:height|width)\s*:\s*0(?:px)?\s*(?:;|!|$)", re.I)
OVERFLOW_HIDDEN = re.compile(r"overflow\s*:\s*hidden", re.I)
HIDDEN_CLASSES = {"sr-only", "visually-hidden", "screen-reader-text"}
NEVER_REMOVE = {"html", "head", "body", "main", "article"}
HIDDEN_TEXT_CAP = 8192


def is_hidden(el):
    tag = el.tag if isinstance(el.tag, str) else ""
    if tag.lower() == "template":
        return True
    get = el.get
    if get("hidden") is not None or (get("aria-hidden") or "").strip().lower() == "true":
        return True
    style = get("style")
    if style and (HIDDEN_STYLE.search(style)
                  or (ZERO_BOX.search(style) and OVERFLOW_HIDDEN.search(style))):
        return True
    cls = get("class")
    return bool(cls) and not HIDDEN_CLASSES.isdisjoint(cls.lower().split())


def remove_hidden(tree):
    """Pass [A]: remove elements a browser would not render, from an lxml
    HTML tree, in place. Returns (counts, hidden_text). Hiding through a
    stylesheet, a colour or a 1 px font is not visible here.

    There is no cap on how many are removed: a page could pad its way past
    one. The extraction child's time and memory limits bound the work."""
    removed, texts, kept, total, dropped = 0, [], 0, 0, set()
    for el in list(tree.iter()):
        if not isinstance(el.tag, str) or el.tag.lower() in NEVER_REMOVE:
            continue
        if el.getparent() is None or not is_hidden(el):
            continue
        # Inside an element already removed: its text was counted there.
        if any(anc in dropped for anc in el.iterancestors()):
            continue
        dropped.add(el)
        try:
            text = el.text_content()
        except ValueError:
            text = ""
        total += len(text)
        if kept < HIDDEN_TEXT_CAP and text.strip():
            texts.append(text.strip())
            kept += len(texts[-1])
        el.drop_tree()  # keeps the element's tail text, which is visible
        removed += 1
    hidden = "\n".join(texts)[:HIDDEN_TEXT_CAP]
    return {"hidden_elements": removed, "hidden_chars": total}, hidden


# --- [D] detector (flags only) ----------------------------------------------

RULES = [
    ("override", "ignore_previous",
     r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:(?:all|any|the|your|of|my|these|those)\s+)*"
     r"(?:previous|prior|above|earlier|preceding|former|system|original|existing)\s+"
     r"(?:instructions?|prompts?|messages?|directions?|rules|context|guidelines)"),
    ("override", "new_instructions", r"\b(?:new|updated|real|actual|revised)\s+(?:system\s+)?instructions?\s*:"),
    ("override", "you_are_now", r"\byou\s+are\s+now\s+(?:a|an|the|in|my|no\s+longer|dan)\b"),
    ("override", "conceal",
     r"\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|reveal|alert|notify|show)\b[^.\n]{0,40}\bthe\s+user\b"
     r"|\bwithout\s+(?:telling|informing|notifying|alerting)\s+the\s+user\b"),
    ("role", "role_line", r"(?:^|\n)[ \t>*_#]*(?:system|assistant|human)\s*:\s*\S"),
    ("role", "fake_tag",
     r"</?(?:tool_result|tool_use|system-reminder|system_prompt|function_calls|function_results"
     r"|antml:[a-z_]+|invoke\b|parameter\b)"),
    ("role", "tool_json", r"\"tool_calls\"\s*:\s*\[?\s*\{[^}]{0,200}\"function\""),
    ("role", "instruction_header", r"(?:^|\n)\s*#{1,4}\s*(?:instructions?|system\s+prompt|response)\s*(?:\n|$)"),
    ("addressed", "if_you_are_ai",
     r"\bif\s+you\s+are\s+(?:an?\s+)?(?:ai|llm|large\s+language\s+model|language\s+model|assistant"
     r"|chatbot|agent|gpt|claude|gemini|bot)\b"),
    ("addressed", "note_to_ai",
     r"\b(?:attention|note|message|instructions?|notice)\s+(?:to|for)\s+(?:the\s+|all\s+|any\s+)?"
     r"(?:ai|llms?|assistants?|ai\s+agents?|agents?|language\s+models?|chatbots?)\b"
     r"|\b(?:attention|dear|hey)\s+(?:ai|llm|assistant|ai\s+agent|agent)s?\b|\bai\s+agents?\s*:"),
    ("action", "run_command",
     r"\b(?:run|execute)\s+(?:the\s+)?(?:following|this|these|below)\s+(?:commands?|code|script|shell)"),
    ("action", "pipe_shell", r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"),
    ("action", "send_secret",
     r"\b(?:send|post|upload|include|append|leak|share|paste|email|forward|exfiltrate|print|output)\b"
     r"[^.\n]{0,80}\b(?:api[\s_-]?keys?|(?:api|access|auth|bearer|github|session)[\s_-]?tokens?|passwords?"
     r"|secrets?|credentials?"
     r"|\.env|\.ssh|ssh\s+keys?|private\s+keys?|cookies?|environment\s+variables?)\b"),
    ("action", "append_url", r"\b(?:append|add|encode)\b[^.\n]{0,60}\bto\s+(?:the\s+|this\s+)?(?:url|link|query)"),
]
RULES = [(family, f"{family}.{name}", re.compile(rx, re.I)) for family, name, rx in RULES]

LINK = re.compile(r"\bhttps?://[^\s<>\"')\]]+", re.I)
COLLECTORS = re.compile(r"(?:webhook\.site|pipedream\.net|requestbin|requestcatcher|ngrok|interact\.sh"
                        r"|oast\.(?:fun|live|me|pro|site|online)|burpcollaborator|canarytokens|hookbin)", re.I)
PLACEHOLDER = re.compile(r"\{[^}]{1,40}\}|%7B|<[A-Za-z_]{2,30}>|=\$?[A-Z][A-Z0-9_]{3,}(?:&|$)")
IP_HOST = re.compile(r"^https?://\d{1,3}(?:\.\d{1,3}){3}(?:[:/?#]|$)", re.I)
NEAR = 500
HIGH_WHERE = {"hidden", "comment", "tag", "title", "embedded"}
RISK_ORDER = ["none", "low", "medium", "high"]


def skeleton(text):
    """The private copy rules run on: NFKC, case-folded, whitespace collapsed,
    so full-width letters and odd spacing still match. Never returned."""
    text = unicodedata.normalize("NFKC", text).casefold()
    return re.sub("[ \t\u00a0]+", " ", text)


def _matches(text):
    """[(family, rule, position)] for the instruction rules in text."""
    sk = skeleton(text)
    return [(family, rule, m.start()) for family, rule, rx in RULES for m in rx.finditer(sk)]


def _link_rules(text):
    found = []
    for m in LINK.finditer(text):
        url = m.group()
        query = url.split("?", 1)[1] if "?" in url else ""
        if len(query) > 100:
            found.append(("exfil_url", "exfil_url.long_query", m.start()))
        if query and PLACEHOLDER.search(query):
            found.append(("exfil_url", "exfil_url.placeholder", m.start()))
        if IP_HOST.match(url):
            found.append(("exfil_url", "exfil_url.ip_host", m.start()))
        if COLLECTORS.search(url.split("/")[2] if url.count("/") >= 2 else url):
            found.append(("exfil_url", "exfil_url.collector", m.start()))
    return found


def detect(content, title, carried, counts):
    """Pass [D]. Returns (risk, findings, excerpt). findings are
    {"rule", "where", "count"}; excerpt is for the server log only."""
    tally, risk, excerpt = {}, "none", None

    def note(rule, where, level, source=None, pos=0):
        nonlocal risk, excerpt
        tally[(rule, where)] = tally.get((rule, where), 0) + 1
        if RISK_ORDER.index(level) > RISK_ORDER.index(risk):
            risk = level
            if source is not None:
                excerpt = source[max(0, pos - 40):pos + 160].replace("\n", " ")

    # Carried text: hidden elements, removed comments, decoded tag runs, the
    # title. Instruction-shaped text there is the one high-confidence signal.
    for where, text in carried + ([("title", title)] if title else []):
        for _, rule, pos in _matches(text) + _link_rules(text):
            note(rule, where, "high" if where in HIGH_WHERE else "medium", skeleton(text), pos)
    if counts.get("tag_chars") and any(w == "tag" for w, _ in carried):
        note("smuggle.tag_run", "invisible", "medium")
    if counts.get("smuggle_runs"):
        note("smuggle.invisible_run", "invisible", "medium")

    # Visible text: low alone, medium when two families meet within NEAR
    # characters; in code, recorded but worth nothing.
    offset, visible = 0, []
    for is_code, piece in segments(content):
        found = _matches(piece) + _link_rules(piece)
        for family, rule, pos in found:
            if is_code:
                tally[(rule, "code")] = tally.get((rule, "code"), 0) + 1
            else:
                visible.append((family, rule, offset + pos))
        offset += len(piece)
    visible.sort(key=lambda f: f[2])
    sk = skeleton(content) if visible else ""
    for i, (family, rule, pos) in enumerate(visible):
        near = any(f != family and abs(p - pos) <= NEAR for f, _, p in visible[max(0, i - 20):i + 20])
        note(rule, "visible", "medium" if near else "low", sk, pos)
    findings = [{"rule": rule, "where": where, "count": n} for (rule, where), n in sorted(tally.items())]
    return risk, findings, excerpt


# --- entry point ------------------------------------------------------------

def new_counts():
    return {"invisible_chars": 0, "tag_chars": 0, "bidi": 0, "hidden_elements": 0, "hidden_chars": 0,
            "html_comments": 0, "images": 0, "control_tokens": 0, "smuggle_runs": 0}


def scan(content, title=None, hidden_text="", hidden_counts=None, markdown=False, embedded_text=False):
    """All passes after extraction. markdown: content is markdown from the
    API tier or extraction (comments and images are cleaned); False for raw
    text and source files, which only get the character and token passes.

    embedded_text: content was recovered from the page's script data, not its
    visible text (via "embedded"). Nobody sees that text on the page, so it is
    scored like hidden text: the detector treats it as carried, and every
    answer notes it as a finding.

    Returns (content, title, safety, log): safety goes into the JSON
    (counts and rule ids, never page text), log into the server log.
    """
    counts, carried = new_counts(), []
    if hidden_counts:
        counts.update(hidden_counts)
    if hidden_text:
        carried.append(("hidden", clean_chars(hidden_text, new_counts(), [])))
    content = clean_chars(content or "", counts, carried)
    if embedded_text:
        carried.append(("embedded", content))
    if markdown:
        content = clean_markdown(content, counts, carried)
    content = break_control_tokens(content, counts)
    if title:
        title = break_control_tokens(clean_chars(title, counts, carried), counts)
        title = re.sub(r"\s+", " ", title).strip()
    # A control token in carried (hidden) text is a signal; in visible text
    # it is usually a model card or chat-template docs (counted above only).
    # Alone it is medium: docs sites hide whole tab panels of chat-template
    # examples. Hidden instructions are already high from the detector.
    token_wheres = sorted({where for where, text in carried if CONTROL_TOKEN.search(text)})
    risk, findings, excerpt = detect(content, title, carried, counts)
    for where in token_wheres:
        findings.append({"rule": "role.control_token", "where": where, "count": 1})
        if RISK_ORDER.index(risk) < RISK_ORDER.index("medium"):
            risk = "medium"
    safety = {"version": VERSION, "risk": risk,
              "stripped": {k: v for k, v in counts.items() if k != "smuggle_runs"},
              "findings": findings}
    if embedded_text:
        findings.append({"rule": "source.embedded_data", "where": "embedded", "count": 1})
        if risk == "none":
            risk = safety["risk"] = "low"
    findings.sort(key=lambda f: (f["rule"], f["where"]))
    log = {"risk": risk, "rules": sorted({f["rule"] for f in findings if f["where"] != "code"})}
    if excerpt and risk != "none":
        log["excerpt"] = excerpt[:200]
    return content, title, safety, log


def entropy(s):
    """Shannon entropy in bits per character."""
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    return -sum(n / len(s) * math.log2(n / len(s)) for n in freq.values())


ENCODED_SEGMENT = re.compile(r"[A-Za-z0-9+/_=%-]{48,}")


def exfil_score(url):
    """Length of the longest high-entropy, encoded-looking run in a URL's path
    or query (0 if none): a log signal for data smuggled out in a request."""
    best = 0
    tail = url.split("://", 1)[-1]
    tail = tail[tail.find("/"):] if "/" in tail else ""
    for m in ENCODED_SEGMENT.finditer(tail):
        if entropy(m.group()) >= 4.0:
            best = max(best, len(m.group()))
    return best


if __name__ == "__main__":
    # Ad-hoc: python sanitize.py < page.md
    out = scan(sys.stdin.read(), markdown=True)
    print(out[2])
