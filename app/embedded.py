"""Content a page ships for its own scripts, recovered without running them.

Single-page apps and framework sites often carry their data in the HTML:
`__NEXT_DATA__`, Nuxt's `__NUXT_DATA__`, Angular's transfer state, Next's
app-router flight chunks (`self.__next_f.push`) and JSON-LD. This reads those
blocks as JSON, never as code (window.__NUXT__ is JavaScript and is not read),
and turns the human-readable strings into markdown. It also collects price
cards: markup on some pricing pages, whose prices sit in screen-reader-only spans
that the sanitizer's hidden-element pass removes and trafilatura's main-text
pass drops.

Everything here runs in the extract worker child (time and memory limits). The
output is untrusted page text like any other and goes through sanitize.scan()
in the parent.
"""

import html
import json
import re

import sanitize

# JSON blocks: script elements by id or type.
JSON_TYPES = {"application/json", "application/ld+json"}
JSON_IDS = {"__NEXT_DATA__", "__NUXT_DATA__", "ng-state"}
MAX_BLOCK_CHARS = 2_000_000   # one script's text; larger is not parsed
MAX_TOTAL_PARSE = 4_000_000   # all JSON text parsed from one page
MAX_NODES = 300_000           # JSON nodes visited per page
MAX_DEPTH = 40
MAX_OUT_CHARS = 60_000        # markdown returned
MAX_LINE_CHARS = 600

# Keys whose values (strings, and anything nested under them) are ids, links,
# styling or plumbing, never prose.
DROP_KEYS = re.compile(
    r"^(?:@?id|_id|uuid|guid|key|ref|hash|slug|sha|etag|token|nonce|csrf|href|src|srcset|url|uri|link|"
    r"permalink|path|route|asPath|pathname|canonical|image|img|icon|logo|thumbnail|avatar|favicon|"
    r"class|classname|style|css|theme|color|colour|variant|size|target|rel|as|loading|"
    r"type|@type|@context|@id|__typename|_type|_key|_ref|kind|component|layout|template|locale|lang|"
    r"language|buildId|assetPrefix|runtimeConfig|dehydratedState|queryKey|sys|isFallback|gsp|gssp|scriptLoader|"
    r"width|height|alt_?id|createdAt|updatedAt|publishedAt|date|datetime|timestamp|_?v|version|status|"
    r"mime|mimeType|ext|extension|format|method|name_?space|handle|tracking|analytics|gtm|event|inLanguage|"
    r"source|stem|dir|tagName|dateModified|datePublished|dateCreated)$",
    re.I)
# Numbers are kept only under keys that name a quantity a reader wants: whole
# words of the key (priceMonthly, storage_gb), so userId and generatedAt do not match.
NUM_WORDS = {"price", "cost", "amount", "fee", "rate", "total", "limit", "quota", "storage", "memory", "ram",
             "cpu", "cpus", "vcpu", "vcpus", "core", "cores", "disk", "traffic", "bandwidth", "seat", "seats",
             "user", "users", "month", "monthly", "year", "yearly", "annual", "annually", "hour", "hourly",
             "gb", "tb", "mb", "tokens", "requests", "credit", "credits", "discount", "minimum", "maximum",
             "min", "max", "included"}
NOT_QUANTITY = {"id", "ids", "at", "by", "uuid"}
KEY_WORDS = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")


def num_key(key):
    words = {w.lower() for w in KEY_WORDS.findall(key or "")}
    return bool(words & NUM_WORDS) and not words & NOT_QUANTITY


TITLE_KEYS = ("name", "title", "label", "heading", "headline", "plan", "product", "question")
FLIGHT_PUSH = re.compile(r"self\.__next_f\.push\(\s*(\[.*?\])\s*\)\s*;?\s*$", re.S)
DEVALUE_TAGS = {"Reactive", "ShallowReactive", "Ref", "ShallowRef", "EmptyRef", "EmptyShallowRef"}

TOKEN_CLASSISH = re.compile(r"^[\w:\[\]/.%#!@-]+$")
URLISH = re.compile(r"^(?:[a-z][a-z0-9+.-]*://|//|/|\$[A-Za-z@]|#|\.{0,2}/|mailto:|data:)", re.I)
OPAQUE = re.compile(r"^[A-Za-z0-9+/=_-]{16,}$|^[0-9a-f-]{8,}$", re.I)


HTML_TAGS = set("a abbr article aside b blockquote body br button caption code col colgroup dd del details div dl dt "
                "em figcaption figure footer form h1 h2 h3 h4 h5 h6 head header hr html i iframe img input ins kbd "
                "label legend li link main mark meta nav noscript ol option p picture pre section select small "
                "source span strong sub summary sup svg table tbody td template tfoot th thead time tr u ul "
                "video script style path circle rect".split())
CODEISH = re.compile(r"[{};]\s*[^\s{};]*\s*[{};]|=>|\bfunction\s*\(|\b(?:var|let|const)\s+\w+\s*=|"
                     r"\b(?:document|window|location)\.\w|!important|<\s*/?\s*(?:script|style)\b|@media\b")
WORDISH = re.compile(r"[^\W\d_]{3,}")
VOWEL = re.compile(r"[aeiouyAEIOUYäöüéèàáíóúâêîôûåæø]")
AMOUNTISH = re.compile(r"^[€$£+-]?\d[\d.,\s]*(?:%|[A-Za-z]{0,3}|[€$£])?$")


TAG = re.compile(r"<[a-zA-Z/!][^>]{0,300}>")


BLOCK_END = re.compile(r"</?(?:p|div|h[1-6]|li|ul|ol|tr|br|section|article|table|blockquote)\b[^>]{0,300}>", re.I)


def plain(s):
    """A JSON string with any HTML in it reduced to its text, one line per
    block. CMS fields often hold fragments such as
    "<h2>Ticket routing</h2><p>Enhance ...</p>"."""
    if "<" in s or "&" in s:
        s = html.unescape(TAG.sub(" ", BLOCK_END.sub("\n", s)))
        s = "\n".join(" ".join(line.split()) for line in s.split("\n") if line.strip())
    return s


def human(s):
    """Whether a JSON string looks like text a reader would see."""
    s = s.strip()
    if len(s) < 2 or len(s) > 5000 or URLISH.match(s) or not re.search(r"[^\W_]", s):
        return False
    if CODEISH.search(s):
        return False
    words = s.split()
    if len(words) == 1:
        if re.search(r"[a-z][A-Z]", s) and not AMOUNTISH.match(s):
            return False  # camelCase / PascalCase: a component or key name
        if AMOUNTISH.match(s) and len(s) <= 20:
            return True
        return (bool(WORDISH.fullmatch(s.rstrip(".,!?:;"))) and bool(VOWEL.search(s))
                and s not in HTML_TAGS and len(s) <= 80)
    if any(c in s for c in "{}\\") and len(words) < 6:
        return False
    # Utility classes ("flex items-center md:px-4") are runs of tokens with no prose.
    if all(TOKEN_CLASSISH.match(w) for w in words) and any(re.search(r"[:\[\]-]", w) for w in words) \
            and not any(w[-1] in ".,;!?" for w in words) and not words[0][0].isupper():
        return False
    # Prose has words: at least half the tokens are 3+ letters with a vowel.
    wordy = sum(1 for w in words if WORDISH.search(w) and VOWEL.search(w))
    return wordy * 2 >= len(words)


SENTENCE_END = re.compile(r"(?<=[.!?])\s+")


def split_line(line):
    """A long line as chunks of at most MAX_LINE_CHARS, packed from whole
    sentences; a sentence longer than that is cut at spaces. Nothing is dropped."""
    pieces = []
    for sentence in SENTENCE_END.split(line):
        while len(sentence) > MAX_LINE_CHARS:
            cut = sentence.rfind(" ", 0, MAX_LINE_CHARS)
            cut = cut if cut > 0 else MAX_LINE_CHARS
            pieces.append(sentence[:cut])
            sentence = sentence[cut:].lstrip()
        if sentence:
            pieces.append(sentence)
    out = []
    for piece in pieces:
        if out and len(out[-1]) + 1 + len(piece) <= MAX_LINE_CHARS:
            out[-1] += " " + piece
        else:
            out.append(piece)
    return out


class Walker:
    def __init__(self):
        self.lines, self.seen, self.chars, self.nodes = [], set(), 0, 0
        self.truncated = False

    def spent(self):
        return self.chars >= MAX_OUT_CHARS or self.nodes > MAX_NODES

    def emit(self, text):
        for para in str(text).split("\n"):
            for line in split_line(re.sub(r"\s+", " ", para).strip()):
                if len(line) < 2:
                    continue
                if self.chars >= MAX_OUT_CHARS:
                    self.truncated = True
                    return
                key = line.lower()
                if key in self.seen:
                    continue
                self.seen.add(key)
                self.lines.append(line)
                self.chars += len(line) + 2

    def scalar(self, key, v):
        """Text for one scalar under `key`, or None."""
        if isinstance(v, bool) or v is None:
            return None
        if isinstance(v, str):
            v = plain(v)
            return v.strip() if human(v) else None
        if isinstance(v, (int, float)) and num_key(key):
            return f"{v:g}" if isinstance(v, float) else str(v)
        return None

    def walk(self, node, depth=0, key=""):
        self.nodes += 1
        if self.nodes > MAX_NODES or depth > MAX_DEPTH:
            self.truncated = self.truncated or self.nodes > MAX_NODES
            return
        if self.chars >= MAX_OUT_CHARS:
            self.truncated = True
            return
        if isinstance(node, (dict, list)) and DROP_KEYS.match(key):
            return  # nothing nested under an id/url/style key is prose
        if isinstance(node, str):
            node = plain(node)
            if not DROP_KEYS.match(key) and human(node):
                self.emit(node)
        elif isinstance(node, dict):
            facts, rest = [], []
            for k, v in node.items():
                if not isinstance(k, str):
                    continue
                if isinstance(v, (dict, list)):
                    if not DROP_KEYS.match(k):
                        rest.append((k, v))
                elif not DROP_KEYS.match(k):
                    text = self.scalar(k, v)
                    if text:
                        facts.append((k, text))
            record = len(facts) >= 2 and (any(k.lower() in TITLE_KEYS for k, _ in facts)
                                          or any(num_key(k) and AMOUNTISH.match(t) for k, t in facts))
            if record:
                # A record: "**Name**: price 5.99; storage 20". Prose-length
                # strings stand alone, they read better as paragraphs.
                head = next((t for k, t in facts if k.lower() in TITLE_KEYS), None)
                short = [(k, t) for k, t in facts if len(t) <= 80 and t != head]
                longs = [t for k, t in facts if len(t) > 80]
                if short:
                    body = "; ".join(f"{k} {t}" for k, t in short)
                    self.emit(f"**{head}**: {body}" if head else body)
                elif head:
                    self.emit(head)
                for t in longs:
                    self.emit(t)
            else:
                for _, t in facts:
                    self.emit(t)
            for k, v in rest:
                self.walk(v, depth + 1, k)
        elif isinstance(node, list):
            run = []
            for item in node:
                if isinstance(item, str):
                    item = plain(item)
                    if not DROP_KEYS.match(key) and human(item) and len(item) < 200:
                        run.append(item.strip())
                        continue
                if run:
                    self.emit(" ".join(run))
                    run = []
                if isinstance(item, (dict, list)):
                    self.walk(item, depth + 1, key)
                elif isinstance(item, str):
                    self.walk(item, depth + 1, key)  # long prose goes on its own line
            if run:
                self.emit(" ".join(run))


def resolve_devalue(arr):
    """Nuxt's __NUXT_DATA__ is a flat array in which objects and arrays refer to
    each other by index (the `devalue` format). Rebuild the tree, with a depth
    limit and a visit budget; unknown shapes become None."""
    budget = [MAX_NODES]

    def at(i, depth):
        if not isinstance(i, int) or isinstance(i, bool) or i < 0 or i >= len(arr):
            return None
        budget[0] -= 1
        if budget[0] < 0 or depth > MAX_DEPTH:
            return None
        v = arr[i]
        if isinstance(v, list):
            if v and isinstance(v[0], str):
                if v[0] in DEVALUE_TAGS and len(v) == 2:
                    return at(v[1], depth + 1)
                return None  # Date, Map, Set, BigInt and the like: not prose
            return [at(x, depth + 1) for x in v]
        if isinstance(v, dict):
            return {k: at(x, depth + 1) for k, x in v.items()}
        return v

    return at(0, 0)


def flight_values(scripts):
    """JSON values out of Next app-router flight chunks. Each
    `self.__next_f.push([1,"..."])` carries a slice of a stream of lines like
    `1a:["$","div",null,{"children":"Hello"}]`."""
    parts = []
    for text in scripts:
        m = FLIGHT_PUSH.search(text.strip())
        if not m:
            continue
        try:
            payload = json.loads(m.group(1))
        except (ValueError, RecursionError):
            continue
        if isinstance(payload, list) and len(payload) == 2 and payload[0] == 1 and isinstance(payload[1], str):
            parts.append(payload[1])
    stream = "".join(parts)
    out = []
    for line in stream.split("\n"):
        m = re.match(r"^[0-9a-zA-Z]+:([\[{\"].*)$", line)
        if not m:
            continue
        try:
            out.append(json.loads(m.group(1)))
        except (ValueError, RecursionError):
            continue
    return out


def from_json_blocks(tree):
    """Markdown from the page's data blocks. Returns (text, truncated)."""
    walker = Walker()
    flight, parsed = [], 0
    for el in tree.iter("script"):
        if walker.spent():
            break
        text = el.text or ""
        if not text or len(text) > MAX_BLOCK_CHARS:
            continue
        if "__next_f.push" in text[:40]:
            flight.append(text)
            continue
        typ = (el.get("type") or "").split(";")[0].strip().lower()
        if typ not in JSON_TYPES and el.get("id") not in JSON_IDS:
            continue
        if el.get("data-flag-values") is not None:
            continue
        parsed += len(text)
        if parsed > MAX_TOTAL_PARSE:
            walker.truncated = True
            break
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            continue
        if el.get("id") == "__NUXT_DATA__" or el.get("data-nuxt-data") is not None:
            if isinstance(data, list):
                data = resolve_devalue(data)
        walker.walk(data)
    if not walker.spent():
        for value in flight_values(flight):
            if walker.spent():
                break
            walker.walk(value)
    return "\n\n".join(walker.lines), walker.truncated


# --- price cards ---------------------------------------------------------------

CUR = r"(?:[€$£]|US\$|USD|EUR|GBP|CHF)"
NUM = r"\d{1,3}(?:[.,\s]\d{3})*(?:[.,]\d{1,4})?|\d+(?:[.,]\d{1,4})?"
# The only words allowed after an amount: a unit of time or quantity, how it is
# billed, and a tax note. No free text, so a hidden span cannot carry a sentence.
UNIT = (r"(?:month|mo|year|yr|day|week|hour|hr|h|min|user|seat|agent|member|editor|GB|TB|MB|vCPU|core|node|"
        r"domain|project|request|credit|1,?000)s?\.?")
TAIL = (rf"(?:\s*(?:/|per|a|each)\s*{UNIT}(?:\s*/\s*{UNIT})?"
        rf"(?:,?\s*(?:billed\s+|paid\s+)?(?:monthly|annually|yearly))?)?"
        rf"(?:\s*,?\s*(?:excl|incl|ex|inc)\.?\s*(?:VAT|tax|taxes|GST)\.?)?")
PRICE = re.compile(rf"^(?:(?:from|ab|starting at|starting from|only)\s+)?{CUR}\s?(?:{NUM}){TAIL}$"
                   rf"|^(?:{NUM})\s?{CUR}{TAIL}$", re.I)
AMOUNT = re.compile(NUM)
MAX_PRICE_NODES = 400
MAX_CARD_CHARS = 400
MAX_CARDS = 40


def _own_hidden_by_class_only(el):
    get = el.get
    cls = set((get("class") or "").lower().split())
    return bool(cls & sanitize.HIDDEN_CLASSES) and get("hidden") is None \
        and (get("aria-hidden") or "").strip().lower() != "true" and not get("style")


def price_cards(tree):
    """Short text blocks around each price in the markup, one per card.

    A price is an element whose whole text is a currency amount (optionally
    "per month"), the strict shape that keeps this from becoming a way to
    read hidden prose: the element is allowed to be a screen-reader-only
    span, nothing else hidden is read. The card is the largest ancestor
    holding at most two prices, with hidden descendants left out."""
    try:
        cands = tree.xpath("//text()[contains(.,'€') or contains(.,'$') or contains(.,'£')"
                           " or contains(.,'CHF')]/..")
    except Exception:  # noqa: BLE001 - odd trees must not cost the whole page
        return []
    prices = {}
    for el in cands[:MAX_PRICE_NODES]:
        if not isinstance(el.tag, str) or el.tag.lower() in ("script", "style", "noscript", "template"):
            continue
        for cand in (el, el.getparent()):
            if cand is None:
                continue
            try:
                s = re.sub(r"\s+", " ", cand.text_content()).strip()
            except ValueError:
                continue
            if len(s) <= 80 and PRICE.match(s):
                if sanitize.is_hidden(cand) and not _own_hidden_by_class_only(cand):
                    break
                if any(sanitize.is_hidden(a) for a in cand.iterancestors()):
                    break
                prices[cand] = s
                break
    if not prices:
        return []
    count = {}
    for el in prices:
        for a in el.iterancestors():
            count[a] = count.get(a, 0) + 1
    cards, seen = [], set()
    for el, s in prices.items():
        card = el
        for a in el.iterancestors():
            if a.tag in ("body", "html") or count.get(a, 0) > 2:
                break
            if len(re.sub(r"\s+", " ", a.text_content())) > MAX_CARD_CHARS * 3:
                break
            card = a
        text = _visible(card, prices)
        key = text.lower()
        if key not in seen and len(text) > len(s):
            seen.add(key)
            cards.append(text[:MAX_CARD_CHARS])
        if len(cards) >= MAX_CARDS:
            break
    return cards


def _visible(el, allowed):
    """Text of el without hidden descendants (price spans excepted)."""
    out = []

    def go(e, depth):
        if depth > 60 or sum(map(len, out)) > MAX_CARD_CHARS * 4:
            return
        if e.text and isinstance(e.tag, str) and e.tag.lower() not in ("script", "style", "noscript", "template"):
            out.append(e.text)
        for c in e:
            if isinstance(c.tag, str) and c.tag.lower() not in ("script", "style", "noscript", "template") \
                    and (c in allowed or not sanitize.is_hidden(c)):
                go(c, depth + 1)
            if c.tail:
                out.append(c.tail)
    go(el, 0)
    return re.sub(r"\s+", " ", " ".join(out)).strip()


def new_prices(cards, text):
    """Cards whose amounts are not already in the extracted text."""
    have = set(AMOUNT.findall(text))
    keep = []
    for card in cards:
        nums = {n for n in AMOUNT.findall(card) if "." in n or "," in n or len(n) > 1}
        if nums and not nums <= have:
            keep.append(card)
    return keep


def prose_chars(text):
    """Characters in lines of at least four words: the part of recovered data
    that reads as sentences or records, as opposed to a list of labels."""
    return sum(len(line) for line in text.split("\n") if len(line.split()) >= 4)
