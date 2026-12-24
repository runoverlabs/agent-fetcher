"""HTML extraction in a child process with CPU, memory and wall-clock limits.

Extraction (lxml + trafilatura) costs about 5 s of CPU and 55 MiB per MiB of
dense markup and holds the GIL, so a few MiB of it could OOM-kill the whole
container or stall every request. Each page is therefore extracted in a process forked from a
forkserver that has already imported trafilatura (a few milliseconds per
page), with RLIMIT_AS and RLIMIT_CPU set and an OOM score that makes the
kernel kill it rather than the server. The parent waits with a deadline and
kills it; any death is reported as `too_complex`.

The same child also reads the data a page ships for its scripts and the price
cards that main-text extraction drops (embedded.py), and measures how much
text the page shows a reader (`visible_chars`), for the parent's decision
whether the page is a JavaScript shell.

The page is parsed once: the hidden-element pass (sanitize.remove_hidden)
runs on that tree, and both trafilatura.extract and extract_metadata read it.
"""

import codecs
import multiprocessing
import re
import resource

import trafilatura
from trafilatura.utils import load_html

import embedded
import sanitize

# __main__ (fetcher.py, guarded by `if __name__ == "__main__"`) is preloaded
# too: otherwise every child would re-import it before running.
_ctx = multiprocessing.get_context("forkserver")
_ctx.set_forkserver_preload(["__main__", "extract_worker"])


class TooComplex(Exception):
    """The child hit a resource limit (time, memory, nesting) or was killed."""


class ExtractError(Exception):
    """The child failed for another reason; the message says which."""


def decode(body, encoding):
    """Bytes to text with the declared charset, or UTF-8 when the page
    declares one Python does not know (`charset=bogus`)."""
    try:
        codecs.lookup(encoding or "utf-8")
    except LookupError:
        encoding = "utf-8"
    return body.decode(encoding or "utf-8", errors="replace")


def _limit(memory_mb, cpu_s):
    resource.setrlimit(resource.RLIMIT_AS, (memory_mb << 20, memory_mb << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_s, cpu_s + 1))
    try:
        with open("/proc/self/oom_score_adj", "w") as f:
            f.write("1000")
    except OSError:
        pass


JS_NOTICE = re.compile(r"(?:enable|requires?|need|needs)\s+javascript|javascript\s+(?:is|must be)\s+"
                       r"(?:required|disabled|turned off|not enabled)|without\s+javascript", re.I)
# A page that merely mentions JavaScript (an article about it) is not asking
# for it: the notice counts inside <noscript>, or when it is nearly all the page says.
JS_NOTICE_ONLY_CHARS = 600


def _safely(fn, arg, default):
    """A failure in an optional pass (data blocks, price cards) must not cost
    the page its main text; only running out of memory still reaches the caller."""
    try:
        return fn(arg)
    except MemoryError:
        raise
    except Exception:  # noqa: BLE001 - RecursionError too: deep JSON must not cost an article
        return default


def extract(html, url):
    """The extraction itself, in-process. Returns a dict."""
    tree = load_html(html)
    if tree is None:
        return {"text": "", "title": None, "hidden": "", "hidden_counts": {}, "embedded": "", "embedded_truncated": False, "embedded_prose": 0,
                "prices": [], "visible_chars": 0, "js_notice": False}
    # Before the hidden-element pass: price cards live partly in
    # screen-reader-only spans, and script blocks are read as data.
    data_md, data_truncated = _safely(embedded.from_json_blocks, tree, ("", False))
    cards = _safely(embedded.price_cards, tree, [])
    hidden_counts, hidden = sanitize.remove_hidden(tree)
    shown = " ".join(tree.xpath("//body//text()[not(ancestor::script or ancestor::style or ancestor::template)]"))
    shown = " ".join(shown.split())
    noscript = " ".join(" ".join(tree.xpath("//noscript//text()")).split())
    # extract() works on a copy of a tree it is handed, so `tree` is still
    # whole for the metadata pass.
    text = trafilatura.extract(tree, url=url, output_format="markdown",
                               include_links=True, include_tables=True,
                               include_comments=False, favor_recall=True) or ""
    meta = trafilatura.extract_metadata(tree, default_url=url)
    return {"text": text, "title": meta.title if meta else None,
            "hidden": hidden, "hidden_counts": hidden_counts, "embedded": data_md, "embedded_truncated": data_truncated, "embedded_prose": embedded.prose_chars(data_md),
            "prices": embedded.new_prices(cards, text), "visible_chars": len(shown),
            "js_notice": bool(JS_NOTICE.search(noscript[:20000])
                              or (len(shown) < JS_NOTICE_ONLY_CHARS and JS_NOTICE.search(shown)))}


# Warm trafilatura's lazy state (language data, compiled expressions) once,
# here: this module is preloaded by the forkserver, so every child starts
# warm instead of paying ~0.2 s per page.
extract("<html><body><article><p>warm up</p></article></body></html>", "http://localhost/")


def _child(conn, body, encoding, url, memory_mb, cpu_s):
    _limit(memory_mb, cpu_s)
    try:
        html = decode(body, encoding)
        del body
        conn.send(("ok", extract(html, url)))
    except MemoryError:
        conn.send(("too_complex", "out of memory"))
    except RecursionError:
        conn.send(("too_complex", "nesting too deep"))
    except Exception as exc:  # noqa: BLE001 - reported to the parent, not a resource kill
        conn.send(("error", f"{type(exc).__name__}: {exc}"[:300]))
    finally:
        conn.close()


def run(body, encoding, url, timeout_s, memory_mb):
    """Extract in a child. Returns extract()'s dict, or raises TooComplex
    (time or memory limit, killed by a signal) or ExtractError (anything else)."""
    reader, writer = _ctx.Pipe(duplex=False)
    proc = _ctx.Process(target=_child, args=(writer, body, encoding, url, memory_mb,
                                             max(1, int(timeout_s) + 1)), daemon=True)
    proc.start()
    writer.close()
    try:
        if not reader.poll(timeout_s):
            raise TooComplex(f"extraction took longer than {timeout_s:.0f}s")
        try:
            status, payload = reader.recv()
        except (EOFError, OSError):
            proc.join(2)
            # Killed by a signal (OOM, SIGXCPU) is a resource limit; a clean
            # exit without an answer is not.
            if proc.exitcode is not None and proc.exitcode >= 0:
                raise ExtractError(f"the extraction process exited ({proc.exitcode}) without an answer") from None
            raise TooComplex("the extraction process was killed (memory or CPU limit)") from None
        if status == "too_complex":
            raise TooComplex(payload)
        if status != "ok":
            raise ExtractError(payload)
        return payload
    finally:
        reader.close()
        if proc.is_alive():
            proc.kill()
        proc.join(2)
        if proc.exitcode is not None:
            proc.close()
