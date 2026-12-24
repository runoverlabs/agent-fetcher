"""Site adapters: read a page through the site's own API instead of its HTML.

An API answer is cleaner than anything extracted from HTML (the authors'
own markdown, comments in order, no navigation) and is often not behind
the bot wall the HTML is. Each adapter recognises its site's page URLs and
returns (title, markdown, source_url). Any failure (HTTP error, rate limit,
unexpected JSON) just makes the fetcher fall back to reading the page.

Adapters never take a host from the request: every API URL below is built
on a fixed public host, and is fetched through fetcher.fetch(), so the
same public-address checks apply.
"""

import html
import re
from datetime import datetime, timezone
from urllib.parse import parse_qs, quote, unquote

# --- Stack Exchange --------------------------------------------------------

# Custom filter adding body_markdown (the author's own markdown) to questions
# and answers. Made with /2.3/filters/create; filters are public, not secret,
# and never expire, so it is safe to hard-code.
SE_FILTER = "!20aKG._8Oscv*6dgw1i0Q"
SE_ANSWERS = 5
# Sites whose domain is not <name>.stackexchange.com.
SE_SITES = {
    "stackoverflow.com": "stackoverflow",
    "superuser.com": "superuser",
    "serverfault.com": "serverfault",
    "askubuntu.com": "askubuntu",
    "mathoverflow.net": "mathoverflow.net",
    "stackapps.com": "stackapps",
}
SE_QUESTION = re.compile(r"^/(?:questions|q)/(\d+)(?:/|$)")


def _date(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%d")


def stackexchange(host, path, query, get_json, get_text):
    site = SE_SITES.get(host)
    if site is None and host.endswith(".stackexchange.com") and host.count(".") == 2:
        site = host.removesuffix(".stackexchange.com")
    match = SE_QUESTION.match(path)
    if not site or not match or not re.fullmatch(r"[a-z0-9.-]+", site):
        return None

    def read():
        api = f"https://api.stackexchange.com/2.3/questions/{match.group(1)}"
        items = get_json(f"{api}?site={quote(site)}&filter={quote(SE_FILTER)}")["items"]
        if not items:
            raise LookupError("no such question")
        q = items[0]
        answers = get_json(f"{api}/answers?site={quote(site)}&filter={quote(SE_FILTER)}"
                           f"&sort=votes&order=desc&pagesize={SE_ANSWERS}")["items"]
        # The accepted answer first, whatever its score.
        answers.sort(key=lambda a: not a.get("is_accepted"))
        title = html.unescape(q["title"])
        out = [f"# {title}", "",
               f"{q['score']} votes · {q['answer_count']} answers · "
               f"tags: {', '.join(q.get('tags', []))} · asked {_date(q['creation_date'])} "
               f"by {html.unescape(q.get('owner', {}).get('display_name', 'unknown'))}",
               "", html.unescape(q["body_markdown"])]
        for a in answers:
            label = "Accepted answer" if a.get("is_accepted") else "Answer"
            out += ["", f"## {label} ({a['score']} votes, "
                        f"{html.unescape(a.get('owner', {}).get('display_name', 'unknown'))}, "
                        f"{_date(a['creation_date'])})",
                    "", html.unescape(a["body_markdown"])]
        if q["answer_count"] > len(answers):
            out += ["", f"_Top {len(answers)} of {q['answer_count']} answers shown._"]
        return title, "\n".join(out).replace("\r\n", "\n"), q["link"]
    return read


# --- GitHub ----------------------------------------------------------------

# First path segments that are GitHub's own pages, not an owner.
GH_RESERVED = {
    "about", "apps", "collections", "customer-stories", "enterprise", "events",
    "explore", "features", "login", "marketplace", "new", "notifications",
    "orgs", "pricing", "search", "security", "settings", "site", "sponsors",
    "topics", "trending", "users",
}
GH_NAME = r"[A-Za-z0-9_.-]+"
GH_ISSUE = re.compile(rf"^/({GH_NAME})/({GH_NAME})/(?:issues|pull)/(\d+)(?:/.*)?$")
GH_BLOB = re.compile(rf"^/({GH_NAME})/({GH_NAME})/blob/(.+)$")
GH_REPO = re.compile(rf"^/({GH_NAME})/({GH_NAME})/?$")
GH_COMMENTS = 50


def github(host, path, query, get_json, get_text):
    if host != "github.com":
        return None
    for pattern in (GH_ISSUE, GH_BLOB, GH_REPO):
        match = pattern.match(path)
        if match:
            break
    else:
        return None
    owner, repo = match.group(1), match.group(2)
    if owner.lower() in GH_RESERVED:
        return None
    # `.`/`..` as a name or path segment would steer the API URL to another
    # path on the same host. Read those pages the normal way instead.
    segments = [owner, repo] + (match.group(3).split("/") if pattern is GH_BLOB else [])
    if any(seg in (".", "..") or "%2e" in seg.lower() for seg in segments):
        return None
    api = f"https://api.github.com/repos/{owner}/{repo}"

    if pattern is GH_ISSUE:
        def read():
            issue = get_json(f"{api}/issues/{match.group(3)}")
            kind = "pull request" if "pull_request" in issue else "issue"
            out = [f"# {issue['title']} ({owner}/{repo}#{issue['number']})", "",
                   f"{kind}, {issue['state']} · opened {issue['created_at'][:10]} by "
                   f"{issue['user']['login']} · {issue['comments']} comments", "",
                   issue.get("body") or "_No description._"]
            if issue["comments"]:
                comments = get_json(f"{api}/issues/{match.group(3)}/comments?per_page={GH_COMMENTS}")
                for c in comments:
                    out += ["", f"## {c['user']['login']}, {c['created_at'][:10]}", "", c.get("body") or ""]
                if issue["comments"] > len(comments):
                    out += ["", f"_First {len(comments)} of {issue['comments']} comments shown._"]
            if kind == "pull request":
                out += ["", "_Review comments on the diff are not included._"]
            return issue["title"], "\n".join(out).replace("\r\n", "\n"), issue["html_url"]
        return read

    if pattern is GH_BLOB:
        def read():
            raw = f"https://raw.githubusercontent.com/{owner}/{repo}/{match.group(3)}"
            return match.group(3).rsplit("/", 1)[-1], get_text(raw), raw
        return read

    def read():
        meta = get_json(api)
        readme = get_text(f"{api}/readme", headers={"Accept": "application/vnd.github.raw"})
        head = [f"# {meta['full_name']}", ""]
        if meta.get("description"):
            head += [meta["description"], ""]
        head += [f"{meta['stargazers_count']} stars · default branch {meta['default_branch']}"
                 f"{' · archived' if meta.get('archived') else ''}", "", "---", ""]
        return meta["full_name"], "\n".join(head) + readme, meta["html_url"]
    return read


# --- GitLab ----------------------------------------------------------------

# gitlab.com only. Other GitLab hosts are not trusted to be public and
# unauthenticated, and the host is never taken from the request.
GL_API = "https://gitlab.com/api/v4"
GL_GRAPHQL = "https://gitlab.com/api/graphql"
# First path segments that are GitLab's own pages, not a namespace.
GL_RESERVED = {
    "-", "admin", "api", "assets", "dashboard", "explore", "groups", "help",
    "import", "jwt", "oauth", "profile", "projects", "public", "search",
    "snippets", "uploads", "users",
}
GL_NAME = re.compile(r"[A-Za-z0-9_.-]+")
GL_ISSUE = re.compile(r"^(issues|merge_requests)/(\d+)(?:/.*)?$")
GL_FILE = re.compile(r"^(?:blob|raw)/(.+)$")
GL_TREE = re.compile(r"^tree/([^/]+)/?$")
GL_COMMENTS = 50
# Words that, after the project name, mean a legacy URL without the /-/
# (/grp/proj/issues/1): the project path would be wrong, so do not match.
GL_ROUTES = {
    "issues", "merge_requests", "blob", "raw", "tree", "wikis", "wiki", "pipelines", "commits",
    "commit", "tags", "branches", "releases", "jobs", "snippets", "settings", "compare",
    "graphs", "network", "forks", "activity", "boards", "milestones", "labels", "packages",
    "environments", "badges", "blame", "find_file", "archive", "uploads", "service_desk",
}
# A ref may contain slashes (release/1.0), so /-/blob/<ref>/<path> is
# ambiguous. Try the first few splits, shortest ref first; the API answers
# 404 for a ref that does not exist.
GL_REF_TRIES = 4
GL_LANGS = {
    "py": "python", "js": "javascript", "mjs": "javascript", "ts": "typescript", "tsx": "tsx",
    "jsx": "jsx", "rb": "ruby", "go": "go", "rs": "rust", "java": "java", "kt": "kotlin",
    "c": "c", "h": "c", "cc": "cpp", "cpp": "cpp", "hpp": "cpp", "cs": "csharp", "sh": "bash",
    "bash": "bash", "yml": "yaml", "yaml": "yaml", "json": "json", "toml": "toml", "sql": "sql",
    "html": "html", "css": "css", "php": "php", "swift": "swift", "lua": "lua", "tf": "hcl",
    "xml": "xml", "ini": "ini", "dockerfile": "dockerfile",
}
GL_PROSE = {"md", "markdown", "txt", "rst", "adoc"}


def _gl_file_text(name, text):
    """Prose as it is, anything else in a code fence that its content cannot close."""
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else name.lower()
    if ext in GL_PROSE:
        return text
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{GL_LANGS.get(ext, '')}\n{text.rstrip(chr(10))}\n{fence}"


def gitlab(host, path, query, get_json, get_text):
    if host != "gitlab.com":
        return None
    project_path, sep, rest = path.partition("/-/")
    if not sep:
        rest = ""
        project_path = path.rstrip("/")
    project_path = project_path.strip("/").removesuffix(".git")
    names = project_path.split("/")
    # `.`/`..` or an encoded dot would steer the API URL elsewhere on the host.
    if (len(names) < 2 or names[0] in GL_RESERVED or (not sep and any(n in GL_ROUTES for n in names[2:]))
            or not all(GL_NAME.fullmatch(n) and n not in (".", "..") for n in names)):
        return None
    if sep and not rest:
        return None
    api = f"{GL_API}/projects/{quote(project_path, safe='')}"
    # The path arrives %-encoded; decode each segment once (it is encoded
    # again below), and check the decoded value: an encoded `.`, `..` or
    # slash must not steer the API URL.
    path_tail = [unquote(seg) for seg in rest.split("/")]
    if any(seg in (".", "..") or "/" in seg or "\\" in seg or any(ord(c) < 32 for c in seg)
           for seg in path_tail):
        return None

    issue = GL_ISSUE.match(rest)
    if issue:
        kind, number = issue.group(1), issue.group(2)

        def read():
            item = get_json(f"{api}/{kind}/{number}")
            mr = kind == "merge_requests"
            what = "merge request" if mr else "issue"
            ref = "!" if mr else "#"
            state = item["state"]
            if mr and item.get("draft"):
                state += ", draft"
            meta = [f"{what}, {state}", f"opened {item['created_at'][:10]} by {item['author']['username']}"]
            if mr:
                meta.append(f"{item['source_branch']} into {item['target_branch']}")
                if item.get("merged_at"):
                    meta.append(f"merged {item['merged_at'][:10]}")
            if item.get("labels"):
                meta.append("labels: " + ", ".join(item["labels"]))
            count = item.get("user_notes_count", 0)
            meta.append(f"{count} comments")
            out = [f"# {item['title']} ({project_path}{ref}{item['iid']})", "", " · ".join(meta), "",
                   item.get("description") or "_No description._"]
            if count:
                # REST notes need a login on gitlab.com; the GraphQL API
                # answers a plain GET for them. Without them the issue
                # itself is still worth returning.
                node = "mergeRequest" if mr else "issue"
                query = ('{project(fullPath:"' + project_path + '"){' + node + '(iid:"' + str(item["iid"]) + '")'
                         '{notes(first:100,filter:ONLY_COMMENTS){nodes{system body createdAt '
                         'position{filePath} author{username}}}}}}')
                try:
                    nodes = get_json(f"{GL_GRAPHQL}?query={quote(query, safe='')}")["data"]["project"][node]["notes"]["nodes"]
                except Exception:  # noqa: BLE001
                    nodes = None
                if nodes is None:
                    out += ["", "_Comments could not be read._"]
                else:
                    # Comments only, and not those on a line of the diff (position).
                    comments = [n for n in nodes if not n.get("system") and not n.get("position")]
                    notes = comments[:GL_COMMENTS]
                    for n in notes:
                        out += ["", f"## {(n.get('author') or {}).get('username', 'unknown')}, {n['createdAt'][:10]}",
                                "", n.get("body") or ""]
                    if len(comments) > len(notes) or len(nodes) >= 100:
                        out += ["", f"_First {len(notes)} comments shown._"]
            if mr:
                out += ["", "_The diff and review comments on it are not included._"]
            return item["title"], "\n".join(out).replace("\r\n", "\n"), item["web_url"]
        return read

    blob = GL_FILE.match(rest)
    if blob:
        segments = path_tail[1:]
        if len(segments) < 2:
            return None

        def read():
            last = None
            for i in range(1, min(len(segments), GL_REF_TRIES + 1)):
                ref, file_path = "/".join(segments[:i]), "/".join(segments[i:])
                try:
                    raw = get_text(f"{api}/repository/files/{quote(file_path, safe='')}/raw?ref={quote(ref, safe='')}")
                except Exception as exc:  # noqa: BLE001
                    last = exc
                    # Only a 404 means a wrong split of ref and path; any other
                    # answer (401, 403, 429, 5xx) stops here.
                    if getattr(exc, "extra", {}).get("status") != 404:
                        raise
                    continue
                if "\x00" in raw or raw.count("\ufffd") > max(8, len(raw) // 100):
                    raise ValueError("not a text file")
                name = segments[-1]
                return name, _gl_file_text(name, raw), f"https://gitlab.com/{project_path}/-/blob/{quote(ref, safe='/')}/{quote(file_path, safe='/')}"
            raise last or LookupError("no such file")
        return read

    tree = GL_TREE.match(rest) if rest else None
    if rest and not tree:
        return None

    def read():
        meta = get_json(api)
        ref = path_tail[1] if tree else meta.get("default_branch")
        head = [f"# {meta['path_with_namespace']}", ""]
        if meta.get("description"):
            head += [meta["description"], ""]
        stats = [f"{meta.get('star_count', 0)} stars", f"default branch {meta.get('default_branch')}"]
        if tree:
            stats.append(f"showing {ref}")
        if meta.get("archived"):
            stats.append("archived")
        head += [" · ".join(stats), "", "---", ""]
        readme = ""
        # readme_url is the web URL of the README on the default branch.
        url = meta.get("readme_url") or ""
        marker = f"/-/blob/{meta.get('default_branch')}/"
        if ref and marker in url:
            name = unquote(url.split(marker, 1)[1])
            try:
                readme = get_text(f"{api}/repository/files/{quote(name, safe='')}/raw?ref={quote(ref, safe='')}")
            except Exception:  # noqa: BLE001 - e.g. no such README on this branch
                head += [f"_No README at {ref}._"]
        else:
            head += ["_No README._"]
        return meta["path_with_namespace"], "\n".join(head) + readme, meta["web_url"]
    return read


# --- Hacker News -----------------------------------------------------------

HN_TAG = re.compile(r"<[^>]+>")
HN_LINK = re.compile(r'<a href="([^"]+)"[^>]*>.*?</a>', re.S)


def _hn_text(fragment):
    """HN's comment HTML (<p>, <a>, <i>, <pre><code>) as plain markdown-ish text."""
    text = fragment.replace("<p>", "\n\n")
    text = HN_LINK.sub(lambda m: html.unescape(m.group(1)), text)
    text = text.replace("<i>", "_").replace("</i>", "_")
    text = text.replace("<pre><code>", "\n```\n").replace("</code></pre>", "\n```\n")
    return html.unescape(HN_TAG.sub("", text)).strip()


def hackernews(host, path, query, get_json, get_text):
    if host != "news.ycombinator.com" or path != "/item":
        return None
    item_id = (parse_qs(query).get("id") or [""])[0]
    if not item_id.isdigit():
        return None

    def read():
        item = get_json(f"https://hn.algolia.com/api/v1/items/{item_id}")
        title = item.get("title") or f"Comment by {item.get('author')}"
        out = [f"# {title}", ""]
        meta = [f"{item['points']} points" if item.get("points") is not None else None,
                f"by {item.get('author')}", (item.get("created_at") or "")[:10]]
        out.append(" · ".join(m for m in meta if m))
        if item.get("url"):
            out += ["", f"Link: {item['url']}"]
        if item.get("text"):
            out += ["", _hn_text(item["text"])]
        out += ["", "## Comments"]

        # Depth-first, nesting shown as blockquote levels. Deleted and
        # dead comments carry no text and no author.
        stack = [(child, 1) for child in reversed(item.get("children") or [])]
        while stack:
            node, depth = stack.pop()
            if node.get("text") and node.get("author"):
                quote_prefix = ">" * depth + " "
                body = _hn_text(node["text"]).replace("\n", "\n" + quote_prefix)
                out += ["", f"{quote_prefix}**{node['author']}**: {body}"]
            stack.extend((child, depth + 1) for child in reversed(node.get("children") or []))
        return title, "\n".join(out), f"https://news.ycombinator.com/item?id={item_id}"
    return read


ADAPTERS = (stackexchange, github, gitlab, hackernews)


def find(host, path, query, get_json, get_text):
    """A zero-argument reader for this URL's site API, or None."""
    host = host.lower().removeprefix("www.")
    for adapter in ADAPTERS:
        reader = adapter(host, path, query, get_json, get_text)
        if reader:
            return reader
    return None
