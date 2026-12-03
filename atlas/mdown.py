"""Markdown for the report editor: HTML preview and PDF export."""

import html
import io
import os
import re
import time

try:
    from markdown_it import MarkdownIt
    from markdown_it.token import Token
    HAVE_MD = True
except ImportError:
    MarkdownIt = Token = None
    HAVE_MD = False

try:
    import linkify_it
    HAVE_LINKIFY = True
except ImportError:
    HAVE_LINKIFY = False

try:
    from pygments import highlight as _pyg_highlight
    from pygments.formatters import HtmlFormatter
    from pygments.lexers import get_lexer_by_name, guess_lexer
    from pygments.util import ClassNotFound
    HAVE_PYGMENTS = True
except ImportError:
    HAVE_PYGMENTS = False

try:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (BaseDocTemplate, Frame, HRFlowable, Image,
                                    KeepTogether, ListFlowable, ListItem,
                                    NextPageTemplate, PageBreak, PageTemplate,
                                    Paragraph, Preformatted, Spacer, Table,
                                    TableStyle)
    HAVE_PDF = True
except ImportError:
    HAVE_PDF = False

try:
    from PIL import Image as PILImage
    HAVE_PIL = True
except ImportError:
    HAVE_PIL = False


APT_HINT = {
    "md": "sudo apt install python3-markdown-it",
    "pdf": "sudo apt install python3-reportlab",
}

# Monospace fonts that carry box-drawing glyphs (tree output, tool banners).
# The built-in Courier has none, so those characters printed as black squares.
_MONO_CANDIDATES = (
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
    "/usr/share/fonts/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/dejavu-sans-mono-fonts/DejaVuSansMono.ttf",
    "/usr/local/share/fonts/DejaVuSansMono.ttf",
    "/System/Library/Fonts/Menlo.ttc",
    os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts", "consola.ttf"),
)
_MONO = {"name": None}


def _mono_font():
    """The code font for the PDF: an installed TTF when there is one, else Courier."""
    if _MONO["name"] is None:
        name = "Courier"
        try:
            from reportlab.pdfbase import pdfmetrics
            from reportlab.pdfbase.ttfonts import TTFont
            for path in _MONO_CANDIDATES:
                if os.path.isfile(path):
                    try:
                        pdfmetrics.registerFont(TTFont("AtlasMono", path, subfontIndex=0))
                        name = "AtlasMono"
                        break
                    except Exception:
                        continue
        except ImportError:
            pass
        _MONO["name"] = name
    return _MONO["name"]


def deps():
    """Dependency status, so the UI can warn precisely."""
    return {
        "markdown": HAVE_MD, "pygments": HAVE_PYGMENTS,
        "pdf": HAVE_PDF, "pil": HAVE_PIL, "linkify": HAVE_LINKIFY,
        "hint_md": APT_HINT["md"], "hint_pdf": APT_HINT["pdf"],
    }


# --------------------------------------------------------------------------
# Obsidian-flavoured Markdown
#
#   [[Note]] [[Note#Heading]] [[Note|alias]] [[#Heading]]   links to notes,
#                                    or to board nodes when no note matches
#   ![[Note]] ![[Note#Heading]]      the note (or one of its sections) embedded
#   ![[capture-name]]                a vault capture, by name
#   > [!warning] Title               callouts
#   - [ ] task / - [x] done          task lists
#   #tag  ==highlight==  ---front matter---
#
# Everything is done with markdown-it rules on tokens, never on the raw text,
# so the same syntax inside code (bash's [[ -f x ]], #include) stays code.
# --------------------------------------------------------------------------

WIKILINK = re.compile(r"(!?)\[\[([^\[\]\n|#]*)(?:#([^\[\]\n|]*))?(?:\|([^\[\]\n]*))?\]\]")
_FENCE_RX = re.compile(r"^\s{0,3}(```|~~~)")
_TAG_RX = re.compile(r"(^|[\s(\[,;])#([A-Za-z][\w/-]{0,63})")
_HL_RX = re.compile(r"==(?=\S)(.+?)(?<=\S)==")
_CALLOUT_RX = re.compile(r"^\[!([A-Za-z][\w-]*)\]([+-]?)[ \t]*(.*)$")
_TASK_RX = re.compile(r"^\[([ xX])\][ \t]+")
_HEADING_RX = re.compile(r"^(#{1,6})[ \t]+(.+?)[ \t#]*$")

CALLOUT_KINDS = {
    "note": "note", "info": "info", "todo": "info",
    "tip": "tip", "hint": "tip", "important": "important",
    "success": "success", "check": "success", "done": "success",
    "question": "question", "help": "question", "faq": "question",
    "warning": "warning", "caution": "warning", "attention": "warning",
    "danger": "danger", "error": "danger", "failure": "danger", "fail": "danger",
    "missing": "danger", "bug": "danger",
    "example": "example", "quote": "quote", "cite": "quote",
    "abstract": "abstract", "summary": "abstract", "tldr": "abstract",
}


def slugify(text):
    """Heading anchor; the UI computes the same one for its outline."""
    s = re.sub(r"[^\w]+", "-", (text or "").strip().lower(), flags=re.UNICODE).strip("-")
    return s or "section"


def split_frontmatter(text):
    """(properties, body) for a note that starts with a --- YAML-ish block.

    Only the simple shapes notes use are understood: `key: value`,
    `key: [a, b]` and `key:` followed by `- item` lines."""
    text = text or ""
    if not text.startswith("---"):
        return [], text
    lines = text.split("\n")
    if lines[0].strip() != "---":
        return [], text
    for end in range(1, min(len(lines), 80)):
        if lines[end].strip() in ("---", "..."):
            break
    else:
        return [], text
    props, key = [], None
    for ln in lines[1:end]:
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        item = re.match(r"^\s+-\s+(.*)$", ln)
        if item and key is not None:
            props[-1][1].append(item.group(1).strip().strip("'\""))
            continue
        kv = re.match(r"^([A-Za-z0-9_ -]+):\s*(.*)$", ln)
        if not kv:
            continue
        key, val = kv.group(1).strip(), kv.group(2).strip()
        if val.startswith("[") and val.endswith("]"):
            props.append([key, [v.strip().strip("'\"") for v in val[1:-1].split(",") if v.strip()]])
        elif val:
            props.append([key, val.strip("'\"")])
        else:
            props.append([key, []])
    return props, "\n".join(lines[end + 1:])


def _strip_code(text):
    """The text with fenced code blocks and inline code removed."""
    out, fence = [], None
    for ln in (text or "").split("\n"):
        m = _FENCE_RX.match(ln)
        if m:
            if fence is None:
                fence = m.group(1)
            elif m.group(1) == fence:
                fence = None
            continue
        if fence is None:
            out.append(re.sub(r"`[^`\n]*`", "", ln))
    return "\n".join(out)


def doc_meta(text):
    """Links, tags and headings of a note, for the vault index."""
    props, body = split_frontmatter(text)
    plain = _strip_code(body)
    links, seen = [], set()
    for m in WIKILINK.finditer(plain):
        target = m.group(2).strip()
        if target and target.lower() not in seen:
            seen.add(target.lower())
            links.append(target)
    # Tags are matched outside links: [[#Heading]] and (url#fragment) are not tags.
    prose = re.sub(r"\]\([^)\n]*\)", "]", WIKILINK.sub(" ", plain))
    found = [m.group(2) for m in _TAG_RX.finditer(prose)]
    for key, val in props:
        if key.lower() in ("tags", "tag"):
            found += [t.strip().lstrip("#") for t in (val if isinstance(val, list) else re.split(r"[,\s]+", val))]
    tags, seen = [], set()
    for t in found:
        if t and t.lower() not in seen:       # #Recon and #recon are one tag
            seen.add(t.lower())
            tags.append(t)
    return {"links": links, "tags": sorted(tags, key=str.lower)}


def wikilink_names(text):
    """The targets referenced with [[...]] in the document."""
    return doc_meta(text)["links"]


def section_of(body, anchor):
    """The part of a note under the heading `anchor`, down to the next heading
    of the same or a higher level."""
    want = slugify(anchor)
    lines, out, level, fence = (body or "").split("\n"), [], None, None
    for ln in lines:
        m = _FENCE_RX.match(ln)
        if m:
            fence = None if fence == m.group(1) else (fence or m.group(1))
        h = None if fence else _HEADING_RX.match(ln)
        if level is None:
            if h and slugify(h.group(2)) == want:
                level = len(h.group(1))
                out.append(ln)
            continue
        if h and len(h.group(1)) <= level:
            break
        out.append(ln)
    return "\n".join(out)


def make_context(docs=(), nodes=(), captures=(), load=None, current=None):
    """What wikilinks and embeds resolve against, for one project."""
    caps = {}
    for c in captures or ():
        for key in (c.get("name"), c.get("orig_name"), c.get("filename")):
            if key:
                k = key.strip().lower()
                caps.setdefault(k, c)
                caps.setdefault(os.path.splitext(k)[0], c)
    return {
        "docs": {(d.get("title") or "").strip().lower(): d for d in (docs or ()) if d.get("title")},
        "nodes": {(n.get("name") or "").strip().lower(): n for n in (nodes or ()) if n.get("name")},
        "caps": caps,
        "load": load or (lambda _id: ""),
        "current": current,
    }


def resolve(ctx, target):
    """('doc'|'node'|'missing', object) for a link target."""
    t = (target or "").strip().lower()
    if ctx and t:
        if t in ctx["docs"]:
            return "doc", ctx["docs"][t]
        if t in ctx["nodes"]:
            return "node", ctx["nodes"][t]
    return "missing", None


def _wikilink_rule(state, silent):
    src, pos = state.src, state.pos
    embed = src.startswith("![[", pos)
    if not embed and not src.startswith("[[", pos):
        return False
    start = pos + (3 if embed else 2)
    end = src.find("]]", start)
    if end < 0:
        return False
    inner = src[start:end]
    if not inner or "\n" in inner or "[" in inner or "]" in inner:
        return False
    m = re.match(r"^([^#|]*)(?:#([^|]*))?(?:\|(.*))?$", inner)
    target, anchor, label = (m.group(1) or "").strip(), (m.group(2) or "").strip(), (m.group(3) or "").strip()
    if not target and not anchor:
        return False
    if not silent:
        tok = state.push("wikiembed" if embed else "wikilink", "", 0)
        tok.meta = {"target": target, "anchor": anchor, "label": label}
        tok.content = label or (target + (" › " + anchor if anchor else "") if target else anchor)
    state.pos = end + 2
    return True


def _callouts_core(state):
    """> [!type] Title  turns its blockquote into a callout (before inline parsing)."""
    toks, stack, i = state.tokens, [], 0
    while i < len(toks):
        t = toks[i]
        if t.type == "blockquote_open":
            stack.append(t)
            if i + 2 < len(toks) and toks[i + 1].type == "paragraph_open" and toks[i + 2].type == "inline":
                first, _, rest = toks[i + 2].content.partition("\n")
                m = _CALLOUT_RX.match(first.strip())
                if m:
                    raw = m.group(1).lower()
                    t.meta = {"callout": CALLOUT_KINDS.get(raw, "note"), "raw": raw,
                              "title": m.group(3).strip() or raw.capitalize()}
                    if rest.strip():
                        toks[i + 2].content = rest
                    else:
                        del toks[i + 1:i + 4]
        elif t.type == "blockquote_close":
            op = stack.pop() if stack else None
            if op is not None and (op.meta or {}).get("callout"):
                t.meta = {"callout_end": True}
        i += 1


def _tasks_core(state):
    """- [ ] / - [x] list items get a checkbox token (numbered in the top-level note)."""
    env = state.env if isinstance(state.env, dict) else {}
    top = env.get("depth", 0) == 0
    toks = state.tokens
    for i in range(2, len(toks)):
        t = toks[i]
        if t.type != "inline" or toks[i - 1].type != "paragraph_open" or toks[i - 2].type != "list_item_open":
            continue
        ch = t.children or []
        if not ch or ch[0].type != "text":
            continue
        m = _TASK_RX.match(ch[0].content)
        if not m:
            continue
        ch[0].content = ch[0].content[m.end():]
        cb = Token("task_checkbox", "", 0)
        cb.meta = {"checked": m.group(1) != " ", "index": env.get("tasks", 0) if top else None}
        if top:
            env["tasks"] = env.get("tasks", 0) + 1
        ch.insert(0, cb)
        toks[i - 2].attrSet("class", "task-item")
        toks[i - 2].meta = dict(toks[i - 2].meta or {}, task=True, checked=cb.meta["checked"])


def _embeds_core(state):
    """![[capture]] becomes an image; a paragraph holding only ![[Note]] is
    replaced by that note's own tokens (recursively, with a loop guard)."""
    env = state.env if isinstance(state.env, dict) else {}
    ctx = env.get("atlas")
    if not ctx:
        return
    toks, out, i = state.tokens, [], 0
    while i < len(toks):
        t = toks[i]
        if t.type == "inline" and t.children:
            for c in t.children:
                if c.type == "wikiembed":
                    cap = ctx["caps"].get(c.meta["target"].strip().lower())
                    if cap:
                        c.type, c.tag = "image", "img"
                        c.attrs = {"src": "/api/captures/%d/file" % cap["id"], "alt": c.meta["label"] or cap.get("name") or ""}
                        if c.meta["label"]:
                            c.attrs["title"] = c.meta["label"]
                        c.content = c.meta["label"] or cap.get("caption") or cap.get("name") or ""
                        c.children = []
        if (t.type == "paragraph_open" and i + 2 < len(toks) and toks[i + 1].type == "inline"
                and toks[i + 2].type == "paragraph_close"):
            kids = [c for c in (toks[i + 1].children or [])
                    if not (c.type == "text" and not c.content.strip()) and c.type != "softbreak"]
            if len(kids) == 1 and kids[0].type == "wikiembed":
                kind, d = resolve(ctx, kids[0].meta["target"])
                if kind == "doc":
                    out.extend(_embed_tokens(state, ctx, env, d, kids[0].meta["anchor"]))
                    i += 3
                    continue
        out.append(t)
        i += 1
    state.tokens[:] = out


def _embed_tokens(state, ctx, env, d, anchor):
    stack = list(env.get("stack") or [])
    op = Token("embed_open", "div", 1)
    op.meta = {"doc": {"id": d["id"], "title": d["title"]}, "anchor": anchor}
    cl = Token("embed_close", "div", -1)
    if d["id"] in stack or (not stack and ctx.get("current") == d["id"]) or env.get("depth", 0) >= 4:
        op.meta["error"] = "not embedded: it would include itself"
        return [op, cl]
    _, body = split_frontmatter(ctx["load"](d["id"]) or "")
    if anchor:
        body = section_of(body, anchor)
    child = {"atlas": ctx, "depth": env.get("depth", 0) + 1,
             "stack": stack + [ctx.get("current"), d["id"]], "slugs": {}}
    return [op] + state.md.parse(body, child) + [cl]


def _md():
    md = MarkdownIt("js-default", {"breaks": False, "linkify": HAVE_LINKIFY})
    md.inline.ruler.before("link", "wikilink", _wikilink_rule)
    md.core.ruler.after("block", "atlas_callouts", _callouts_core)
    md.core.ruler.after("text_join", "atlas_tasks", _tasks_core)
    md.core.ruler.after("atlas_tasks", "atlas_embeds", _embeds_core)
    return md


def parse(text, ctx=None):
    """markdown-it tokens. Raises RuntimeError if the library is missing."""
    if not HAVE_MD:
        raise RuntimeError(
            "markdown-it-py is required to process the document (%s)" % APT_HINT["md"])
    _, body = split_frontmatter(text or "")
    env = {"atlas": ctx, "depth": 0, "stack": [], "slugs": {}, "tasks": 0}
    return _md().parse(body, env)


def pygments_css(style="monokai"):
    if not HAVE_PYGMENTS:
        return ""
    return HtmlFormatter(style=style).get_style_defs(".hl")


_CALLOUT_ICON = {"note": "i-note", "info": "i-help", "tip": "i-star", "important": "i-flag",
                 "success": "i-check", "question": "i-help", "warning": "i-flag", "danger": "i-x",
                 "example": "i-list2", "quote": "i-note", "abstract": "i-list2"}


def _icon(name):
    return '<svg class="ic"><use href="#%s"/></svg>' % name


def _props_html(props):
    if not props:
        return ""
    rows = []
    for key, val in props:
        if isinstance(val, list):
            cell = " ".join('<span class="prop-chip">%s</span>' % html.escape(v) for v in val) or "&mdash;"
        else:
            cell = html.escape(val)
        rows.append('<div class="prop"><span class="prop-k">%s</span><span class="prop-v">%s</span></div>'
                    % (html.escape(key), cell))
    return '<div class="props">%s</div>' % "".join(rows)


def to_html(text, ctx=None):
    """Preview HTML. Without markdown-it it returns the raw text."""
    if not HAVE_MD:
        return ('<div class="mdwarn">Install markdown-it-py for the formatted '
                'preview: <code>%s</code></div><pre class="mdraw">%s</pre>'
                % (APT_HINT["md"], html.escape(text or "")))
    md = _md()

    def link_open(self, tokens, idx, options, env):
        tok = tokens[idx]
        href = tok.attrGet("href") or ""
        if href.startswith(("http://", "https://")):
            tok.attrSet("target", "_blank")
            tok.attrSet("rel", "noopener noreferrer")
        return self.renderToken(tokens, idx, options, env)

    def wikilink(self, tokens, idx, options, env):
        tok = tokens[idx]
        meta, text_ = tok.meta, html.escape(tok.content)
        if not meta["target"]:
            return '<a class="wikilink wl-anchor" href="#" data-anchor="%s">%s</a>' % (
                html.escape(slugify(meta["anchor"]), quote=True), text_)
        kind, obj = resolve((env or {}).get("atlas"), meta["target"])
        anchor = (' data-anchor="%s"' % html.escape(slugify(meta["anchor"]), quote=True)) if meta["anchor"] else ""
        if kind == "doc":
            return '<a class="wikilink wl-note" href="#" data-doc-id="%d"%s>%s</a>' % (obj["id"], anchor, text_)
        if kind == "node":
            return '<a class="wikilink wl-node" href="#" data-node-id="%d">%s</a>' % (obj["id"], text_)
        return ('<a class="wikilink wl-missing" href="#" data-new="%s" title="No such note yet: click to create it">%s</a>'
                % (html.escape(meta["target"], quote=True), text_))

    def wikiembed(self, tokens, idx, options, env):
        # An embed that is not alone in its paragraph, or that resolved to nothing.
        kind, obj = resolve((env or {}).get("atlas"), tokens[idx].meta["target"])
        if kind in ("doc", "node"):
            return wikilink(self, tokens, idx, options, env)
        return '<span class="embed-missing" title="nothing to embed with that name">%s %s</span>' % (
            _icon("i-image"), html.escape(tokens[idx].content))

    def task_checkbox(self, tokens, idx, options, env):
        meta = tokens[idx].meta
        attrs = ' checked' if meta["checked"] else ''
        attrs += (' data-task="%d"' % meta["index"]) if meta["index"] is not None else ' disabled'
        return '<input type="checkbox" class="task-cb"%s>' % attrs

    def embed_open(self, tokens, idx, options, env):
        meta = tokens[idx].meta
        d = meta["doc"]
        head = '<a class="wikilink wl-note" href="#" data-doc-id="%d">%s%s</a>' % (
            d["id"], html.escape(d["title"]), (" › " + html.escape(meta["anchor"])) if meta["anchor"] else "")
        err = ('<div class="embed-err">%s</div>' % html.escape(meta["error"])) if meta.get("error") else ""
        return '<div class="embed"><div class="embed-h">%s%s</div><div class="embed-b">%s' % (_icon("i-note"), head, err)

    def embed_close(self, tokens, idx, options, env):
        return "</div></div>"

    def blockquote_open(self, tokens, idx, options, env):
        meta = tokens[idx].meta or {}
        if meta.get("callout"):
            kind = meta["callout"]
            return ('<div class="callout callout-%s" data-callout="%s"><div class="callout-title">%s<span>%s</span></div>'
                    '<div class="callout-body">' % (kind, html.escape(meta["raw"], quote=True),
                                                     _icon(_CALLOUT_ICON.get(kind, "i-note")), html.escape(meta["title"])))
        return self.renderToken(tokens, idx, options, env)

    def blockquote_close(self, tokens, idx, options, env):
        if (tokens[idx].meta or {}).get("callout_end"):
            return "</div></div>"
        return self.renderToken(tokens, idx, options, env)

    def heading_open(self, tokens, idx, options, env):
        tok = tokens[idx]
        if (env or {}).get("depth", 0) == 0 and idx + 1 < len(tokens):
            slugs = env.setdefault("slugs", {})
            base = slugify(tokens[idx + 1].content)
            n = slugs.get(base, 0)
            slugs[base] = n + 1
            tok.attrSet("id", "h-" + (base if not n else "%s-%d" % (base, n)))
        return self.renderToken(tokens, idx, options, env)

    def text_rule(self, tokens, idx, options, env):
        s = html.escape(tokens[idx].content, quote=False).replace('"', "&quot;")
        s = _HL_RX.sub(r"<mark>\1</mark>", s)
        return _TAG_RX.sub(lambda m: '%s<a class="tag" href="#" data-tag="%s">#%s</a>' % (
            m.group(1), m.group(2), m.group(2)), s)

    def fence(self, tokens, idx, options, env):
        tok = tokens[idx]
        info = (tok.info or "").strip().split()
        lang = info[0] if info else ""
        code = tok.content
        attr = ' data-lang="%s"' % html.escape(lang, quote=True) if lang else ""
        label = ('<span class="cb-lang">%s</span>' % html.escape(lang)) if lang else ""
        if HAVE_PYGMENTS:
            try:
                lexer = get_lexer_by_name(lang) if lang else guess_lexer(code)
            except (ClassNotFound, ValueError):
                lexer = None
            if lexer is not None:
                out = _pyg_highlight(code, lexer, HtmlFormatter(cssclass="hl"))
                return '<div class="codewrap"%s>%s%s</div>' % (attr, label, out)
        return ('<div class="codewrap"%s>%s<pre class="hl"><code>%s</code></pre></div>'
                % (attr, label, html.escape(code)))

    def image(self, tokens, idx, options, env):
        tok = tokens[idx]
        src = tok.attrGet("src") or ""
        alt = tok.content or ""
        title = tok.attrGet("title") or ""
        cap = title or alt
        return ('<figure class="mdfig"><img src="%s" alt="%s" loading="lazy">'
                '%s</figure>' % (html.escape(src, quote=True), html.escape(alt),
                                 ('<figcaption>%s</figcaption>' % html.escape(cap)) if cap else ""))

    for name, fn in (("link_open", link_open), ("wikilink", wikilink), ("wikiembed", wikiembed),
                     ("task_checkbox", task_checkbox), ("embed_open", embed_open),
                     ("embed_close", embed_close), ("blockquote_open", blockquote_open),
                     ("blockquote_close", blockquote_close), ("heading_open", heading_open),
                     ("text", text_rule), ("fence", fence), ("image", image)):
        md.add_render_rule(name, fn)
    props, body = split_frontmatter(text or "")
    env = {"atlas": ctx, "depth": 0, "stack": [], "slugs": {}, "tasks": 0}
    return _props_html(props) + md.render(body, env)


_INLINE_TAGS = {
    "strong_open": "<b>", "strong_close": "</b>",
    "em_open": "<i>", "em_close": "</i>",
    "s_open": "<strike>", "s_close": "</strike>",
}


# Callout colours in the PDF (bar, background).
_PDF_CALLOUT = {"note": ("#3b82f6", "#f3f7ff"), "info": ("#3b82f6", "#f3f7ff"), "tip": ("#0d9488", "#effcfa"),
                "important": ("#7c3aed", "#f6f2ff"), "success": ("#16a34a", "#f0fbf4"),
                "question": ("#d97706", "#fff8ec"), "warning": ("#d97706", "#fff8ec"),
                "danger": ("#dc2626", "#fff2f2"), "example": ("#7c3aed", "#f6f2ff"),
                "quote": ("#64748b", "#f6f7f9"), "abstract": ("#0891b2", "#effaff")}


def _text_pdf(content):
    """Escaped text with ==highlights== and #tags marked up for ReportLab."""
    s = html.escape(content)
    s = _HL_RX.sub(r'<span backColor="#fff1a8">\1</span>', s)
    return _TAG_RX.sub(lambda m: '%s<font color="#b3123b">#%s</font>' % (m.group(1), m.group(2)), s)


def _checkbox_pdf(checked):
    if _mono_font() != "Courier":
        return '<font face="%s">%s</font> ' % (_mono_font(), "\u2611" if checked else "\u2610")
    return "[x] " if checked else "[ ] "


def _inline_pdf(tok):
    """Inline tokens -> the mini-HTML that ReportLab's Paragraph understands."""
    out = []
    for t in (tok.children or []):
        if t.type == "text":
            out.append(_text_pdf(t.content))
        elif t.type in ("wikilink", "wikiembed"):
            out.append("<b>%s</b>" % html.escape(t.content))
        elif t.type == "task_checkbox":
            out.append(_checkbox_pdf(t.meta.get("checked")))
        elif t.type in _INLINE_TAGS:
            out.append(_INLINE_TAGS[t.type])
        elif t.type == "code_inline":
            out.append('<font face="%s" size="9">%s</font>' % (_mono_font(), html.escape(t.content)))
        elif t.type == "softbreak":
            out.append(" ")
        elif t.type == "hardbreak":
            out.append("<br/>")
        elif t.type == "link_open":
            href = t.attrGet("href") or ""
            out.append('<a href="%s" color="#b3123b">' % html.escape(href, quote=True))
        elif t.type == "link_close":
            out.append("</a>")
        elif t.type == "image":
            pass
        elif t.type == "html_inline":
            out.append(html.escape(t.content))
    s = "".join(out)
    if s.count("<a ") != s.count("</a>"):
        s = s.replace("</a>", "</b>", s.count("</a>") - s.count("<a "))
    return s


def _images_in(tok):
    """(src, caption) for any images inside an inline token."""
    out = []
    for t in (tok.children or []):
        if t.type == "image":
            cap = t.attrGet("title") or t.content or ""
            out.append((t.attrGet("src") or "", cap))
    return out


def _styles():
    ss = getSampleStyleSheet()
    base = dict(fontName="Helvetica", fontSize=10, leading=14.5, spaceAfter=7,
                textColor=colors.HexColor("#1a1d24"))
    st = {
        "body": ParagraphStyle("body", alignment=TA_JUSTIFY, **base),
        "h1": ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=19, leading=24,
                             spaceBefore=16, spaceAfter=10,
                             textColor=colors.HexColor("#b3123b")),
        "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=14.5, leading=19,
                             spaceBefore=14, spaceAfter=7,
                             textColor=colors.HexColor("#1a1d24")),
        "h3": ParagraphStyle("h3", fontName="Helvetica-Bold", fontSize=11.5, leading=16,
                             spaceBefore=11, spaceAfter=5,
                             textColor=colors.HexColor("#3a4150")),
        "h4": ParagraphStyle("h4", fontName="Helvetica-BoldOblique", fontSize=10.5,
                             leading=15, spaceBefore=9, spaceAfter=4,
                             textColor=colors.HexColor("#3a4150")),
        "quote": ParagraphStyle("quote", fontName="Helvetica-Oblique", fontSize=9.8,
                                leading=14, leftIndent=10, spaceAfter=8,
                                textColor=colors.HexColor("#4a5160"),
                                borderColor=colors.HexColor("#d8dce4"), borderWidth=0),
        "code": ParagraphStyle("code", fontName=_mono_font(), fontSize=8.4, leading=11.4,
                               textColor=colors.HexColor("#12151c")),
        "caption": ParagraphStyle("caption", fontName="Helvetica-Oblique", fontSize=8.5,
                                  leading=11, alignment=TA_CENTER, spaceBefore=3,
                                  spaceAfter=10, textColor=colors.HexColor("#6a7280")),
        "cover_t": ParagraphStyle("cover_t", fontName="Helvetica-Bold", fontSize=27,
                                  leading=33, alignment=TA_CENTER,
                                  textColor=colors.HexColor("#b3123b")),
        "cover_s": ParagraphStyle("cover_s", fontName="Helvetica", fontSize=13,
                                  leading=18, alignment=TA_CENTER,
                                  textColor=colors.HexColor("#3a4150")),
        "cover_m": ParagraphStyle("cover_m", fontName="Helvetica", fontSize=9.5,
                                  leading=14, alignment=TA_CENTER,
                                  textColor=colors.HexColor("#6a7280")),
        "cell": ParagraphStyle("cell", fontName="Helvetica", fontSize=8.6, leading=11.6),
        "cellh": ParagraphStyle("cellh", fontName="Helvetica-Bold", fontSize=8.6,
                                leading=11.6, textColor=colors.white),
        "tbl_ss": ss,
    }
    return st


def _resolve_image(src, captures_dir, capture_lookup):
    """From a document image URL to the real file on disk."""
    dirs = [captures_dir] if isinstance(captures_dir, str) else list(captures_dir or [])
    m = re.search(r"/api/captures/(\d+)/file", src or "")
    if m and capture_lookup:
        c = capture_lookup(int(m.group(1)))
        if c and c.get("filename"):
            for d in dirs:
                p = os.path.join(d, os.path.basename(c["filename"]))
                if os.path.isfile(p):
                    return p
    if src and not src.startswith(("http://", "https://", "data:")):
        for d in dirs:
            p = os.path.join(d, os.path.basename(src))
            if os.path.isfile(p):
                return p
    return None


def _fit_image(path, max_w, max_h):
    """Image scaled to fit the page width without distortion."""
    w = h = None
    if HAVE_PIL:
        try:
            with PILImage.open(path) as im:
                w, h = im.size
        except Exception:
            w = h = None
    if not w or not h:
        return Image(path, width=max_w, height=max_w * 0.6)
    ratio = min(max_w / float(w), max_h / float(h), 1.0)
    return Image(path, width=w * ratio, height=h * ratio)


def to_pdf(text, title="Report", project=None, nodes=None,
           captures_dir="", capture_lookup=None, ctx=None):
    """Return the PDF bytes. Raises RuntimeError if ReportLab is missing.

    `ctx` (make_context) resolves [[links]] and embeds ![[notes]] and
    ![[captures]]; without one, links to board nodes still work."""
    if not HAVE_PDF:
        raise RuntimeError(
            "ReportLab is required to export to PDF (%s)" % APT_HINT["pdf"])
    tokens = parse(text, ctx or make_context(nodes=nodes or ()))
    S = _styles()
    buf = io.BytesIO()

    page_w, page_h = A4
    margin = 20 * mm
    avail = page_w - 2 * margin
    proj_name = (project or {}).get("name") or "Audit"
    stamp = time.strftime("%Y-%m-%d")

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#9aa1ad"))
        canvas.drawString(margin, 12 * mm, "%s · %s" % (proj_name, title))
        canvas.drawRightString(page_w - margin, 12 * mm, "Page %d" % doc.page)
        canvas.drawCentredString(page_w / 2.0, 12 * mm, "CONFIDENTIAL")
        canvas.setStrokeColor(colors.HexColor("#e2e6ec"))
        canvas.line(margin, 15 * mm, page_w - margin, 15 * mm)
        canvas.restoreState()

    doc = BaseDocTemplate(buf, pagesize=A4, leftMargin=margin, rightMargin=margin,
                          topMargin=margin, bottomMargin=25 * mm,
                          title=title, author="ATLAS", subject=proj_name)
    frame = Frame(margin, 25 * mm, avail, page_h - margin - 25 * mm, id="main")
    doc.addPageTemplates([
        PageTemplate(id="cover", frames=[frame]),
        PageTemplate(id="body", frames=[frame], onPage=footer),
    ])

    story = []

    story.append(Spacer(1, 52 * mm))
    story.append(Paragraph(html.escape(title), S["cover_t"]))
    story.append(Spacer(1, 6 * mm))
    story.append(HRFlowable(width="38%", thickness=1.4, color=colors.HexColor("#b3123b"),
                            hAlign="CENTER"))
    story.append(Spacer(1, 6 * mm))
    story.append(Paragraph(html.escape(proj_name), S["cover_s"]))
    if (project or {}).get("scope"):
        story.append(Spacer(1, 3 * mm))
        story.append(Paragraph("Scope: %s" % html.escape(project["scope"]), S["cover_m"]))
    story.append(Spacer(1, 10 * mm))
    story.append(Paragraph("Generated on %s with ATLAS" % stamp, S["cover_m"]))
    story.append(Spacer(1, 4 * mm))
    story.append(Paragraph(
        "Confidential document. It contains sensitive information obtained during an "
        "authorised audit; distribution is restricted to the parties of the engagement.",
        S["cover_m"]))
    story.append(NextPageTemplate("body"))
    story.append(PageBreak())
    cover_len = len(story)

    i, n = 0, len(tokens)
    list_stack = []
    # One buffer per open list item, innermost last. A single shared buffer was
    # overwritten by a nested item, so a parent item's own text vanished.
    item_stack = []

    def emit(flow):
        """A flowable goes to the innermost open list item, or straight to the story."""
        if item_stack:
            item_stack[-1].append(flow)
        else:
            story.append(flow)

    while i < n:
        t = tokens[i]
        ty = t.type

        if ty == "heading_open":
            lvl = int(t.tag[1]) if len(t.tag) > 1 and t.tag[1].isdigit() else 2
            txt = _inline_pdf(tokens[i + 1]) if i + 1 < n else ""
            emit(Paragraph(txt, S.get("h%d" % min(lvl, 4), S["h4"])))
            if lvl == 1:
                emit(HRFlowable(width="100%", thickness=0.7,
                                color=colors.HexColor("#e6c8d2"), spaceAfter=8))
            i += 3
            continue

        if ty == "paragraph_open":
            inl = tokens[i + 1] if i + 1 < n else None
            if inl is not None:
                txt = _inline_pdf(inl).strip()
                if txt:
                    emit(Paragraph(txt, S["body"]))
                for src, cap in _images_in(inl):
                    path = _resolve_image(src, captures_dir, capture_lookup)
                    if path:
                        img = _fit_image(path, avail, page_h * 0.62)
                        block = [img]
                        if cap:
                            block.append(Paragraph(html.escape(cap), S["caption"]))
                        emit(KeepTogether(block))
                    else:
                        emit(Paragraph("<i>[image not found: %s]</i>"
                                       % html.escape(src), S["caption"]))
            i += 3
            continue

        if ty in ("bullet_list_open", "ordered_list_open"):
            start = None
            if ty == "ordered_list_open":
                try:
                    start = int(t.attrGet("start") or 1)
                except (TypeError, ValueError):
                    start = 1
            list_stack.append(("ol" if ty[0] == "o" else "ul", [], start))
            i += 1
            continue

        if ty in ("bullet_list_close", "ordered_list_close"):
            kind, items, start = list_stack.pop() if list_stack else ("ul", [], None)
            if items:
                opts = dict(bulletType="1" if kind == "ol" else "bullet",
                            bulletFontName="Helvetica", bulletFontSize=9,
                            leftIndent=14, bulletColor=colors.HexColor("#b3123b"),
                            spaceAfter=8)
                if kind == "ol" and start:
                    opts["start"] = start
                # A nested list belongs inside its parent item, after its text.
                emit(ListFlowable(items, **opts))
            i += 1
            continue

        if ty == "list_item_open":
            item_stack.append([])
            i += 1
            continue

        if ty == "list_item_close":
            flows = item_stack.pop() if item_stack else []
            if list_stack:
                list_stack[-1][1].append(ListItem(flows or [Spacer(1, 1)], leftIndent=14))
            i += 1
            continue

        if ty == "fence" or ty == "code_block":
            code = (t.content or "").rstrip("\n")
            box = Table([[Preformatted(code, S["code"])]], colWidths=[avail])
            box.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f4f5f8")),
                ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#dfe3ea")),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]))
            emit(box)
            emit(Spacer(1, 7))
            i += 1
            continue

        if ty == "table_open":
            rows, aligns, j, head_rows = [], [], i + 1, 0
            in_head = False
            while j < n and tokens[j].type != "table_close":
                tt = tokens[j].type
                if tt == "thead_open":
                    in_head = True
                elif tt == "thead_close":
                    in_head = False
                elif tt == "tr_open":
                    cur = []
                    j += 1
                    while j < n and tokens[j].type != "tr_close":
                        if tokens[j].type in ("th_open", "td_open"):
                            style = "cellh" if tokens[j].type == "th_open" else "cell"
                            content = ""
                            if j + 1 < n and tokens[j + 1].type == "inline":
                                content = _inline_pdf(tokens[j + 1])
                            cur.append(Paragraph(content, S[style]))
                        j += 1
                    rows.append(cur)
                    if in_head:
                        head_rows += 1
                j += 1
            if rows:
                ncols = max(len(r) for r in rows)
                for r in rows:
                    while len(r) < ncols:
                        r.append(Paragraph("", S["cell"]))
                tbl = Table(rows, colWidths=[avail / float(ncols)] * ncols,
                            repeatRows=head_rows or 1, hAlign="LEFT")
                tbl.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, (head_rows or 1) - 1),
                     colors.HexColor("#b3123b")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#d8dce4")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("ROWBACKGROUNDS", (0, head_rows or 1), (-1, -1),
                     [colors.white, colors.HexColor("#f7f8fa")]),
                ]))
                emit(tbl)
                emit(Spacer(1, 9))
            i = j + 1
            continue

        if ty == "blockquote_open":
            j, parts = i + 1, []
            depth = 1
            while j < n:
                if tokens[j].type == "blockquote_open":
                    depth += 1
                elif tokens[j].type == "blockquote_close":
                    depth -= 1
                    if depth == 0:
                        break
                elif tokens[j].type == "inline":
                    item = _inline_pdf(tokens[j])
                    if j >= 2 and tokens[j - 2].type == "list_item_open":
                        item = "\u2022 " + item if not (tokens[j - 2].meta or {}).get("task") else item
                    parts.append(item)
                elif tokens[j].type in ("fence", "code_block"):
                    parts.append('<font face="%s" size="8.4">%s</font>' % (
                        _mono_font(), html.escape(tokens[j].content.rstrip("\n")).replace("\n", "<br/>")))
                j += 1
            body = "<br/>".join(p for p in parts if p)
            meta = t.meta or {}
            bar, bg = _PDF_CALLOUT.get(meta.get("callout"), ("#b3123b", "#fafbfc"))
            rows = []
            if meta.get("callout"):
                rows.append([Paragraph('<font color="%s"><b>%s</b></font>' % (bar, html.escape(meta["title"])),
                                       S["body"])])
            if body:
                rows.append([Paragraph(body, S["quote"] if not meta.get("callout") else S["body"])])
            cell = Table(rows or [[Paragraph("", S["body"])]], colWidths=[avail])
            cell.setStyle(TableStyle([
                ("LINEBEFORE", (0, 0), (0, -1), 2.4, colors.HexColor(bar)),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(bg)),
            ]))
            emit(cell)
            emit(Spacer(1, 7))
            i = j + 1
            continue

        if ty in ("embed_open", "embed_close"):
            # An embedded note flows into the report as if it were written here.
            i += 1
            continue

        if ty == "hr":
            emit(HRFlowable(width="100%", thickness=0.7,
                            color=colors.HexColor("#dfe3ea"), spaceBefore=6, spaceAfter=10))
            i += 1
            continue

        i += 1

    if len(story) <= cover_len:
        story.append(Paragraph("<i>The document is empty.</i>", S["body"]))

    doc.build(story)
    return buf.getvalue()
