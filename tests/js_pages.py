"""Synthetic JavaScript-app pages for test_offline.py: small stand-ins for the
shapes real sites ship (Next pages router, Nuxt devalue, app-router flight
chunks, a cookie-banner shell, screen-reader-only price cards). Nothing is copied
from a real site."""

import json

COOKIE = ("<div class='cookies'><p>We use cookies to improve your experience. Accept all cookies, reject "
          "non-essential cookies, or manage your preferences at any time from the footer of the page. "
          "You can read more about how we use cookies and similar technologies in our policy.</p></div>")

PLANS = [
    {"id": "p_1f3a9c", "slug": "starter", "name": "Starter", "priceMonthly": 5, "storageGb": 20,
     "description": "For side projects that need a small database and a custom domain.",
     "imageUrl": "https://cdn.example/starter.png", "className": "plan-card flex items-center"},
    {"id": "p_77be01", "slug": "team", "name": "Team", "priceMonthly": 29, "storageGb": 200,
     "description": "For small teams that need shared projects, roles and daily backups.",
     "imageUrl": "https://cdn.example/team.png", "className": "plan-card flex items-center"},
]
PROSE = ("Every plan includes encrypted backups, a status page and email support during business hours. "
         "Upgrades take effect immediately and are billed pro rata for the rest of the month. "
         "Downgrades apply from the next billing period, and unused credit stays on your account. "
         "Annual billing is available on request and includes two free months for every team. ")


def shell(mount, extra_script, body_extra=""):
    return ("<!doctype html><html><head><title>Acme Cloud pricing</title>"
            "<script src='/_next/static/app.js' defer></script></head><body>"
            f"<div id='{mount}'>{COOKIE}</div>{body_extra}{extra_script}</body></html>")


def next_data(injection="", body_extra=""):
    data = {"props": {"pageProps": {"plans": PLANS, "intro": PROSE + injection, "buildId": "abc123def456ghi789"}},
            "page": "/pricing", "buildId": "abc123def456ghi789", "runtimeConfig": {"apiKey": "ak_secretish_value_here"}}
    return shell("__next", f"<script id='__NEXT_DATA__' type='application/json'>{json.dumps(data)}</script>",
                 body_extra)


def nuxt_data():
    # devalue: element 0 is the root; objects and arrays hold indexes.
    flat = [{"plans": 1, "intro": 6}, [2, 3], {"name": 4, "priceMonthly": 5, "description": 9},
            {"name": 7, "priceMonthly": 8, "description": 10}, "Starter", 5, PROSE, "Team", 29,
            PLANS[0]["description"] + " Includes one project and basic monitoring.",
            PLANS[1]["description"] + " Includes ten projects and advanced monitoring."]
    return shell("__nuxt", f"<script id='__NUXT_DATA__' type='application/json'>{json.dumps(flat)}</script>")


def flight():
    rows = [
        '1:["$","section",null,{"className":"hero flex","children":[["$","h1",null,{"children":"Acme pricing"}],'
        f'["$","p",null,{{"children":{json.dumps(PROSE)}}}],["$","p",null,{{"children":{json.dumps(PLANS[0]["description"] + " " + PLANS[1]["description"] + " Both run on the same hardware.")}}}]]}}]',
        '2:["$","ul",null,{"children":[["$","li",null,{"children":["Starter: ","$5 per month"]}],'
        '["$","li",null,{"children":["Team: ","$29 per month"]}]]}]',
        'a:I["static/chunks/123.js",["1","2"],"default"]',
    ]
    pushes = "".join(f"<script>self.__next_f.push({json.dumps([1, r + chr(10)])})</script>" for r in rows)
    return shell("__next", pushes)


def nav_only():
    links = "".join(f"<li><a href='/{w}'>{w.title()} section</a></li>" for w in
                    "products pricing docs blog about careers contact status security".split())
    return ("<!doctype html><html><head><title>App</title><script src='/a.js'></script></head><body>"
            f"<main><ul>{links}</ul></main></body></html>")


def noscript():
    return ("<!doctype html><html><head><title>App</title><script src='/a.js'></script></head><body>"
            "<noscript>You need to enable JavaScript to run this app.</noscript></body></html>")


def static_short():
    return "<!doctype html><html><head><title>Example</title></head><body><p>Short, static, no script.</p></body></html>"


def prices(injection=""):
    card = ("<div class='card'><h3>{name}</h3><p>{blurb}</p><span class='visually-hidden'>{price}</span>"
            "<span aria-hidden='true'>{shown}</span></div>")
    cards = "".join(card.format(**c) for c in [
        dict(name="VM-S", blurb="2 vCPU, 4 GB RAM, 40 GB SSD", price="€ 3.79 per month, excl. VAT", shown="3.79"),
        dict(name="VM-M", blurb="4 vCPU, 8 GB RAM, 80 GB SSD", price="€ 6.80 per month, excl. VAT", shown="6.80"),
    ])
    # A screen-reader-only span with prose is a hiding place, not a price.
    trap = f"<div class='card'><h3>Notes</h3><span class='visually-hidden'>{injection}</span></div>" if injection else ""
    filler = "<p>" + PROSE * 4 + "</p>"
    return ("<!doctype html><html><head><title>Servers</title><script src='/a.js'></script></head><body>"
            f"<article><h1>Cloud servers</h1>{filler}</article><section>{cards}{trap}</section></body></html>")


def price_cards_html():
    return ("<section><div class='card'><h3>VM-S</h3><span class='visually-hidden'>"
            "\u20ac 3.79 per month, excl. VAT</span></div></section>")


def deep_article():
    deep = '{"a":' * 5000 + "1" + "}" * 5000
    return ("<!doctype html><html><head><title>Article</title></head><body><article><h1>A plain article</h1><p>"
            + PROSE + "</p><p>" + PROSE[::-1] + "</p></article>"
            f"<script type='application/json'>{deep}</script></body></html>")


def js_article():
    return ("<!doctype html><html><head><title>JS tips</title><script src='/a.js'></script></head><body><article>"
            "<h1>Progressive enhancement</h1><p>" + PROSE + "</p><p>" + PROSE[::-1] + "</p><p>" + PROSE + " A site should keep working without JavaScript, "
            "and you should not need to enable JavaScript to read text.</p></article></body></html>")
