"""Generates a SYNTHETIC demo dataset so the project runs out of the box.

It is only meant for demonstration. For real use, train on a public labelled
dataset (see README) – the model is only as good as its data.
"""
import random
import string
import pandas as pd

random.seed(42)
LEGIT_DOMAINS = [
    "google.com", "youtube.com", "wikipedia.org", "github.com", "amazon.com",
    "microsoft.com", "apple.com", "stackoverflow.com", "reddit.com", "bbc.co.uk",
    "nytimes.com", "linkedin.com", "paypal.com", "netflix.com", "ebay.com",
    "mozilla.org", "python.org", "cloudflare.com", "dropbox.com", "adobe.com",
    "medium.com", "imdb.com", "nasa.gov", "mit.edu", "harvard.edu", "twitter.com",
]
LEGIT_PATHS = ["", "", "/", "/about", "/products/item-{n}", "/news/{n}/article",
               "/docs/getting-started", "/watch?v={r}", "/search?q={w}",
               "/wiki/{w}", "/blog/{w}-{w2}", "/help/contact", "/user/{w}"]
WORDS = ["python", "coffee", "travel", "music", "science", "garden", "photo", "movies", "cloud", "design"]
BRANDS = ["paypal", "apple", "google", "microsoft", "amazon", "netflix", "facebook", "chase", "dhl"]
KEYWORDS = ["login", "verify", "secure", "account", "update", "signin", "confirm", "billing", "support", "wallet"]
BAD_TLDS = ["xyz", "top", "tk", "ml", "click", "icu", "work", "link", "cf", "gq"]


def rnd(n):
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def legit():
    d = random.choice(LEGIT_DOMAINS)
    host = ("www." if random.random() < .6 else "") + d
    path = random.choice(LEGIT_PATHS).format(n=random.randint(1, 9999), r=rnd(11),
                                              w=random.choice(WORDS), w2=random.choice(WORDS))
    return f"{'https' if random.random() < .93 else 'http'}://{host}{path}"


def phish():
    b, k1, k2 = random.choice(BRANDS), random.choice(KEYWORDS), random.choice(KEYWORDS)
    style = random.randint(0, 6)
    tld = random.choice(BAD_TLDS)
    scheme = "https" if random.random() < .45 else "http"
    if style == 0:
        return f"http://{'.'.join(str(random.randint(1,254)) for _ in range(4))}/{b}/{k1}.php?id={rnd(10)}"
    if style == 1:
        return f"{scheme}://{b}.{k1}.{k2}-{rnd(5)}.{tld}/{k1}/index.html"
    if style == 2:
        return f"{scheme}://{b}-{k1}-{k2}.{tld}/{rnd(8)}?session={rnd(24)}&token={rnd(16)}"
    if style == 3:
        return f"{scheme}://www.{b}.com@{rnd(8)}.{tld}/{k1}"
    if style == 4:
        return f"{scheme}://secure.{k1}.{b}.{rnd(6)}.com/{k2}/{b}/signin.php?cmd=_{k1}&dispatch={rnd(30)}"
    if style == 5:
        return f"{scheme}://{random.choice(['bit.ly','tinyurl.com','cutt.ly'])}/{rnd(7)}"
    return f"{scheme}://{rnd(random.randint(6,12))}.{random.choice(['com','net','info'])}/{k1}-{b}/{k2}.html?{rnd(6)}={rnd(20)}"


rows = [(legit(), 0) for _ in range(3000)] + [(phish(), 1) for _ in range(3000)]
random.shuffle(rows)
pd.DataFrame(rows, columns=["url", "label"]).to_csv("data/demo_urls.csv", index=False)
print("Wrote data/demo_urls.csv:", len(rows), "rows")
