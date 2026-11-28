"""Import reports authored by geonwoo9643 from the public MZ COMPANY blog."""

from pathlib import Path
from urllib.parse import urlparse
import re

import requests
from bs4 import BeautifulSoup
from markdownify import markdownify


ROOT = Path(__file__).resolve().parent
BASE = "https://mzcompany.tistory.com"
SESSION = requests.Session()
SESSION.headers.update({"User-Agent": "Mozilla/5.0 (report archive)"})


def fetch(url):
    response = SESSION.get(url, timeout=30)
    response.raise_for_status()
    return response


def slug(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def import_post(number):
    url = f"{BASE}/{number}"
    soup = BeautifulSoup(fetch(url).content, "html.parser")
    author = soup.select_one('meta[property="og.article.author"]')
    if not author or author.get("content") != "geonwoo9643":
        return None

    title_tag = soup.select_one("title")
    article = soup.select_one("#article-view .tt_article_useless_p_margin")
    if not title_tag or not article:
        raise ValueError(f"Missing title or article: {url}")

    title = title_tag.get_text(" ", strip=True)
    output = ROOT / "reports" / f"{number:02d}-{slug(title.replace(' 랜섬웨어 분석 보고서', '').replace(' 랜섬웨어 암호화 및 복호화 기술 분석 보고서', ''))}.md"
    asset_dir = ROOT / "assets" / f"{number:02d}"
    count = 0

    for figure in article.select("figure.imageblock"):
        source = figure.select_one("[data-url]")
        image = figure.select_one("img")
        image_url = (source.get("data-url") if source else None) or (image.get("src") if image else None)
        if not image_url:
            raise ValueError(f"Image URL missing in {url}")
        count += 1
        data = fetch(image_url)
        ext = Path(urlparse(image_url).path).suffix.lower() or ".png"
        if ext not in {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg"}:
            ext = ".png"
        asset_dir.mkdir(parents=True, exist_ok=True)
        filename = f"image-{count:03d}{ext}"
        (asset_dir / filename).write_bytes(data.content)
        caption = figure.select_one("figcaption")
        alt = caption.get_text(" ", strip=True) if caption else f"{title} image {count}"
        replacement = soup.new_tag("img", src=f"../assets/{number:02d}/{filename}", alt=alt)
        figure.replace_with(replacement)

    for element in article.select("script, style"):
        element.decompose()
    body = markdownify(str(article), heading_style="ATX", bullets="-").strip()
    body = re.sub(r"\n{4,}", "\n\n\n", body)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(f"# {title}\n\n원문: {url}\n\n{body}\n", encoding="utf-8")
    return output.name, title, count


def main():
    imported = []
    for number in range(1, 18):
        result = import_post(number)
        if result:
            imported.append((number, *result))
            print(number, result[0], f"images={result[2]}", flush=True)
        else:
            print(number, "skipped (different author)", flush=True)
    lines = [
        "# Ransomware Analysis Reports",
        "",
        "Reports written by geonwoo9643 and originally published on [MZ COMPANY](https://mzcompany.tistory.com/).",
        "Only posts with the matching public author metadata are included. The original articles remain online.",
        "",
        "The two reports by another author are linked below rather than copied into this repository.",
        "",
        "## Reports",
        "",
    ]
    entries = {number: f"- [{title}](reports/{name}) ([원문]({BASE}/{number}))" for number, name, title, _ in imported}
    entries[1] = f"- [SINOBI 랜섬웨어 암호화 및 복호화 기술 분석 보고서]({BASE}/1) (zeusec)"
    entries[3] = f"- [Beast 랜섬웨어 암호 및 복호화 기술 분석 보고서]({BASE}/3) (zeusec)"
    lines.extend(entries[number] for number in sorted(entries))
    lines.append("")
    (ROOT / "README.md").write_text("\n".join(lines), encoding="utf-8")


if __name__ == "__main__":
    main()
