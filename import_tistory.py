"""Import public ransomware reports from the MZ COMPANY blog."""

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
        existing = list((ROOT / "reports").glob(f"{number:02d}-*.md"))
        if existing:
            title = existing[0].read_text(encoding="utf-8").splitlines()[0].removeprefix("# ")
            imported.append((number, existing[0].name, title))
            continue
        name, title, count = import_post(number)
        imported.append((number, name, title))
        print(number, name, f"images={count}", flush=True)
    lines = [
        "# Ransomware Analysis Reports",
        "",
        "Ransomware analysis reports originally published on [MZ COMPANY](https://mzcompany.tistory.com/). The original articles remain online.",
        "",
        "## Reports",
        "",
    ]
    imported.sort(key=lambda item: item[2].casefold())
    lines.extend(f"- [{title}](reports/{name}) ([원문]({BASE}/{number}))" for number, name, title in imported)
    lines.append("")
    (ROOT / "README.md").write_text("\n".join(lines), encoding="utf-8")


if __name__ == "__main__":
    main()
