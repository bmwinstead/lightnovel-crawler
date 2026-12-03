"""Offline tests for the Royal Road crawler. Run: uv run python -m unittest discover -s tests"""

from pathlib import Path
from typing import Dict, List, Tuple
import unittest
from unittest.mock import MagicMock

from lncrawl.core import Novel, PageSoup
from sources.en.r.royalroad import RoyalRoadCrawler

FIXTURES = Path(__file__).parent / "fixtures" / "royalroad"
URL = "https://www.royalroad.com/fiction/1/test-fiction"


def crawl(html: str) -> Novel:
    """Run read_novel and the core's format_novel on a page, with no network."""
    scraper = MagicMock()
    scraper.get_soup.return_value = PageSoup.create(html)
    scraper.last_url = URL
    crawler = RoyalRoadCrawler(scraper=scraper)
    novel = Novel(url=URL)
    crawler.read_novel(novel)
    crawler.format_novel(novel)
    return novel


def fixture(name: str) -> Novel:
    return crawl((FIXTURES / f"{name}.html").read_text())


def grouped(novel: Novel) -> List[Tuple[str, List[str]]]:
    by_volume: Dict[int, List[str]] = {v.id: [] for v in novel.volumes}
    for chapter in novel.chapters:
        by_volume[chapter.volume or 0].append(chapter.title)
    return [(v.title, by_volume[v.id]) for v in novel.volumes]


class RoyalRoadVolumesTest(unittest.TestCase):
    def test_author_volumes_and_a_null_volume_in_the_middle(self):
        # The script holds 5 chapters, the table only 2: the script wins.
        # Chapter 3 has no volume, so it joins Volume 1, the volume of chapter 2.
        # The script array is shuffled: chapters stay in `order`.
        novel = fixture("volumes")
        self.assertEqual(
            grouped(novel),
            [
                ("Volume 1", ["1. One", "2. Two", "3. Three"]),
                ("Volume 2", ["4. Four", "5. Five"]),
            ],
        )
        self.assertEqual([c.id for c in novel.chapters], [1, 2, 3, 4, 5])
        self.assertEqual(
            novel.chapters[0].url, "https://www.royalroad.com/fiction/1/test-fiction/chapter/1/c1"
        )
        self.assertEqual([v.chapters for v in novel.volumes], [3, 2])

    def test_null_volume_on_the_first_chapter_joins_the_first_volume(self):
        self.assertEqual(
            grouped(fixture("null_first")),
            [("Volume 1", ["1. One", "2. Two"]), ("Volume 2", ["3. Three"])],
        )

    def test_volume_with_order_zero_is_listed_first(self):
        self.assertEqual(
            grouped(fixture("volume_order")),
            [("Bonus Content", ["Bonus A"]), ("Volume 1", ["1. One", "2. Two"])],
        )

    def test_no_volumes_keeps_the_table_rows_and_100_chapter_volumes(self):
        novel = fixture("no_volumes")
        self.assertEqual(
            [c.title for c in novel.chapters], ["1. Chapter 1", "2. Chapter 2", "3. Chapter 3"]
        )
        self.assertEqual([v.chapters for v in novel.volumes], [3])

        html = (FIXTURES / "no_volumes.html").read_text()
        table = html[html.index("<table") : html.index("</table>") + 8]
        rows = "".join(
            f'<tr class="chapter-row"><td><a href="/fiction/1/x/chapter/{i}/c">{i}. C</a></td></tr>'
            for i in range(1, 102)
        )
        many = html.replace(table, f'<table id="chapters"><tbody>{rows}</tbody></table>')
        self.assertEqual([v.chapters for v in crawl(many).volumes], [100, 1])

    def test_bad_json_falls_back_to_the_table_rows(self):
        novel = fixture("bad_json")
        self.assertEqual(len(novel.chapters), 3)
        self.assertEqual([v.chapters for v in novel.volumes], [3])


if __name__ == "__main__":
    unittest.main()
