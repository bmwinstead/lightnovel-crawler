# -*- coding: utf-8 -*-
import json
import logging
import re
from typing import Any, List, Optional

from lncrawl.core import Chapter, LegacyCrawler, SearchResult, Volume

logger = logging.getLogger(__name__)
search_url = "https://www.royalroad.com/fictions/search?keyword=%s"


class RoyalRoadCrawler(LegacyCrawler):
    base_url = "https://www.royalroad.com/"

    def search_novel(self, query):
        query = query.lower().replace(" ", "+")
        soup = self.get_soup(search_url % query)
        results = []
        for a in soup.select("h2.fiction-title a[href]")[:5]:
            results.append(
                SearchResult(
                    title=a.text.strip(),
                    url=self.absolute_url(a["href"]),
                )
            )
        return results

    def read_novel_info(self):
        soup = self.get_soup(self.novel_url)

        self.novel_title = soup.select_one(".fic-header h1").text.strip()
        logger.info("Novel title: %s", self.novel_title)

        possible_cover = soup.select_one(".fic-header img.thumbnail[src]")
        if possible_cover:
            self.novel_cover = self.absolute_url(possible_cover["src"])
        logger.info("Novel cover: %s", self.novel_cover)

        self.novel_author = ", ".join(
            [a.text.strip() for a in soup.select('.fic-header a[href^="/profile/"]')]
        )
        logger.info("Novel author: %s", self.novel_author)

        self.novel_synopsis = self.cleaner.extract_contents(
            soup.select_one(".fiction-info .description .hidden-content")
        )
        logger.info("Novel synopsis: %s", self.novel_synopsis)

        self.novel_tags = [
            a.text.strip() for a in soup.select('.fiction-info .tags a[href^="/fictions/search"]')
        ]
        logger.info("Novel tags: %s", self.novel_tags)

        if self._read_author_volumes(soup):
            return

        for a in soup.select("#chapters .chapter-row td:first-child a[href]"):
            chap_id = len(self.chapters) + 1
            self.chapters.append(
                Chapter(
                    id=chap_id,
                    title=a.text.strip(),
                    url=self.absolute_url(a["href"]),
                )
            )

    @staticmethod
    def _script_array(soup, name: str) -> Optional[List[Any]]:
        """Parse the JSON array assigned to `window.<name>` in the page scripts."""
        pattern = re.compile(rf"window\.{name}\s*=\s*")
        for script in soup.find_all("script"):
            text = script.string or ""
            match = pattern.search(text)
            if not match:
                continue
            try:
                data, _ = json.JSONDecoder().raw_decode(text, match.end())
            except ValueError:
                return None
            return data if isinstance(data, list) else None
        return None

    def _read_author_volumes(self, soup) -> bool:
        """Fill volumes and chapters from the page script. Return False to use the table rows.

        The script lists every chapter, while the table can show only the first few.
        """
        raw_volumes = self._script_array(soup, "volumes")
        raw_chapters = self._script_array(soup, "chapters")
        if not raw_volumes or not raw_chapters:
            return False

        try:
            ordered_volumes = sorted(raw_volumes, key=lambda v: v["order"])
            volume_ids = {v["id"]: index for index, v in enumerate(ordered_volumes, 1)}
            volumes = [
                Volume(id=index, title=v.get("title") or "")
                for index, v in enumerate(ordered_volumes, 1)
            ]

            chapters = []
            volume = 1
            for index, c in enumerate(sorted(raw_chapters, key=lambda c: c["order"]), 1):
                # A chapter with no known volume joins the one before it (the first volume
                # if it is the first chapter), so no chapter is lost.
                volume = volume_ids.get(c.get("volumeId"), volume)
                chapters.append(
                    Chapter(
                        id=index,
                        volume=volume,
                        title=c["title"].strip(),
                        url=self.absolute_url(c["url"]),
                    )
                )
        except (AttributeError, KeyError, TypeError) as e:
            logger.warning("Cannot read the volumes from the page script: %r", e)
            return False

        self.volumes.extend(volumes)
        self.chapters.extend(chapters)
        return True

    def download_chapter_body(self, chapter):
        soup = self.get_soup(chapter["url"])

        possible_title = soup.select_one("h2")
        if possible_title and "Chapter" in possible_title.text:
            chapter["title"] = possible_title.text.strip()

        hidden_class = ""
        for style in soup.select("head > style"):
            clean_text = re.sub(r"[\n\s]+", "", style.text.strip(), re.MULTILINE)
            matches = re.findall(r"(.[\d\w]+)\{display:none;speak:never;\}", clean_text)
            if matches:
                hidden_class = ",".join(matches)
                break

        contents = soup.select_one(".chapter .chapter-content")
        if hidden_class:
            for p in contents.select(hidden_class):
                p.decompose()

        self.cleaner.clean_contents(contents)
        return str(contents)
