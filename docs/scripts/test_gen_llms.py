"""Tests of gen_llms.py's llms.txt entries:

    python3 -m unittest discover -s docs/scripts -p 'test_*.py' -v
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import gen_llms  # noqa: E402

SITE = "https://example.test/"


def entry(markdown):
    """The llms.txt line of a one-page site whose page is `markdown`."""
    with tempfile.TemporaryDirectory() as root:
        os.mkdir(os.path.join(root, "docs"))
        with open(os.path.join(root, "docs", "page.md"), "w", encoding="utf-8") as f:
            f.write(markdown)
        config = {"site_name": "S", "site_description": "D", "site_url": SITE, "docs_dir": "docs",
                  "nav": [{"Guides": [{"Page": "page.md"}]}]}
        lines = [l for l in gen_llms.llms_txt(config, root).splitlines() if l.startswith("- [Page]")]
    assert len(lines) == 1, lines
    return lines[0]


class EntryTest(unittest.TestCase):
    def test_first_sentence_of_the_summary(self):
        self.assertEqual(entry("# Page\n\nDoes a thing. More about it.\n"),
                         "- [Page](%spage/): Does a thing." % SITE)

    def test_a_status_paragraph_in_the_lead_is_appended(self):
        page = ("# Page\n\nDoes a thing. More about it.\n\n"
                "**Status:** in development, tracked in [issue #9](https://example.test/9). "
                "Nothing here is released.\n\n## Use\n\nText.\n")
        self.assertEqual(entry(page), "- [Page](%spage/): Does a thing. "
                                      "Status: in development, tracked in issue #9." % SITE)

    def test_a_status_paragraph_over_several_lines(self):
        page = "# Page\n\nDoes a thing.\n\n**Status:** in\ndevelopment. Later.\n"
        self.assertEqual(entry(page), "- [Page](%spage/): Does a thing. Status: in development." % SITE)

    def test_a_status_paragraph_after_the_first_section_is_not_the_page_status(self):
        page = "# Page\n\nDoes a thing.\n\n## Use\n\n**Status:** of a part, not of the page.\n"
        self.assertEqual(entry(page), "- [Page](%spage/): Does a thing." % SITE)

    def test_a_status_line_in_a_code_block_is_not_the_page_status(self):
        page = "# Page\n\nDoes a thing.\n\n```text\n**Status:** shown, not meant.\n```\n"
        self.assertEqual(entry(page), "- [Page](%spage/): Does a thing." % SITE)


if __name__ == "__main__":
    unittest.main()
