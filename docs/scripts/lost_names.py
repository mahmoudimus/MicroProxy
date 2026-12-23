"""Lists the names a page's older version had in code spans and code blocks, and no page has now.

    python3 docs/scripts/lost_names.py <git revision> docs/guides/filters.md ...

For rewriting a page: flags, properties, classes, methods and status codes are what readers search for, so each name on
the list is either put back or was left out on purpose. Names are compared as words, over every page of docs/.
"""
import glob
import re
import subprocess
import sys

WORD = re.compile(r"\b[1-5][0-9]{2}\b|--[a-z0-9-]+|%[A-Z_]+%|[A-Za-z_][\w-]*(?:\.[A-Za-z_][\w-]*)*")


def names(text):
    code = re.findall(r"(?ms)^\s*```.*?^\s*```", text) + re.findall(r"`([^`\n]+)`", text)
    return {w for c in code for w in WORD.findall(c) if len(w) > 2}


def main(argv):
    now = "\n".join(open(f, encoding="utf-8").read() for f in glob.glob("docs/**/*.md", recursive=True))
    have = set(WORD.findall(now))
    have |= {part for w in have for part in w.split(".")}
    for page in argv[2:]:
        old = subprocess.run(["git", "show", argv[1] + ":" + page], check=True, capture_output=True, text=True).stdout
        lost = sorted(w for w in names(old) if w not in have and not all(p in have for p in w.split(".")))
        print("%s: %d lost%s" % (page, len(lost), "".join("\n  " + w for w in lost)))


if __name__ == "__main__":
    sys.exit(main(sys.argv))
