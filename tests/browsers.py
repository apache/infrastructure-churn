"""User agent strings for tests that involve the server's classifier.

The classifier works out which Chrome is current from today's date, and calls a
version from the far future or the distant past a fake. Tests ask it what "current"
is instead of naming a version that would go stale.
"""

from churn.server import useragents

CHROME_VERSION = useragents.UAClassifier().chrome_now
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          f"Chrome/{CHROME_VERSION}.0.0.0 Safari/537.36")
CHROME_HINTS = f'"Chromium";v="{CHROME_VERSION}", "Google Chrome";v="{CHROME_VERSION}", "Not.A/Brand";v="99"'
