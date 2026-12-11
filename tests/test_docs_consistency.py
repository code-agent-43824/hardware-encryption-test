"""Regression tests: project documentation must stay in sync with the code.

Docs-drift detector (found in the v2.13 review):
- CHANGELOG.md stopped at v2.12 while ~40 hardening commits landed after it
  (length validation of untrusted-module results, allocation limits,
  RetryBufferSlot wipe-once owner, PIN buffer wipe). Users of the security
  tool had no record of the hardening series.
- HANDOFF.md claimed "18/18 тестов" and "21 unit-тест"; the actual suite is
  an order of magnitude larger, and the workflow runs it on every build.
  The stale counts misled maintainers about the test infrastructure.

Contract:
- The top CHANGELOG entry must be newer than v2.12 and must document the
  key post-v2.12 mechanisms by name (CKA_MODULUS_BITS capacity check,
  MAX_INPUT_FILE_BYTES / MAX_RETRY_OUTPUT_BYTES limits, RetryBufferSlot,
  wipe_and_release, PIN-буфер).
- HANDOFF.md must contain an "Актуальный статус" section whose unit-test
  count matches the number of tests actually discovered in tests/.
- Documentation helpers fail loudly (explicit AssertionError with a path)
  on missing/empty files instead of silently passing (negative cases).
"""
import pathlib
import re
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
CHANGELOG = REPO_ROOT / "CHANGELOG.md"
HANDOFF = REPO_ROOT / "HANDOFF.md"

# Mechanisms shipped after v2.12 that must be named in the top CHANGELOG
# entry: a user-facing security tool must document its hardening series.
REQUIRED_CHANGELOG_TOP_MENTIONS = (
    "CKA_MODULUS_BITS",
    "MAX_INPUT_FILE_BYTES",
    "MAX_RETRY_OUTPUT_BYTES",
    "RetryBufferSlot",
    "wipe_and_release",
    "PIN-буфер",
)

STALE_VERSION = "v2.12"

APP_MODULE_PATH = REPO_ROOT / "app.py"
README = REPO_ROOT / "README.md"

_app_module = None


def app_module():
    """Загружает app.py с явной диагностикой, если файл отсутствует."""
    global _app_module
    if _app_module is None:
        if not APP_MODULE_PATH.is_file():
            raise AssertionError(f"app.py не найден: {APP_MODULE_PATH}")
        import importlib.util

        spec = importlib.util.spec_from_file_location("app_under_docs_test", APP_MODULE_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _app_module = module
    return _app_module


def readme_text():
    if not README.is_file():
        raise AssertionError(f"README.md не найден: {README}")
    text = README.read_text(encoding="utf-8")
    if not text.strip():
        raise AssertionError(f"README.md пуст: {README}")
    return text


def changelog_top_version():
    """Возвращает версию верхней записи CHANGELOG ('vX.Y')."""
    text = changelog_text()
    match = re.search(r"^## (v\d+\.\d+)", text, flags=re.MULTILINE)
    if match is None:
        raise AssertionError("CHANGELOG.md не содержит ни одной записи '## версия'")
    return match.group(1)


def assert_versions_in_sync(readme=None):
    """APP_VERSION и README.md должны называть ту же версию, что и верх CHANGELOG.

    Дрейф версий (found in the v2.13 review, APP_VERSION оставался v2.12, когда
    серия упрочнения v2.13 уже была в коде и CHANGELOG) означает, что
    security-инструмент печатает в баннере устаревшую версию: пользователь
    и аудитор не могут сопоставить поведение сборки с CHANGELOG.
    """
    top = changelog_top_version()
    version = app_module().APP_VERSION
    if version != top:
        raise AssertionError(
            f"APP_VERSION ({version}) не совпадает с верхней записью CHANGELOG ({top}): "
            "константа версии в app.py отстала от документированной серии изменений"
        )
    if readme is None:
        readme = readme_text()
    if top not in readme:
        raise AssertionError(
            f"README.md не упоминает текущую версию {top}: описание в README отстало от CHANGELOG"
        )


def changelog_text():
    if not CHANGELOG.is_file():
        raise AssertionError(f"CHANGELOG.md не найден: {CHANGELOG}")
    text = CHANGELOG.read_text(encoding="utf-8")
    if not text.strip():
        raise AssertionError(f"CHANGELOG.md пуст: {CHANGELOG}")
    return text


def changelog_top_entry(text):
    """Возвращает текст верхней записи версии (до следующей '## ')."""
    match = re.search(r"^## .*$", text, flags=re.MULTILINE)
    if match is None:
        raise AssertionError("CHANGELOG.md не содержит ни одной записи '## версия'")
    rest = text[match.end():]
    next_entry = re.search(r"^## .*$", rest, flags=re.MULTILINE)
    return rest[: next_entry.start()] if next_entry else rest


def handoff_actual_status_text():
    if not HANDOFF.is_file():
        raise AssertionError(f"HANDOFF.md не найден: {HANDOFF}")
    text = HANDOFF.read_text(encoding="utf-8")
    match = re.search(r"^## Актуальный статус.*$", text, flags=re.MULTILINE)
    if match is None:
        raise AssertionError(
            "HANDOFF.md не содержит раздела '## Актуальный статус': "
            "исторические счётчики тестов (18/18, 21 unit-тест) устарели"
        )
    rest = text[match.end():]
    next_section = re.search(r"^## .*$", rest, flags=re.MULTILINE)
    return rest[: next_section.start()] if next_section else rest


def discovered_unit_test_count():
    loader = unittest.TestLoader()
    suite = loader.discover(
        str(REPO_ROOT / "tests"),
        top_level_dir=str(REPO_ROOT / "tests"),
    )
    return suite.countTestCases()


class ChangelogDocumentsPostV212SecuritySeriesTests(unittest.TestCase):
    def test_top_entry_is_newer_than_stale_v212(self):
        # Regression detector: before the fix the top entry was v2.12 while
        # the code had moved far ahead — the doc did not describe the repo.
        text = changelog_text()
        version_match = re.search(r"^## (v\d+\.\d+)", text, flags=re.MULTILINE)
        self.assertIsNotNone(version_match, "верхняя запись CHANGELOG без версии")
        self.assertNotEqual(
            version_match.group(1),
            STALE_VERSION,
            "верхняя запись CHANGELOG всё ещё {0}: серии правок после неё "
            "не задокументированы".format(STALE_VERSION),
        )

    def test_top_entry_mentions_post_v212_security_mechanisms(self):
        top_entry = changelog_top_entry(changelog_text())
        for mention in REQUIRED_CHANGELOG_TOP_MENTIONS:
            with self.subTest(mention=mention):
                self.assertIn(
                    mention,
                    top_entry,
                    "верхняя запись CHANGELOG не документирует механизм "
                    "{0} из серии правок после {1}".format(mention, STALE_VERSION),
                )


class AppVersionConsistencyTests(unittest.TestCase):
    """APP_VERSION/README.md не должны отставать от верхней записи CHANGELOG."""

    def test_versions_in_sync(self):
        # Позитивный кейс: app.py, README.md и верх CHANGELOG называют одну версию.
        assert_versions_in_sync()

    def test_stale_app_version_is_detected(self):
        # Негативный кейс: константа версии отстала — диагностика называет
        # APP_VERSION и обе версии (дрейф, найденный в v2.13: APP_VERSION=v2.12
        # при верхе CHANGELOG v2.13).
        module = app_module()
        original = module.APP_VERSION
        module.APP_VERSION = "v2.0"
        try:
            with self.assertRaises(AssertionError) as ctx:
                assert_versions_in_sync()
        finally:
            module.APP_VERSION = original
        self.assertIn("APP_VERSION", str(ctx.exception))
        self.assertIn("v2.0", str(ctx.exception))

    def test_stale_readme_is_detected(self):
        # Негативный кейс: README не упоминает текущую версию.
        with self.assertRaises(AssertionError) as ctx:
            assert_versions_in_sync(readme="Устаревшее описание без версии")
        self.assertIn("README.md", str(ctx.exception))

    def test_missing_app_module_fails_with_path(self):
        # Негативный кейс: отсутствие app.py даёт явную ошибку с путём.
        module = sys.modules[__name__]
        saved_path, saved_cache = module.APP_MODULE_PATH, module._app_module
        module.APP_MODULE_PATH = pathlib.Path("/nonexistent/app.py")
        module._app_module = None
        try:
            with self.assertRaises(AssertionError) as ctx:
                app_module()
        finally:
            module.APP_MODULE_PATH, module._app_module = saved_path, saved_cache
        self.assertIn("не найден", str(ctx.exception))
        self.assertIn("app.py", str(ctx.exception))


class HandoffActualStatusTests(unittest.TestCase):
    def test_actual_status_section_matches_discovered_test_count(self):
        # Regression detector: the stale HANDOFF claimed 21 unit tests; the
        # discovered suite must match the documented "Актуальный статус".
        status_text = handoff_actual_status_text()
        count_match = re.search(
            r"юнит-тест\w*:\s*(\d+)", status_text, flags=re.IGNORECASE
        )
        self.assertIsNotNone(
            count_match,
            "раздел 'Актуальный статус' HANDOFF.md не называет число "
            "юнит-тестов",
        )
        claimed = int(count_match.group(1))
        actual = discovered_unit_test_count()
        self.assertEqual(
            claimed,
            actual,
            "HANDOFF.md заявляет {0} юнит-тестов, фактически обнаружено {1}".format(
                claimed, actual
            ),
        )


class DocsHelpersFailLoudlyTests(unittest.TestCase):
    """Негативные кейсы: отсутствие/пустота файлов даёт явную диагностику."""

    def setUp(self):
        self._saved = (CHANGELOG, HANDOFF)

    def tearDown(self):
        module = sys.modules[__name__]
        module.CHANGELOG, module.HANDOFF = self._saved

    def test_missing_changelog_fails_with_path(self):
        module = sys.modules[__name__]
        module.CHANGELOG = pathlib.Path("/nonexistent/CHANGELOG.md")
        with self.assertRaises(AssertionError) as ctx:
            changelog_text()
        # Платформо-независимо: имя файла и явная диагностика (на Windows
        # разделители путей — backslash, полный путь в сообщение не сверяем).
        self.assertIn("не найден", str(ctx.exception))
        self.assertIn("CHANGELOG.md", str(ctx.exception))

    def test_missing_handoff_section_fails_with_hint(self):
        module = sys.modules[__name__]
        module.HANDOFF = pathlib.Path("/nonexistent/HANDOFF.md")
        with self.assertRaises(AssertionError) as ctx:
            handoff_actual_status_text()
        # Платформо-независимо: имя файла в диагностике (путь на Windows
        # содержит backslash, полный путь не сверяем).
        self.assertIn("HANDOFF.md", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
