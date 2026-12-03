"""Названия узлов (myproxy.names): какие узлы в России и как названия выводятся в терминал.
Названия выдуманные — того же вида, что бывают в подписках."""
import unicodedata
import unittest
from unittest import mock

from support import ROOT  # noqa: F401  (support готовит отдельный каталог настроек)

from myproxy import names, ui
from myproxy.commands import logs

VS16, ZWJ, KEYCAP, ESC = chr(0xFE0F), chr(0x200D), chr(0x20E3), chr(27)
SCOTLAND = "\U0001F3F4" + "".join(chr(0xE0000 + ord(c)) for c in "gbsct") + chr(0xE007F)

RUSSIAN = ["🇷🇺→🇩🇪 Германия 2", "Russia 🇷🇺→ [🏛 Сервисы]", "Russia 🇷🇺→ [🏛" + VS16 + " Сервисы]", "Москва-3",
           "RU-1 fast", "[msk] 05", "🇷🇺 Узел 4", "Россия 2", "РОССИЯ", "Russian Federation 1", "Moscow 3",
           "Санкт-Петербург", "St.Petersburg 2", "Екатеринбург", "Yekaterinburg", "Ekaterinburg 1", "Новосибирск",
           "Novosibirsk", "ru 2", "Node (RU)", "RUS 7", "РФ-2", "СПб", "SPB 1", "MSK", "мск 3", "x_ru",
           "🇺🇸🇷🇺 Мост", "Питер-5", "DE [Госуслуги] 4", "Портал госуслуг"]
NOT_RUSSIAN = ["Auto 🇪🇺→ [🚀 Быстрый]", "🇬🇧⚡Лондон-7 PLUS", "Rubin 🇩🇪", "Peru 🇵🇪", "Prussia DE", "Belarus",
               "🇧🇾 Belarus 2", "Беларусь", "Белоруссия", "Белороссия", "🇧🇷🇺🇸 Brazil–USA", "Cyprus", "Brussels",
               "Truso", "Ruhr", "Abrus", "🇩🇪 Германия 2", "Нидерланды #2"]


def narrow(text):
    """Каждый символ — ровно одна клетка терминала: нет эмодзи, флагов, широких и невидимых символов."""
    for c in text:
        o = ord(c)
        if 0x1F000 <= o <= 0x1FAFF or 0x2600 <= o <= 0x27BF and c != "⚠" or 0xE0000 <= o <= 0xE007F:
            return False
        if unicodedata.east_asian_width(c) in ("W", "F") or unicodedata.category(c) in ("Mn", "Me", "Cf", "Cc"):
            return False
    return True


class Russia(unittest.TestCase):
    def test_russian(self):
        for name in RUSSIAN:
            with self.subTest(name=name):
                self.assertTrue(names.in_russia(name))

    def test_not_russian(self):
        for name in NOT_RUSSIAN:
            with self.subTest(name=name):
                self.assertFalse(names.in_russia(name))

    def test_flags_are_read_in_pairs(self):
        self.assertEqual(names.flags("🇧🇷🇺🇸"), ["BR", "US"])        # внутри нет 🇷🇺
        self.assertEqual(names.flags("🇺🇸🇷🇺"), ["US", "RU"])
        self.assertEqual(names.flags("🇷🇺→🇩🇪 Германия 2"), ["RU", "DE"])
        self.assertEqual(names.flags("🇷🇺🇸 x 🇩🇪"), ["RU", "DE"])   # непарная буква отбрасывается
        self.assertEqual(names.flags("без флага"), [])


class SafeName(unittest.TestCase):
    def test_examples(self):
        cases = {
            "Auto 🇪🇺→ [🚀 Быстрый]": "Auto EU→ [Быстрый]",
            "🇬🇧⚡Лондон-7 PLUS": "GB Лондон-7 PLUS",
            "Russia 🇷🇺→ [🏛" + VS16 + "Сервисы]": "Russia RU→ [Сервисы]",
            "🇷🇺→🇩🇪 Германия 2": "RU→DE Германия 2",
            "🇩🇪Германия": "DE Германия",
            "Rubin 🇩🇪": "Rubin DE",
            "🇳🇱 Нидерланды #2": "NL Нидерланды #2",
            "🇧🇷🇺🇸 Brazil": "BR US Brazil",
            "Fast⚡Node": "Fast Node",
            "1" + VS16 + KEYCAP + " Fast": "1 Fast",
            SCOTLAND + " Эдинбург": "Эдинбург",
            "👨" + ZWJ + "👩" + ZWJ + "👧 Family": "Family",
            "A" + ESC + "[2JB": "A[2JB",
            "  Тест\tс   пробелами ": "Тест с пробелами",
            "Нидерланды #2": "Нидерланды #2",
            "🚀": "?",
        }
        for raw, shown in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(names.safe_name(raw), shown)
                self.assertTrue(narrow(names.safe_name(raw)))

    def test_every_listed_name_becomes_narrow(self):
        for raw in RUSSIAN + NOT_RUSSIAN:
            with self.subTest(raw=raw):
                self.assertTrue(narrow(names.safe_name(raw)))

    def test_safe_text_keeps_spacing_and_warning_sign(self):
        line = "2026-12-03 10:00:00 пул +: 🇩🇪 Германия 2→vps1, 🇬🇧⚡Лондон-7→vps1  (полная проверка)"
        self.assertEqual(names.safe_text(line),
                         "2026-12-03 10:00:00 пул +: DE Германия 2→vps1, GB Лондон-7→vps1  (полная проверка)")
        self.assertEqual(names.safe_text("⚠ подписка alpha: осталось 2 дн."), "⚠ подписка alpha: осталось 2 дн.")

    def test_log_color_is_chosen_by_the_raw_line(self):
        with mock.patch.object(ui, "_color_on", return_value=True):
            shown = logs.color_log("2026-12-03 10:00:00 пул −: 🇬🇧⚡Лондон-7→vps1 (EPISODE START)")
            self.assertEqual(shown, "\033[31m2026-12-03 10:00:00 пул −: GB Лондон-7→vps1 (EPISODE START)\033[0m")
        with mock.patch.object(ui, "_color_on", return_value=False):
            self.assertEqual(logs.color_log("выход: 🇺🇸 vps1 → vps2"), "выход: US vps1 → vps2")


if __name__ == "__main__":
    unittest.main()
