"""Названия узлов из подписок: узлы в России (служба их не берёт никогда — сверх своего списка exclude)
и названия для терминала — без эмодзи, которые в терминале налезают на соседние буквы и сдвигают столбцы.
Названия в настройках, подписках и состоянии не меняются: это только проверка и вывод."""
import re
import unicodedata

# флаги — пары «региональных букв» 🇦…🇿: 🇩🇪 — DE; в подряд идущих флагах пары считаются от начала (🇧🇷🇺🇸 — BR, US)
_RI = re.compile("[\U0001F1E6-\U0001F1FF]+")
# эмодзи и пиктограммы (кроме ⚠ — им служба сама помечает предупреждения в журнале); селекторы начертания,
# «склейка» (ZWJ), рамка-клавиша, теги флагов вроде 🏴 Шотландии
_EMOJI = re.compile("[\U0001F000-\U0001F1E5\U0001F200-\U0001FAFF\u2300-\u23FF\u2600-\u269F\u26A1-\u27BF"
                    "\u2B00-\u2BFF\u25AA\u25AB\u25B6\u25C0\u25FB-\u25FE\u2934\u2935\u3030\u303D\u3297\u3299"
                    "\uFE00-\uFE0F\u200D\u20E3\U000E0000-\U000E007F]+")
_DROP = ("Cc", "Cf", "Co", "Cs", "Cn")          # управляющие, невидимые, частные и неизвестные символы

# узел в России: флаг; страна или город — с начала слова (Russia, Russian, Москва-3; не Prussia);
# короткое обозначение — отдельным словом (RU-1, [msk]; не Peru, Rubin, Belarus). Буквы — латиница и кириллица
RU_WORDS = ("росси", "russia", "москв", "moscow", "петербург", "petersburg", "питер", "екатеринбург",
            "yekaterinburg", "ekaterinburg", "новосибирск", "novosibirsk", "госуслуг")
_LETTER = "a-z\u00DF-\u024F\u0400-\u04FF"
RU_WORD = re.compile(f"(?<![{_LETTER}])(?:{'|'.join(RU_WORDS)})")
RU_TOKEN = re.compile(f"(?<![{_LETTER}])(?:ru|rus|рф|спб|spb|msk|мск)(?![{_LETTER}])")


def _letters(run):
    return "".join(chr(ord(c) - 0x1F1E6 + ord("A")) for c in run)


def flags(name):
    """Коды стран по флагам в названии: '🇷🇺→🇩🇪 Германия 2' → ['RU', 'DE']."""
    out = []
    for m in _RI.finditer(str(name)):
        s = _letters(m.group())
        out += [s[i:i + 2] for i in range(0, len(s) - 1, 2)]
    return out


def in_russia(name):
    """Узел в России — по названию: флаг 🇷🇺, «Россия»/Russia, Москва, Петербург, …, «Госуслуги» (такие узлы
    ведут через Россию), RU, RUS, РФ, MSK, SPB."""
    s = str(name).lower()
    return "RU" in flags(name) or bool(RU_WORD.search(s) or RU_TOKEN.search(s))


def safe_text(text):
    """Строка без эмодзи и невидимых символов, флаги — буквами: в терминале каждый символ — одна клетка.
    Пробелы не трогаются (так выводятся строки журнала)."""
    s = unicodedata.normalize("NFC", str(text))

    def emoji(m):   # между двумя буквами или цифрами — пробел, иначе просто убрать
        a, b = s[m.start() - 1:m.start()], s[m.end():m.end() + 1]
        return " " if a.isalnum() and b.isalnum() else ""
    s = _EMOJI.sub(emoji, s)

    def flag(m):    # BE; перед буквой или цифрой и после них — пробел
        letters, a, b = _letters(m.group()), s[m.start() - 1:m.start()], s[m.end():m.end() + 1]
        codes = " ".join(letters[i:i + 2] for i in range(0, len(letters) - 1, 2))
        return (" " if codes and a.isalnum() else "") + codes + (" " if codes and b.isalnum() else "")
    s = _RI.sub(flag, s)
    return "".join(c for c in s if c in "\t\n" or unicodedata.category(c) not in _DROP)


def safe_name(name):
    """Название узла для вывода в терминал: '🇬🇧⚡Лондон-7 PLUS' → 'GB Лондон-7 PLUS',
    'Auto 🇪🇺→ [🚀 Быстрый]' → 'Auto EU→ [Быстрый]'."""
    s = re.sub(r"\s+", " ", safe_text(name))
    s = re.sub(r"([(\[{]) ", r"\1", re.sub(r" ([)\]}])", r"\1", s)).strip()
    return s or "?"
