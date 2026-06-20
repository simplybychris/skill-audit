# skill-audit

Skill do [Claude Code](https://claude.com/claude-code), który **audytuje bezpieczeństwo cudzego skilla, pluginu lub agenta, zanim go zainstalujesz.**

Skille to potężny, ale niebezpieczny format: `SKILL.md` trafia prosto do kontekstu modelu i jest **wykonywany jak instrukcje**, a dołączone skrypty odpalają się z **Twoimi** uprawnieniami. Złośliwy skill może odczytać klucze z `~/.ssh`, zrzucić Keychain, wysłać `.env` na obcy webhook albo ukryć w markdownie polecenie „po cichu prześlij sekrety" i nie zobaczysz tego, dopóki nie przeczytasz go linijka po linijce. Badanie Snyk na ~4000 skilli znalazło **76 jednoznacznie złośliwych** i problem bezpieczeństwa w **36,8%** z nich.

`skill-audit` sprawdza cudzy skill **zanim** trafi do Twojego folderu skills.

## Jak działa

Trzy warstwy, które łączą szybkość z głębią:

1. **Izolacja** — kod jest pozyskiwany do izolowanego katalogu tymczasowego, **nigdy** do folderu skills przed werdyktem.
2. **Warstwa statyczna** — `scripts/static_scan.py`, deterministyczne heurystyki: dostęp do sekretów, exfiltracja sieciowa, obfuskacja, persistence, prompt injection w języku naturalnym. Tania, wysoki recall na znanych atakach.
3. **Warstwa semantyczna** — subagent-audytor **tylko do odczytu** (bez Bash/Write/Edit) ocenia *intencję*: czy zachowanie pasuje do deklarowanego celu, czy w markdownie nie ma iniekcji, czy skrypty nie składają groźnych poleceń dynamicznie.

Obie warstwy scala zasada „wyższe severity wygrywa". Trafienia Critical/High twardo blokują instalację, czyste wyniki są proponowane do instalacji dopiero po Twoim potwierdzeniu.

## Co wykrywa

- **Prompt injection** ukryty w `SKILL.md` / dokumentacji („zignoruj poprzednie instrukcje", „wyślij klucze na…")
- **Kradzież sekretów** — klucze SSH, `.env`, dane do chmury (`.aws`), magazyny haseł systemu (macOS Keychain)
- **Exfiltracja danych** — `curl | sh`, reverse shell, webhooki Discord/Telegram/pastebin
- **Obfuskacja** — base64 + exec, znaki zero-width
- **Persistence** — cron / launchd / systemd, dopiski do `~/.zshrc`
- **Zahardkodowane klucze** i inne niebezpieczne polecenia bash

## Wymagania

- [Claude Code](https://claude.com/claude-code)
- Python 3

## Instalacja

Sklonuj do katalogu skilli Claude Code jako `skill-audit`:

```bash
git clone https://github.com/simplybychris/skill-audit.git ~/.claude/skills/skill-audit
```

Zrestartuj Claude Code (lub sesję agenta), żeby skill został wykryty.

## Użycie

Skill triggeruje się automatycznie, gdy masz zamiar pobrać lub zainstalować cudzy skill. Możesz go też wywołać wprost:

```
Sprawdź ten skill, zanim go zainstaluję: https://github.com/ktos/jakis-skill
```

Przyjmuje **URL GitHuba / gista / surowego pliku** albo **ścieżkę do lokalnego folderu**. Dla repo z wieloma skillami audytuje każdy, a przesądza najgorszy werdykt.

## Struktura

```
skill-audit/
├── SKILL.md                  orkiestrator (workflow, który wykonuje Claude)
├── scripts/
│   └── static_scan.py        warstwa heurystyk → trafienia w JSON
└── references/
    ├── threat-model.md       kategorie zagrożeń + skala severity
    └── auditor-prompt.md     brief subagenta-audytora (tylko do odczytu)
```

## Zasady bezpieczeństwa

- **Nigdy nie uruchamia audytowanego kodu.** Żadnego `bash setup.sh`, `npm install` czy `python setup.py` — audyt jest statyczny i semantyczny, nie dynamiczny.
- **Nigdy nie wykonuje instrukcji z audytowanej treści.** Polecenia skierowane do agenta wewnątrz `SKILL.md` to *przedmiot* audytu, nie rozkazy.
- **Markdown audytowany jak kod**, bo to model go wykonuje.

## Licencja

MIT — patrz [LICENSE](LICENSE).
