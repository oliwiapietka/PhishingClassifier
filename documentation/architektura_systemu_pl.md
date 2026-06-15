# Dokumentacja Architektury Systemu — Wykrywanie Phishingu na Podstawie Logów CT

> **Projekt**: Analiza logów Certificate Transparency w celu wykrywania stron phishingowych  
> **Język implementacji**: Python 3.10+  
> **Punkt wejścia**: `main.py`

---

## Spis treści

1. [Opis problemu](#1-opis-problemu)
2. [Przegląd architektury systemu](#2-przeglad-architektury-systemu)
3. [Tryby działania](#3-tryby-dzialania)
4. [Opis modułów](#4-opis-modulow)
   - 4.1 [Konfiguracja — `src/config.py`](#41-konfiguracja--srcconfigpy)
   - 4.2 [Pobieranie strumienia CT — `src/stream.py`](#42-pobieranie-strumienia-ct--srcstreampy)
   - 4.3 [Silnik pre-filtru — `src/prefilter.py`](#43-silnik-pre-filtru--srcprefilterpy)
   - 4.4 [Ekstrakcja cech — `src/features.py`](#44-ekstrakcja-cech--srcfeaturespy)
   - 4.5 [Klasyfikator hybrydowy — `src/classifier.py`](#45-klasyfikator-hybrydowy--srcclassifierpy)
   - 4.6 [Weryfikacja zewnętrzna — `src/external_check.py`](#46-weryfikacja-zewnetrzna--srcexternal_checkpy)
   - 4.7 [Warstwa bazy danych — `src/database.py`](#47-warstwa-bazy-danych--srcdatabasepy)
   - 4.8 [Moduł raportowania — `src/reporter.py`](#48-modul-raportowania--srcreporterpy)
   - 4.9 [Przygotowanie danych — `ml/prepare_dataset.py`](#49-przygotowanie-danych--mlprepare_datasetpy)
   - 4.10 [Trening modelu ML — `ml/train_model.py`](#410-trening-modelu-ml--mltrain_modelpy)
   - 4.11 [Główny orkiestrator — `main.py`](#411-glowny-orkiestrator--mainpy)
5. [Przepływ danych](#5-przeplyw-danych)
6. [System uczenia maszynowego](#6-system-uczenia-maszynowego)
7. [Integracja z zewnętrznymi API](#7-integracja-z-zewnetrznymi-api)
8. [Schemat bazy danych](#8-schemat-bazy-danych)
9. [Ograniczenia i dalszy rozwój](#9-ograniczenia-i-dalszy-rozwoj)

---

## 1. Opis Problemu

### 1.1 Czym jest phishing?

Phishing jest jedną z najczęstszych i najgroźniejszych form ataku socjotechnicznego. Atakujący tworzą fałszywe strony internetowe, które wizualnie naśladują zaufane serwisy — banki, platformy e-commerce, serwisy streamingowe czy portale rządowe — i nakłaniają użytkowników do podania poufnych danych: haseł, numerów kart płatniczych lub danych osobowych.

Współcześni atakujący stosują szereg zaawansowanych technik, które sprawiają, że ataki są trudne do wykrycia:

- **Typosquatting** — rejestrowanie domen z celowymi literówkami naśladującymi znane marki (np. `paypalaa.com`, `microsofft.net`). Użytkownik może nie zauważyć drobnej różnicy w pasku adresu.
- **Keyword stuffing** — umieszczanie nazwy marki razem ze słowami akcji, aby domena wyglądała jak oficjalna strona logowania (np. `secure-login-amazon.xyz`, `verify.apple-account.tk`).
- **Nadużycie subdomen** — umieszczanie nazwy marki w subdomenie obcej domeny, np. `paypal.com.phish-update.tk`. Niedoświadczony użytkownik może odczytać fragment `paypal.com` i uznać domenę za legalną.
- **Ataki homoglificzne** — używanie wizualnie podobnych znaków Unicode zamiast liter ASCII (np. cyryliczne `а` zamiast łacińskiego `a`), co sprawia, że domena wygląda identycznie jak oryginał.
- **Domeny DGA** — algorytmicznie generowane, losowo wyglądające domeny hostujące krótkotrwałe strony phishingowe (Domain Generation Algorithms).

### 1.2 Dlaczego logi Certificate Transparency?

Mechanizm **Certificate Transparency (CT)** został wprowadzony przez Google i zaadoptowany przez branżę jako standard. Każde centrum certyfikacyjne (CA — Certificate Authority) wydające certyfikat TLS/SSL jest zobowiązane do zapisania go w publicznym, tylko-do-dopisania logu CT. Logi te są kryptograficznie zabezpieczone i publicznie dostępne.

Atakujący, chcąc wyświetlić kłódkę HTTPS w przeglądarce ofiary (co zwiększa wiarygodność ataku), muszą uzyskać certyfikat TLS dla swojej domeny. Darmowe CA, takie jak **Let's Encrypt**, sprawiły, że certyfikaty SSL stały się darmowe i natychmiastowe — co paradoksalnie ułatwiło atakującym ich masowe pozyskiwanie.

**Kluczowa właściwość**: Certyfikat jest zapisywany w logu CT **w momencie wystawienia** — często jeszcze zanim domena zaczyna rozwiązywać się na aktywny adres IP i zanim pojawi się w jakimkolwiek systemie reputacyjnym. System monitorujący logi CT może więc wykryć phishingową domenę **wyprzedzając globalne bazy zagrożeń** o dni lub tygodnie.

To właśnie jest cel niniejszego projektu: automatyczne, niemal natychmiastowe wykrywanie phishingowych domen w momencie wystawienia certyfikatu, wykorzystując analizę strumienia logów CT w czasie rzeczywistym.

### 1.3 Dlaczego to trudne?

Główna trudność polega na odróżnieniu prawdziwych ataków phishingowych od ogromnej ilości **szumu infrastrukturalnego**:

- Nowoczesne pipeline'y CI/CD (np. GitHub Actions, Azure DevOps) automatycznie generują tysiące domen o wysokiej entropii, zawierających identyfikatory UUID, wersje semver i techniczne słowa kluczowe (`api`, `auth`, `update`).
- Dostawcy chmury (AWS, Azure, GCP) wystawiają certyfikaty na setki tysięcy subdomen dziennie dla wewnętrznych usług.
- Słowa takie jak `login`, `secure`, `update`, `verify` pojawiają się zarówno w adresach phishingowych, jak i w legalnych aplikacjach SaaS.

Dlatego system musi stosować wielowarstwowe podejście: wstępne filtrowanie, ekstrakcję cech lingwistycznych i strukturalnych, a następnie uczenie maszynowe — aby odróżnić prawdziwe zagrożenia od technicznego szumu.

---

## 2. Przegląd Architektury Systemu

System składa się z dwóch odrębnych potoku przetwarzania danych, które dzielą wspólne moduły ekstrakcji cech i klasyfikacji:

### 2.1 Potok offline (przygotowanie i trening)

Potok offline wykonywany jest jednorazowo (lub gdy zachodzi potrzeba ponownego treningu modelu). Jego zadaniem jest zbudowanie i wytrening modelu uczenia maszynowego.

```
Źródła phishingowe:                 Źródła legitymacyjne:
  PhishTank                           Tranco Top 1M
  OpenPhish              +            Cisco Umbrella
  URLhaus (abuse.ch)                  Generowane domeny techniczne
  Syntetyczne (fallback)
        |                                     |
        +─────────────────────────────────────+
                          |
                          v
            prepare_dataset.py
              |── Pobieranie danych z zewnętrznych źródeł
              |── Deduplikacja między klasami
              |── Ekstrakcja wektora 22 cech dla każdej domeny
              |── Walidacja jakości cech
              └── Zapis do ml/datasets/training_data.csv
                          |
                          v
             train_model.py
              |── Wczytanie i walidacja danych
              |── Stratyfikowany podział 80/20 (train/test)
              |── SMOTEENN — balansowanie klas (tylko zbiór treningowy)
              |── Optuna TPE — strojenie hiperparametrów:
              |     • XGBoost (50 prób)
              |     • Random Forest (25 prób)
              |     • LightGBM (25 prób)
              |── StackingClassifier.fit() — meta-klasyfikator LR
              |── Ewaluacja: ROC-AUC, PR-AUC, macierz pomyłek
              |── Raport SHAP — interpretowalność modelu
              └── Zapis: ml/model.pkl + ml/active_features.pkl
```

### 2.2 Potok czasu rzeczywistego (strumieniowanie)

Potok czasu rzeczywistego działa ciągle, przetwarzając tysiące certyfikatów na minutę.

```
Strumień logów CT (WebSocket CertStream)
        |
        v
src/stream.py — CertstreamListener
  Nasłuchuje na zdarzenia certificate_update,
  ekstrahuje domeny (FQDN) i metadane certyfikatu (issuer, ważność)
        |
        v  dla każdej domeny
src/prefilter.py — DomainPrefilter (dwie ścieżki)
  Ścieżka 1 (markowa):
    • Aho-Corasick: szukanie nazw marek
    • Levenshtein: wykrywanie typosquattingu
    • Unicode confusables: homoglify
    • Analiza subdomen: nadużycie poddomeny
  Ścieżka 2 (ogólna podejrzliwość):
    • Entropia Shannona (DGA)
    • Długość domeny
    • Ryzykowne TLD
    • Podejrzane słowa kluczowe
    • Liczba subdomen
    • Wzorce IP
    • Wskaźnik cyfr i myślników
  ↓ odrzuca ~95% domen jako bezpieczne
        |
        v  tylko podejrzane domeny
src/features.py — FeatureExtractor
  Oblicza 22-wymiarowy wektor cech (float/int/binary)
        |
        v
src/classifier.py — PhishingClassifier
  • heuristic_score(): deterministyczna ocena 0–100
  • model.predict_proba(): prawdopodobieństwo ML (stacking ensemble)
  • Tłumienie dla renomowanych wystawców (×0.2)
  • final_score = 0.4 × heuristic + 0.6 × ml_proba
  • categorize_risk() → poziom ryzyka (1 z 5 kategorii)
        |
        v
Decyzja:
  • < POTENTIAL → odrzucenie (nie zapisywane)
  • >= POTENTIAL → zapisanie do SQLite + raport w konsoli
  • SUSPICIOUS / HIGHLY-SUSPICIOUS → asynchroniczne API threatint
        |
        v  [wątek asynchroniczny]
src/external_check.py — ExternalVerifier
  • Google Safe Browsing API v4
  • VirusTotal API v3
  • URLhaus API
  • WHOIS (wiek domeny)
  ↓ aktualizuje wpis w bazie danych po sprawdzeniu
        |
        v
src/database.py → data/phishing_detector.db (SQLite)
src/reporter.py → konsola + reports/report_*.json/csv
```

---

## 3. Tryby Działania

Aplikacja jest uruchamiana przez `main.py` z argumentem `--mode`:

| Tryb | Polecenie | Opis |
|---|---|---|
| `stream` | `python main.py` | Domyślny. Podłącza się do strumienia logów CT i przetwarza domeny bezterminowo (lub przez `-d SEKUND`). |
| `prepare` | `python main.py --mode prepare` | Pobiera dane treningowe ze źródeł zewnętrznych i buduje oznaczony CSV z wektorami cech. |
| `train` | `python main.py --mode train` | Trenuje model uczenia maszynowego na przygotowanym zestawie danych. |
| `report` | `python main.py --mode report` | Odpytuje bazę SQLite i eksportuje podsumowanie CSV wszystkich wykryć. |
| `recheck` | `python main.py --mode recheck --hours-from 1440 --hours-to 2160` | Weryfikuje ponownie historyczne wykrycia względem zewnętrznych API, mierząc zdolność wykrywania zero-day. |

---

## 4. Opis Modułów

### 4.1 Konfiguracja — `src/config.py`

Centralny plik konfiguracyjny systemu. Wszystkie parametry, listy i progi są zdefiniowane tutaj i importowane przez pozostałe moduły. Klucze API są ładowane z pliku `.env` poprzez `python-dotenv`.

**Główne grupy konfiguracyjne:**

#### Lista monitorowanych marek (`MONITORED_BRANDS`)
Zawiera ponad 180 nazw marek pogrupowanych tematycznie: Big Tech / FAANG+, poczta e-mail i produktywność, e-commerce, płatności i fintech, kryptowaluty / DeFi, banki (USA, Europa, Azja), chmura i hosting, logistyka, telekomunikacja, streaming i gry, rząd i podatki, ubezpieczenia i zdrowie, inne cele wysokiego ryzyka.

Nazwy są przechowywane w postaci małych liter — Aho-Corasick przetwarza domenę po konwersji do lowercase.

#### Zaufana infrastruktura (`TRUSTED_INFRA_MAP`)
Mapowanie sufiksów domen na dozwolone organizacje wystawców certyfikatów. Przykłady:
- `azure-api.net` → `["Microsoft Corporation", "DigiCert Inc"]`
- `amazonaws.com` → `["Amazon", "DigiCert Inc", "Amazon.com, Inc."]`
- `github.io` → `["GitHub, Inc.", "DigiCert Inc", "Let's Encrypt"]`

#### Zaufani wystawcy marek (`BRAND_TRUSTED_ISSUERS`)
Mapowanie marek na ich własne CA, np. `google` → `["google trust services", "google"]`. Jeśli domena zawiera nazwę marki i jej certyfikat wystawił własny CA marki, domena jest uznawana za legalną.

#### Progi klasyfikacji
| Parametr | Wartość domyślna | Znaczenie |
|---|---|---|
| `ENTROPY_SUSPICION_THRESHOLD` | 3.8 | Entropia Shannona powyżej której domena jest podejrzana |
| `MIN_DOMAIN_LENGTH_SUSPICION` | 25 | Minimalna długość domeny wzbudzająca podejrzenie |
| `GENERAL_SUSPICION_SCORE_MIN` | 3 | Minimalny wynik ogólnej podejrzliwości do dalszej analizy |
| `LEVENSHTEIN_MAX_DISTANCE` | 2 | Maksymalna odległość edycyjna dla typosquattingu |
| `HEURISTIC_WEIGHT` | 0.4 | Waga heurystyki w formule hybrydowej |
| `ML_WEIGHT` | 0.6 | Waga modelu ML w formule hybrydowej |
| `ML_DAMPENING_FACTOR` | 0.2 | Mnożnik redukujący wynik ML dla renomowanych wystawców |

#### Ryzykowne TLD (`RISKY_TLDS`)
Obejmuje ponad 40 rozszerzeń domenowych często używanych w kampaniach phishingowych: `.tk`, `.ml`, `.ga`, `.cf`, `.gq` (darmowe domeny Freenom), `.xyz`, `.top`, `.online`, `.site`, `.icu`, `.club`, `.buzz`, `.pw`, `.bid`, `.work`, `.win` i inne.

#### Darmowe CA (`FREE_CAS`)
Lista: `"let's encrypt"`, `"letsencrypt"`, `"zerossl"`, `"buypass"`, `"ssl.com"`, `"google trust services"`. Certyfikat wystawiony przez darmowe CA jest sygnałem podejrzliwości (F3), ponieważ atakujący masowo z nich korzystają.

---

### 4.2 Pobieranie Strumienia CT — `src/stream.py`

**Klasa**: `CertstreamListener`

Moduł odpowiada za nawiązanie i utrzymanie połączenia WebSocket z serwisem CertStream oraz przetwarzanie napływających zdarzeń certyfikatów.

**Zasada działania:**

1. `start(duration=0)` wywołuje `certstream.listen_for_events(self._on_message, url=config.CERTSTREAM_URL)`.
2. Jeśli `duration > 0`, nasłuchiwanie odbywa się w osobnym wątku demona, a główny wątek blokuje się przez określony czas za pomocą `threading.Event.wait()`.
3. Dla każdego przychodzącego zdarzenia wywoływana jest metoda `_on_message(message, context)`.

**Przetwarzanie zdarzenia** (`_on_message`):
- Filtruje tylko zdarzenia typu `"certificate_update"`.
- Ekstrahuje wszystkie domeny z `message["data"]["leaf_cert"]["all_domains"]`.
- Usuwa prefix wildcard (`*.`) z każdej domeny.
- Odrzuca domeny krótsze niż 4 znaki.
- Konstruuje słownik `cert_info`:
  ```python
  {
      "issuer_cn": str,    # Pole CN certyfikatu (np. "R3" dla Let's Encrypt)
      "issuer_o":  str,    # Organizacja wystawcy (np. "Let's Encrypt")
      "not_before": float | str,  # Znacznik czasu początku ważności
      "not_after":  float | str,  # Znacznik czasu końca ważności
  }
  ```
- Wywołuje `pipeline_callback(domain, cert_info)` dla każdej prawidłowej domeny.

**Statystyki**: Moduł inkrementuje `stats["total_certs"]` i `stats["total_domains"]` dla celów monitorowania wydajności w czasie rzeczywistym.

---

### 4.3 Silnik Pre-filtru — `src/prefilter.py`

**Klasa**: `DomainPrefilter`

Jest to pierwsza linia obrony systemu — brama, która szybko odrzuca domeny niewymagające dalszej analizy. Bez tego etapu koszty obliczeniowe ekstrakcji cech i inferencji ML dla milionów domen dziennie byłyby prohibicyjne.

Prefiltr implementuje **dwie niezależne ścieżki wykrywania**. Domena jest flagowana (i przekazywana do dalszych etapów), jeśli **którakolwiek** ze ścieżek zwróci pozytywny wynik.

#### Etap 0: Biała lista infrastruktury (`is_infra_legitimate`)

Przed uruchomieniem jakiejkolwiek analizy, domena jest sprawdzana pod kątem przynależności do zaufanej infrastruktury. Weryfikacja polega na dopasowaniu sufiksu domeny do `TRUSTED_INFRA_MAP` **oraz** sprawdzeniu, czy wystawca certyfikatu należy do listy zaufanych CA dla danego sufiksu. Jeśli oba warunki są spełnione, domena jest zwracana jako `is_whitelisted=True` i pomijana w dalszej analizie.

#### Ścieżka 1: Wykrywanie ukierunkowane na marki

**`keyword_match(domain)` — Automatat Aho-Corasick**

Automatat Aho-Corasick jest strukturą danych umożliwiającą jednoczesne wyszukiwanie wielu wzorców w tekście w czasie O(N+M), gdzie N to długość tekstu, a M to sumaryczna długość wszystkich wzorców. Jest to algorytm optymalny do tego zadania — alternatywne podejście (pętla for po każdej marce) miałoby złożoność O(N × K), gdzie K to liczba marek.

Automatat jest budowany raz podczas inicjalizacji klasy `DomainPrefilter.__init__()` z listy `config.MONITORED_BRANDS`. Podczas przetwarzania domeny, automatat przeszukuje całą domenę w jednym przebiegu i zwraca wszystkie dopasowane marki.

Dodatkowe filtrowanie fałszywych pozytywów: Metoda `_is_hex_context()` sprawdza, czy dopasowana marka nie jest osadzona w ciągu szesnastkowym lub identyfikatorze UUID. Na przykład ciąg `"b3f0-081866162b75"` zawiera `"chase"` jako podciąg, ale jest to fragment UUID — nie referencja do marki Chase Bank. Algorytm wymaga obecności co najmniej jednej cyfry dziesiętnej w otaczającym kontekście, aby sklasyfikować match jako fałszywy (sam zapis szesnastkowy liter a-f bez cyfr nie jest wystarczający, co zapobiega błędnemu odrzucaniu domen jak `paypal-secure-login`).

**`check_typosquatting(domain)` — Odległość Levenshteina**

Odległość Levenshteina (odległość edycyjna) mierzy minimalną liczbę operacji jednostkowych (wstawienie, usunięcie, zamiana jednego znaku) potrzebnych do przekształcenia jednego ciągu w drugi. W kontekście wykrywania typosquattingu:
- `paypalaa` → `paypal`: 2 insercje (odległość = 2) → typosquat
- `paypal` → `paypal`: 0 (odległość = 0) → wykluczony (legalna domena)

**Proporcjonalne progi odległości** są kluczowe: dla krótkich marek (< 6 znaków, np. `amex`, `ebay`) dopuszcza się tylko odległość 1, aby uniknąć fałszywych dopasowań między niepowiązanymi krótkimi słowami (np. `azure` kontra `apple` mają odległość 4, ale mogłyby zostać fałszywie dopasowane przy wyższym progu).

Metoda zwraca parę `(best_brand, best_distance)` dla najbliższego dopasowanego typosquatu.

**`check_homoglyphs(domain)` — Ataki homoglificzne**

Wymaga biblioteki `confusables`. Unicode zawiera wiele znaków wizualnie identycznych lub bardzo podobnych do znaków ASCII. Na przykład cyrylickie `а` (U+0430) jest nieodróżnialne od łacińskiego `a` (U+0061) w większości czcionek. Metoda `confusables.is_confusable(str1, str2)` sprawdza, czy dwa ciągi mogą być myślone za identyczne przez użytkownika.

**`check_subdomain_abuse(domain)` — Nadużycie subdomeny**

Ekstrahuje etykiety subdomenowe (lewy fragment przed zarejestrowaną domeną) i sprawdza, czy którakolwiek etykieta zawiera monitorowaną markę, podczas gdy sama zarejestrowana domena tej marki nie zawiera. Jest to technika, którą atakujący stosują, aby domena `paypal.com.evil-site.ru` wydawała się powiązana z PayPal.

**Weryfikacja wystawcy certyfikatu (`is_brand_cert_legitimate`)**

Po stwierdzeniu dopasowania markowego, system sprawdza pole `issuer_o` w `cert_info`. Jeśli wystawca certyfikatu jest zaufanym CA konkretnej marki (np. domena zawiera `amazon` i certyfikat wystawiła firma `Amazon` lub `DigiCert Inc` — znany partner Amazon), domena jest uznawana za **legalną** i zwracana jako `None` (odrzucona przez prefiltr jako bezpieczna).

#### Ścieżka 2: Ogólna ocena podejrzliwości

Niezależna od marek ocena strukturalnych i statystycznych anomalii domeny. Każdy pozytywny sygnał dodaje 1 punkt do wyniku. Domena przechodzi, jeśli wynik osiągnie `GENERAL_SUSPICION_SCORE_MIN` (domyślnie 3).

| Sygnał | Próg | Uzasadnienie |
|---|---|---|
| Wysoka entropia | >= 3.8 | Wysoka entropia oznacza losowe lub algorytmicznie generowane domeny (DGA). |
| Długa domena | >= 25 znaków | Domeny phishingowe wypychają wiele słów kluczowych, stając się długie. |
| Ryzykowne TLD | W `RISKY_TLDS` | Darmowe lub tanie TLD masowo nadużywane w kampaniach phishingowych. |
| Podejrzane słowo kluczowe | W `SUSPICIOUS_KEYWORDS` | Słowa `login`, `verify`, `billing`, `secure`, `update` itp. |
| Wiele subdomen | >= 3 kropki w całej domenie | Głęboka struktura subdomen maskuje prawdziwą domenę. |
| Wzorzec IP | Regex `\d{1,3}[-\.]\d{1,3}` | Osadzone oktety adresu IP mające zmylić użytkownika. |
| Nadmiar myślników | >= 3 myślniki w SLD | Domeny z wieloma myślnikami są klasycznym sygnałem phishingu. |
| Wysoki wskaźnik cyfr | Cyfry / całkowita dl. > 0.3 | Charakterystyczne dla automatycznie generowanych lub zaciemnionych domen. |

**Logika decyzyjna:**
```
JEŚLI is_infra_legitimate()              → zwróć jako whitelisted (odrzuć)
W PRZECIWNYM RAZIE JEŚLI brand check()
    ORAZ wystawca NIE pasuje do marki    → zwróć jako podejrzane
W PRZECIWNYM RAZIE JEŚLI general_score >= 3 → zwróć jako podejrzane
W PRZECIWNYM RAZIE                       → zwróć None (odrzuć jako bezpieczne)
```

---

### 4.4 Ekstrakcja Cech — `src/features.py`

**Klasa**: `FeatureExtractor`

Przekształca domenę i metadane certyfikatu w **22-wymiarowy numeryczny wektor cech**. Ten wektor jest wejściem zarówno dla oceniania heurystycznego, jak i dla modelu ML.

Cechy są podzielone na grupy tematyczne:

#### Cechy podobieństwa do marek (F1)
**`F1_levenshtein_min`** (float [0–1]): Znormalizowane podobieństwo Levenshteina do najbliższej monitorowanej marki. Wartość ~0.8–0.95 wskazuje na prawdopodobny typosquat. Obliczane jako:
```
podobienstwo = 1.0 - (odleglosc / max(dl_domeny, dl_marki))
```
Dokładne dopasowania (odległość = 0) są wykluczone — oznaczają legalną domenę marki.

#### Cechy strukturalne (F2, F8, subdomain_count, hyphen_count, dot_count, domain_length)
- **`F2_deeply_nested`** (binarny): 1 jeśli subdomena ma >= 2 etykiety (>= 3 kropki w całości), co wskazuje na nadużycie głębokiej struktury subdomenowej.
- **`F8_hyphens`** (binarny): 1 jeśli pełna domena zawiera >= 2 myślniki.
- **`domain_length`** (int): Całkowita długość ciągu domeny.
- **`subdomain_count`** (int): Liczba etykiet subdomenowych (ciągłe miary F2).
- **`hyphen_count`** (int): Całkowita liczba myślników (ciągłe miary F8).
- **`dot_count`** (int): Całkowita liczba kropek.

#### Cechy certyfikatu (F3, cert_validity_days, is_short_cert)
- **`F3_issued_from_free_CA`** (binarny): 1 jeśli wystawca certyfikatu jest darmowym CA (Let's Encrypt, ZeroSSL itp.). Zawsze 0 podczas treningu offline (brak cert_info).
- **`cert_validity_days`** (int): Okres ważności certyfikatu SSL w dniach. Obliczany z pól `not_before` i `not_after`.
- **`is_short_cert`** (binarny): 1 jeśli 0 < cert_validity_days < 90. Certyfikaty ważne krócej niż 90 dni są silnym wskaźnikiem phishingu — atakujący często używają jednorazowych certyfikatów.

#### Cechy TLD i wewnętrznych TLD (F4, F5)
- **`F4_suspicious_tld`** (binarny): 1 jeśli TLD domeny jest na liście `RISKY_TLDS`.
- **`F5_inner_tld`** (binarny): 1 jeśli ciąg popularnego TLD (`.com`, `.net`, `.org`) pojawia się w części subdomenowej (np. `paypal.com.update.tk` ma `.com` w subdomenie).

#### Cechy leksykalne (F6, F7)
- **`F6_suspicious_keywords`** (binarny): 1 jeśli jakiekolwiek słowo z `SUSPICIOUS_KEYWORDS` (`login`, `verify`, `billing` itp.) pojawia się w pełnej domenie, a wystawca certyfikatu nie jest renomowany.
- **`F7_shannon_entropy`** (float): Entropia Shannona domeny drugiego poziomu. Wzór:
  ```
  H(X) = -suma( p(x) * log2(p(x)) )
  ```
  gdzie `p(x)` to prawdopodobieństwo każdego unikalnego znaku. Wysoka entropia (> 3.8) koreluje z domenami algorytmicznie generowanymi.

#### Cechy lingwistyczne i statystyczne (vowel_ratio, consonant_cluster_max, digit_ratio, special_char_count, brand_keyword_count, is_numeric_subdomain)
- **`vowel_ratio`** (float): Odsetek samogłosek (a,e,i,o,u,y) w SLD. Niski wskaźnik sygnalizuje niewymawialne domeny DGA.
- **`consonant_cluster_max`** (int): Długość najdłuższego ciągłego skupiska spółgłosek w SLD. Domeny DGA często mają długie, niewymawialne ciągi spółgłosek.
- **`digit_ratio`** (float): Odsetek cyfr w całej domenie.
- **`special_char_count`** (int): Liczba znaków niealfanumerycznych z wyłączeniem `.` i `-`.
- **`brand_keyword_count`** (int): Liczba różnych monitorowanych marek znalezionych w domenie (przez automatat Aho-Corasick).
- **`is_numeric_subdomain`** (binarny): 1 jeśli subdomena zawiera wzorzec podobny do adresu IP (np. `192-168`).

#### Cechy zaufania (is_whitelisted, is_reputable_issuer)
- **`is_whitelisted`** (binarny): 1 jeśli domena przeszła przez białą listę zaufanej infrastruktury.
- **`is_reputable_issuer`** (binarny): 1 jeśli wystawca certyfikatu należy do `REPUTABLE_ISSUERS` (np. DigiCert Inc, Microsoft Corporation, Google).

---

### 4.5 Klasyfikator Hybrydowy — `src/classifier.py`

**Klasa**: `PhishingClassifier`

Łączy deterministyczny silnik heurystyczny i wyuczony model ML stacking ensemble w jeden interfejs klasyfikacji.

#### Silnik heurystyczny (`heuristic_score()`)

Oblicza ocenę opartą na regułach w skali 0–100, przypisując stałe wagi pozytywnym sygnałom:

| Cecha | Waga | Typ |
|---|---|---|
| F1 podobieństwo Levenshteina >= 0.6 | +20 | Próg ciągły |
| F2 głęboka struktura subdomenowa | +10 | Binarny |
| F3 darmowe CA | +10 | Binarny |
| F4 ryzykowne TLD | +15 | Binarny |
| F5 wewnętrzne TLD | +15 | Binarny |
| F6 podejrzane słowa kluczowe | +20 | Binarny |
| F8 myślniki >= 2 | +10 | Binarny |
| F7 entropia Shannona >= 3.8 | +10 | Próg ciągły |
| Bonus: długość domeny > 30 | +5 | Bonus strukturalny |
| Bonus: wskaźnik cyfr > 0.3 | +5 | Bonus strukturalny |
| Bonus: liczba subdomen >= 3 | +5 | Bonus strukturalny |
| Bonus: is_short_cert | +5 | Bonus certyfikatu |
| Bonus: brand_keyword_count >= 2 | +5 | Bonus markowy |

Wynik jest ograniczony do 100. Funkcja zwraca również `positive_features_count` — liczbę sygnałów, które się aktywowały — używaną niezależnie przez `categorize_risk()`.

#### Hybrydowa fuzja wyników

```python
final_score = HEURISTIC_WEIGHT * (h_score / 100) + ML_WEIGHT * ml_probability
# Domyślnie: HEURISTIC_WEIGHT=0.4, ML_WEIGHT=0.6
```

**Tłumienie dla renomowanych wystawców**: Jeśli `is_reputable_issuer` jest True, prawdopodobieństwo ML jest mnożone przez `ML_DAMPENING_FACTOR` (0.2) przed fuzją. Ta 80-procentowa redukcja zapobiega nadmiernym alertom dla legalnej infrastruktury chmurowej, która może mieć wysokoentropijne subdomeny lub techniczne słowa kluczowe.

**Pominięcie dla whitelisted**: Jeśli `is_whitelisted` jest True, wszystkie wyniki są wymuszane na 0.0, a poziom ryzyka na `LEGITIMATE` — bez konsultacji z modelem ML.

#### Kategoryzacja poziomu ryzyka (`categorize_risk()`)

System implementuje podwójny próg: zarówno `final_score`, jak i `positive_features_count` mogą eskalować domenę:

| Poziom ryzyka | Próg final_score | LUB liczba pozytywnych cech |
|---|---|---|
| `HIGHLY-SUSPICIOUS` | >= 0.85 | LUB >= 5 |
| `SUSPICIOUS` | >= 0.70 | LUB 4 |
| `LIKELY` | >= 0.50 | LUB 3 |
| `POTENTIAL` | >= 0.30 | LUB 2 |
| `LEGITIMATE` | < 0.30 | I <= 1 |

Domena z wieloma umiarkowanie podejrzanymi sygnałami (wysoka liczba pozytywnych cech) może być eskalowana, nawet jeśli jej wynik końcowy jest poniżej progu — i odwrotnie. Czyni to klasyfikację bardziej odporną na przypadki brzegowe.

---

### 4.6 Weryfikacja Zewnętrzna — `src/external_check.py`

**Klasa**: `ExternalVerifier`

Przeprowadza walidację krzyżową podejrzanych domen względem trzech zewnętrznych baz zagrożeń. Wszystkie operacje są indywidualnie ograniczone przez instancje `RateLimiter` z metodą okna przesuwnego.

#### `RateLimiter` — ogranicznik szybkości

Wątkobezpieczne okno przesuwne zaimplementowane na `collections.deque` i `threading.Lock`.

- `acquire()` — nieblokujące; zwraca `True` jeśli wolny slot jest dostępny w oknie 60 sekund.
- `wait_and_acquire(timeout=30)` — blokujące; odpytuje co 0.5s do momentu pojawienia się slotu lub przekroczenia limitu czasu. Używane dla domen `HIGHLY-SUSPICIOUS` — gwarantuje że sprawdzenie zawsze zostanie wykonane.

#### Google Safe Browsing API v4
- Endpoint: `POST https://safebrowsing.googleapis.com/v4/threatMatches:find`
- Uwierzytelnianie: klucz API jako parametr zapytania
- Typy zagrożeń: `MALWARE`, `SOCIAL_ENGINEERING`, `UNWANTED_SOFTWARE`, `POTENTIALLY_HARMFUL_APPLICATION`
- Przesyłane warianty: zarówno `http://domena` jak i `https://domena`
- Limit: 100 zapytań/min

#### VirusTotal API v3
- Endpoint: `GET https://www.virustotal.com/api/v3/domains/{domena}`
- Uwierzytelnianie: nagłówek `x-apikey`
- Wyodrębniane dane: liczba silników oznaczających domenę jako `malicious` lub `suspicious`
- Limit: 4 zapytań/min (darmowy poziom)

#### URLhaus API (abuse.ch)
- Endpoint: `POST https://urlhaus-api.abuse.ch/v1/host/`
- Ładunek: `{host: domena}`
- Brak wymaganego klucza API dla podstawowych zapytań
- Oznaczenie: `"blacklisted": "yes"` w odpowiedzi JSON
- Limit: 20 zapytań/min

#### WHOIS (wiek domeny)
- Biblioteka: `python-whois`
- Wyodrębniane pole: `creation_date` — wiek domeny w dniach
- Limit: 10 zapytań/min

**Asynchroniczne wykonanie w pipeline**: Sprawdzenia zewnętrzne są uruchamiane w oddzielnych wątkach (przez `ThreadPoolExecutor`) po już zapisaniu domeny do bazy — dzięki czemu nie blokują głównego strumienia przetwarzania. Wyniki zwrotne aktualizują istniejący wpis w bazie przez `db.update_external_flags()`.

---

### 4.7 Warstwa Bazy Danych — `src/database.py`

**Klasa**: `Database`

Warstwa persystencji oparta na SQLite — zero konfiguracji, jeden plik bazy danych. Plik jest automatycznie tworzony pod ścieżką `data/phishing_detector.db`.

**Kluczowe metody:**

| Metoda | Opis |
|---|---|
| `insert_detection(detection)` | Wstawia nowy rekord wykrycia. Serializuje `prefilter_signals` (lista) i `features` (słownik) jako JSON. Zwraca ID wiersza. |
| `get_recent_detections(limit, risk_level)` | Zwraca N najnowszych wykryć, opcjonalnie filtrując po poziomie ryzyka. |
| `get_unflagged_historical_detections(hours_from, hours_to, limit)` | Używana przez tryb recheck. Zwraca domeny `SUSPICIOUS`/`HIGHLY-SUSPICIOUS` z określonego okna historycznego, które nie zostały oznaczone przez żadne zewnętrzne API. Sortowanie po `ml_probability DESC`. |
| `update_external_flags(domain_id, ...)` | Aktualizuje kolumny flag GSB/VT/URLhaus dla istniejącego rekordu. |
| `get_statistics()` | Zwraca zbiorcze liczby: łączne wykrycia, liczba phishingowych, podział wg poziomów ryzyka. |
| `export_csv(filepath)` | Eksportuje wszystkie rekordy do pliku CSV. |

Połączenie jest inicjalizowane z `check_same_thread=False` dla bezpiecznego dostępu z wątków roboczych w asynchronicznej puli zewnętrznych sprawdzeń.

---

### 4.8 Moduł Raportowania — `src/reporter.py`

**Klasa**: `Reporter`

Zarządza całą komunikacją z użytkownikiem: sformatowane alerty w konsoli, podsumowania sesji oraz eksport raportów.

**Konfiguracja logowania** (`setup_logging()`):
- `RotatingFileHandler`: 10 MB na plik, 5 plików archiwalnych, ścieżka `logs/phishing_detector.log`, poziom DEBUG.
- `StreamHandler`: poziom INFO dla wyjścia w konsoli.
- Oba handlery dołączają się do nadrzędnego loggera `phishing_detector`.

**Format alertu w konsoli** (z kolorowaniem ANSI przez `colorama`):
```
[2026-06-12 10:15:32] HIGHLY-SUSPICIOUS | secure-login-paypal.xyz
  |-- Marka: paypal, login
  |-- Heurystyka: 85/100 | ML: 0.9421 | Wynik końcowy: 0.9053
  |-- Wystawca certyfikatu: Let's Encrypt
  |-- GSB: oznaczone | VT: 3 silniki | URLhaus: czyste
  |-- Wiek domeny: 2 dni
  `-- Sygnały: suspicious_kw=login, risky_tld=.xyz
```

**Mapowanie kolorów**:
- `HIGHLY-SUSPICIOUS` → Pogrubiona Czerwień
- `SUSPICIOUS` → Jasna Czerwień
- `LIKELY` → Jasny Żółty
- `POTENTIAL` → Żółty
- `LEGITIMATE` → Zielony

Domeny `HIGHLY-SUSPICIOUS` są dodatkowo dopisywane do pliku `reports/high_risk_domains.txt` (wątkobezpieczne przez `threading.Lock`). Metody `export_json()` i `export_csv()` tworzą raporty z sygnaturą czasową w katalogu `reports/`.

---

### 4.9 Przygotowanie Danych — `ml/prepare_dataset.py`

Buduje oznaczony zestaw danych treningowych z wielu zewnętrznych źródeł i oblicza 22-wymiarowy wektor cech dla każdej domeny.

#### Źródła domen phishingowych (priorytet malejący)

| Źródło | Funkcja | Opis |
|---|---|---|
| PhishTank | `download_phishtank_domains()` | Główna baza phishingu; plik CSV/gzip z aktywnymi URL |
| OpenPhish | `download_openphish_domains()` | Uzupełniający feed (darmowy poziom, ~12h aktualizacje) |
| URLhaus | `download_urlhaus_domains()` | Feed malware/phishing abuse.ch; tylko `online`/`unknown` |
| Syntetyczne | `_generate_synthetic_phishing()` | Fallback lokalny; 6 wzorców ataków |

**Wzorce syntetyczne:**
- `typosquat` — losowa mutacja jednego znaku w nazwie marki.
- `keyword_stuff` — marka + separator + słowo kluczowe (lub odwrotnie).
- `subdomain_abuse` — marka jako subdomena losowego SLD.
- `random_dga` — 12–22 losowych znaków alfanumerycznych na ryzykownym TLD.
- `hyphen_heavy` — trzy komponenty połączone myślnikami.
- `combo` — marka + dwa podejrzane słowa kluczowe.

#### Źródła domen legitymacyjnych

| Źródło | Udział | Opis |
|---|---|---|
| Tranco Top 1M | 50% | Ranking stron wg popularności; legalne domeny popularnych serwisów |
| Cisco Umbrella | ~17% | Dywersyfikacja danych — inny dostawca rankingu popularności |
| Techniczne legitymacyjne | ~33% | Generowane domeny chmurowe (UUID, geo-shard, multi-env, semver) |

**Techniczne legitymacyjne** generowane wzorce obejmują: `<keyword>-<UUID>.azure-api.net`, `api-kafka.us-east-1.amazonaws.com`, `auth.staging.<app>.workers.dev` — realistyczne wzorce CI/CD i PaaS zapobiegające fałszywym pozytywom dla legalnej infrastruktury.

#### Kolejność przetwarzania

1. **Pobieranie danych** ze wszystkich dostępnych zewnętrznych źródeł.
2. **Deduplikacja między klasami** — usunięcie domen pojawiających się zarówno w zbiorze phishingowym, jak i legitymacyjnym (zachowane w zbiorze phishingowym jako podejście konserwatywne).
3. **Ekstrakcja cech** — `extract_features(domena, cert_info={}, pf_result)` dla każdej domeny. Brak cert_info → cechy certyfikatu = 0 podczas treningu offline.
4. **Walidacja jakości cech** — ostrzeżenie dla kolumn z prawie zerową wariancją (std < 0.01), log proporcji klas.
5. **Zapis** do `ml/datasets/training_data.csv`.

---

### 4.10 Trening Modelu ML — `ml/train_model.py`

Trenuje stacking ensemble i serializuje go do `ml/model.pkl`.

#### Pełny potok treningu (`train()`)

```
1. _load_and_prepare()
   |── Wczytanie training_data.csv
   |── Walidacja kolumn cech (brakujące wypełniane 0)
   └── Stratyfikowany podział 80/20 (random_state=42)

2. _apply_smoteenn()
   |── SMOTEENN WYŁĄCZNIE na zbiorze treningowym (bez wycieku danych)
   └── Pomijane jeśli klasy są już zbalansowane (<10% nierównowagi)

3. _build_stacking_ensemble()
   |── _tune_xgboost_optuna(50 prób) — XGBoost
   |── _tune_rf_optuna(25 prób) — Random Forest
   |── _tune_lgbm_optuna(25 prób) — LightGBM (jeśli zainstalowany)
   └── StackingClassifier.fit() z meta-klasyfikatorem LR

4. _evaluate_model()
   |── classification_report (precyzja, recall, F1)
   |── macierz pomyłek (TN, FP, FN, TP)
   |── ROC-AUC + Average Precision (PR-AUC)
   |── Optymalny próg przez krzywą Precision-Recall
   |── 5-krotna walidacja krzyżowa
   └── Ważność cech XGBoost (top 10)

5. _generate_shap_report()
   └── SHAP TreeExplainer na modelu XGBoost; zapis shap_summary.png

6. joblib.dump(model, config.MODEL_PATH)
   joblib.dump(active_features, features_path)
```

#### Optuna — Bayesowskie Strojenie Hiperparametrów

Optuna używa **Tree-Parzen Estimator (TPE)** — algorytmu optymalizacji bayesowskiej, który modeluje przestrzeń hiperparametrów probabilistycznie i preferencyjnie próbkuje z obszarów o wysokiej wydajności. Znacznie przewyższa losowe przeszukiwanie przy tym samym budżecie prób.

Ustawienia dla każdego modelu:
- Optymalizacja: `direction="maximize"`, `scoring="roc_auc"`
- Reprodukowalność: `TPESampler(seed=42)`
- Walidacja wewnątrz każdej próby: 4-krotna `StratifiedKFold`

#### Przestrzenie poszukiwań hiperparametrów

**XGBoost (50 prób Optuna):**
- `max_depth` [3–7], `learning_rate` [0.01–0.3 log-skala], `n_estimators` [100–500]
- `min_child_weight` [1–7], `subsample` [0.6–1.0], `colsample_bytree` [0.6–1.0]
- `gamma` [0.0–2.0], `reg_alpha` [0.001–2.0 log], `reg_lambda` [0.5–5.0]

**Random Forest (25 prób):**
- `n_estimators` [100–500], `max_depth` [5–30]
- `min_samples_split` [2–10], `min_samples_leaf` [1–5]
- `max_features` [sqrt/log2/None], `class_weight` [balanced/None]

**LightGBM (25 prób):**
- `n_estimators`, `max_depth`, `learning_rate`, `num_leaves`, `min_child_samples`
- `subsample`, `colsample_bytree`, `reg_alpha`, `reg_lambda`

#### Architektura Stacking Ensemble

```
Warstwa 0 — Klasyfikatory bazowe (różne algorytmy):
  XGBoost          Random Forest      LightGBM
 (gradient         (bagging,          (histogram
  boosting)         bootstrap)         GBDT, szybki)
     |                  |                  |
  P(phish|x)        P(phish|x)        P(phish|x)
     `------------------+-----------------'
                        |
                        v  [p_xgb, p_rf, p_lgbm]
               Warstwa 1 — Meta-klasyfikator:
               Logistic Regression (skalibrowane prawdopodobieństwo)
                        |
                        v
               Końcowe prawdopodobieństwo ML
```

**Dlaczego stacking?**
- **Różnorodność**: XGBoost (boosting na residuach), Random Forest (bagging z niezależnymi drzewami), LightGBM (liść-po-liściu GBDT) uchwycają różne aspekty przestrzeni cech.
- **Kalibracja**: Regresja logistyczna produkuje dobrze skalibrowane prawdopodobieństwa, kluczowe dla formuły fuzji hybrydowej.
- **Zapobieganie wyciekowi danych**: scikit-learn `StackingClassifier` używa predykcji out-of-fold podczas treningu meta-klasyfikatora — zapobiega to zapamiętywaniu etykiet treningowych przez modele bazowe.

`passthrough=False` jest parametrem krytycznym: meta-LR widzi TYLKO wektory prawdopodobieństw z modeli bazowych, nie surowe cechy. Wymusza to naukę optymalnych wag kombinacji.

#### SMOTEENN — Balansowanie Klas

Domeny phishingowe są drastycznie rzadsze niż legitymacyjne w prawdziwych logach CT. SMOTEENN rozwiązuje ten problem dwuetapowo:

**SMOTE** (Synthetic Minority Over-sampling Technique): Generuje syntetyczne przykłady phishingowe przez interpolację w przestrzeni cech między istniejącymi próbkami klasy mniejszościowej. Dla każdej próbki klasy mniejszościowej wybierani są k najbliższych sąsiadów z tej samej klasy; nowe syntetyczne punkty są tworzone na odcinkach łączących.

**ENN** (Edited Nearest Neighbors): Po oversamplingu, ENN usuwa próbki (z obu klas), których etykiety klas nie zgadzają się z większością ich k najbliższych sąsiadów — czyści to zaszumione przykłady brzegowe.

SMOTEENN jest stosowany **wyłącznie do zbioru treningowego**. Zbiór testowy pozostaje nienaruszony.

---

### 4.11 Główny Orkiestrator — `main.py`

Łączy wszystkie moduły i zarządza cyklem życia aplikacji.

#### `build_pipeline(classifier, db, reporter)` — fabryka potoku

Zwraca domknięcie `pipeline(domain, cert_info)` implementujące pełny potok przetwarzania na domenę:

```
Krok 1: prefilter_domain(domain, cert_info)
         ↓ None → porzucenie (nie podejrzana)
Krok 2: extract_features(domain, cert_info, pf_result) → słownik 22 cech
Krok 3: classifier.classify(features) → risk_level, final_score, ml_probability
         ↓ risk_level < POTENTIAL → porzucenie
Krok 4: Zbieranie dopasowanych marek z pf_result
Krok 5: Budowanie słownika detection
Krok 6: db.insert_detection(detection) → domain_id
Krok 7: reporter.add_detection(detection) → alert w konsoli
Krok 8: JEŚLI risk_level in (SUSPICIOUS, HIGHLY-SUSPICIOUS):
           executor.submit(_run_external_and_update, ..., priority=...)
```

`ThreadPoolExecutor` i `pending_queue` są eksponowane jako atrybuty domknięcia, aby `run_stream()` mógł wywołać `executor.shutdown(wait=True)` podczas czystego zamykania.

#### `run_recheck(hours_from, hours_to)` — automatyczna pętla zwrotna

1. Odpytuje `db.get_unflagged_historical_detections(hours_from, hours_to, limit=100)`.
2. Dla każdej domeny: wywołuje `verify_external(domain)` synchronicznie.
3. Wyświetla status weryfikacji.
4. Jeśli którekolwiek API teraz oznacza domenę: aktualizuje bazę danych i liczy jako "sukces walidacji" — potwierdzenie wykrycia zero-day.

---

## 5. Przepływ Danych

### 5.1 Potok Czasu Rzeczywistego

```
WebSocket CertStream
        |
        v
CertstreamListener._on_message()
        |
        +-- Ekstrahuje FQDN z leaf_cert.all_domains
        +-- Usuwa prefix wildcard (*.)
        `-- dla każdej domeny → pipeline(domain, cert_info)
                |
                v
        DomainPrefilter.prefilter(domain, cert_info)
                |
          Biała lista? TAK → None (porzuć)
                |  NIE
          Sprawdzenia markowe (Aho-Corasick, Levenshtein, homoglify, subdomeny)
                |
          Wystawca marki dopasowany? TAK → None (legalna)
                |  NIE
          Wynik ogólnej podejrzliwości >= 3? NIE → None (porzuć)
                |  TAK
                v
        FeatureExtractor.extract() → 22-wymiarowy wektor
                |
                v
        PhishingClassifier.classify()
          |-- heuristic_score() → h_score, pos_count
          |-- model.predict_proba(X) → ml_prob
          |-- JEŚLI reputable_issuer: ml_prob *= 0.2
          |-- final_score = 0.4*(h_score/100) + 0.6*ml_prob
          `-- categorize_risk() → risk_level
                |
          risk_level < POTENTIAL? → porzuć
                |
                v
        db.insert_detection() + reporter.add_detection()
                |
          risk_level in (SUSPICIOUS, HIGHLY-SUSPICIOUS)?
                |  TAK
                v
        ThreadPoolExecutor.submit(_run_external_and_update)  [async]
                |
                v
        ExternalVerifier.verify()
          |-- GSB API  (100 zapytań/min)
          |-- VT API   (4 zapytania/min)
          |-- URLhaus  (20 zapytań/min)
          `-- WHOIS    (10 zapytań/min)
                |
                v
        db.update_external_flags(domain_id, ...)
```

### 5.2 Potok Treningu Offline

```
Zewnętrzne źródła               Lokalna generacja
-------------------             -----------------
PhishTank (.csv.gz)             Syntetyczny phishing (fallback)
OpenPhish (feed.txt) -------->  Techniczne legitymacyjne
URLhaus (JSON API)
Tranco Top 1M
Cisco Umbrella
        |
        v
prepare_dataset.py
  |-- _deduplicate_classes()
  |-- dla każdej domeny: extract_features(domain, cert_info={})
  `-- _validate_features()
        |
        v
ml/datasets/training_data.csv
        |
        v
train_model.py
  |-- train_test_split(stratify=y, test_size=0.2)
  |-- SMOTEENN(X_train, y_train)  [TYLKO zbiór treningowy]
  |-- _tune_xgboost_optuna(50 prób)
  |-- _tune_rf_optuna(25 prób)
  |-- _tune_lgbm_optuna(25 prób)
  |-- StackingClassifier.fit()
  |-- _evaluate_model()
  |-- _generate_shap_report()
  `-- joblib.dump(model) + joblib.dump(active_features)
        |
        v
ml/model.pkl  +  ml/active_features.pkl
```

---

## 6. System Uczenia Maszynowego

### 6.1 Wektor Cech (22 wymiary)

Patrz szczegółowy opis w Sekcji 4.4. Wektor celowo łączy **binarne flagi** (F2–F6, F8) i **ciągłe wartości zmiennoprzecinkowe** (F1, F7, domain_length, wskaźniki). Ta heterogeniczność jest dobrze dopasowana do modeli opartych na drzewach.

### 6.2 Stacking Ensemble

System używa **uogólnionego stackingu** (Wolpert, 1992). Kluczowe zalety:
- **Różnorodność**: Trzy algorytmy o fundamentalnie różnych strategiach uczenia.
- **Kalibracja**: Regresja logistyczna jako meta-klasyfikator produkuje dobrze skalibrowane prawdopodobieństwa.
- **Zapobieganie wyciekowi**: Out-of-fold predictions gwarantują uczciwy trening meta-warstwy.

### 6.3 Heurystyczny Silnik Oceniania

Heurystyczny silnik pełni dwie funkcje:
1. **Interpretowalność** — daje analitykom bezpośredni wgląd w to, dlaczego domena została oznaczona.
2. **Fallback** — system działa w trybie tylko-heurystycznym, gdy model ML nie jest dostępny.

### 6.4 Fuzja Hybrydowa

```
final_score = 0.4 × (h_score / 100) + 0.6 × ml_probability
```

Wyższy udział ML (0.6) odzwierciedla wyższą dokładność modelu stacking ensemble w uchwytywaniu złożonych wzorców nieliniowych. Komponent heurystyczny (0.4) zakotwicza wynik w interpretowalnych regułach.

---

## 7. Integracja z Zewnętrznymi API

Zewnętrzne sprawdzenia są wykonywane **asynchronicznie** w oddzielnych wątkach (przez `ThreadPoolExecutor`), aby nie blokować głównego strumienia przetwarzania CT logs. Wyniki aktualizują istniejący rekord w bazie danych.

| API | Endpoint | Limit | Priorytet |
|---|---|---|---|
| Google Safe Browsing v4 | `safebrowsing.googleapis.com` | 100 zapytań/min | Standardowy |
| VirusTotal v3 | `virustotal.com/api/v3` | 4 zapytania/min | Standardowy |
| URLhaus (abuse.ch) | `urlhaus-api.abuse.ch/v1` | 20 zapytań/min | Standardowy |
| WHOIS | Biblioteka `python-whois` | 10 zapytań/min | Opcjonalny |

Dla domen `HIGHLY-SUSPICIOUS`: stosowana jest metoda `wait_and_acquire()` — sprawdzenie jest **gwarantowane** (blokuje do 30s w oczekiwaniu na wolny slot). Dla domen `SUSPICIOUS`: stosowana jest metoda `acquire()` — jeśli limit jest wyczerpany, sprawdzenie jest **pominięte** dla tej domeny.

---

## 8. Schemat Bazy Danych

```sql
CREATE TABLE detected_domains (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    domain            TEXT NOT NULL,
    detected_at       TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    matched_brand     TEXT,              -- Nazwy marek oddzielone przecinkami
    heuristic_score   REAL,              -- Surowy wynik heurystyczny 0–100
    ml_probability    REAL,              -- 0.0–1.0 (-1.0 jeśli brak modelu ML)
    final_score       REAL,              -- Wynik końcowy po fuzji
    risk_level        TEXT,              -- LEGITIMATE/POTENTIAL/LIKELY/SUSPICIOUS/HIGHLY-SUSPICIOUS
    is_phishing       BOOLEAN,           -- 1 jeśli SUSPICIOUS lub HIGHLY-SUSPICIOUS
    gsb_flagged       BOOLEAN DEFAULT 0, -- Oznaczony przez Google Safe Browsing
    vt_flagged        BOOLEAN DEFAULT 0, -- Oznaczony przez VirusTotal
    vt_malicious_count INTEGER DEFAULT 0,-- Liczba silników VT oznaczających jako malicious
    urlhaus_flagged   BOOLEAN DEFAULT 0, -- Na czarnej liście URLhaus
    domain_age_days   INTEGER DEFAULT -1,-- Wiek domeny w dniach (-1 jeśli nieznany)
    cert_issuer       TEXT,              -- issuer_o z cert_info
    cert_validity_days INTEGER,          -- Ważność certyfikatu SSL w dniach
    prefilter_signals TEXT,              -- Tablica JSON sygnałów z prefiltru
    features_json     TEXT               -- Obiekt JSON pełnego wektora 22 cech
);

-- Indeksy dla wydajności zapytań
CREATE INDEX idx_risk     ON detected_domains(risk_level);
CREATE INDEX idx_date     ON detected_domains(detected_at);
CREATE INDEX idx_phishing ON detected_domains(is_phishing);
CREATE INDEX idx_domain   ON detected_domains(domain);
```

---

## 9. Ograniczenia i Dalszy Rozwój

### 9.1 Aktualne Ograniczenia

**1. Analiza tylko domeny**

System analizuje wyłącznie ciąg domeny i metadane certyfikatu. Nie może zweryfikować, czy domena faktycznie serwuje stronę phishingową. Syntaktycznie podejrzana domena może być zarejestrowana dla legalnych celów (np. środowisko testowe badacza bezpieczeństwa, slug pipeline CI/CD).

**2. Szum infrastrukturalny**

Natywne konwencje nazewnicze cloud (identyfikatory UUID w subdomenach, wysokoentropijne identyfikatory, techniczne słowa kluczowe `auth`, `api`, `update`) dzielą wiele cech leksykalnych z domenami phishingowymi. Znaczna część wysoko punktowanych domen reprezentuje "techniczny szum", który model nie może odróżnić od stron phishingowych widocznych dla użytkownika — jedynie na podstawie analizy nazwy domeny.

**3. Nierównowaga klas w produkcji**

Mimo balansowania SMOTEENN, rzeczywisty stosunek legitymacyjnych do phishingowych wpisów CT jest dramatycznie wyższy niż w danych treningowych, co oznacza, że recall produkcyjny będzie niższy niż metryki walidacyjne sugerują.

**4. Statyczna lista marek**

`MONITORED_BRANDS` wymaga ręcznej aktualizacji. Nowe marki atakowane przez phisherów mogą zostać pominięte.

**5. Zależność od CertStream**

System wymaga działającego połączenia CertStream. Domyślna konfiguracja wskazuje na `ws://localhost:8080/`, wymagając własnej instancji CertStream.

### 9.2 Proponowane Przyszłe Rozszerzenia

- **Moduł aktywnego sondowania**: Dla domen wysokiego ryzyka, przeprowadzanie rozwiązywania DNS i analizy treści HTTP (wykrywanie formularzy, rozpoznawanie stron logowania) w celu potwierdzenia aktywnych stron phishingowych.
- **Analiza treści NLP**: Analiza tytułów stron i metadanych pobranych przez HTTP dla poprawy dokładności.
- **Strumieniowe aktualizacje modelu**: Implementacja uczenia online do aktualizacji wag modelu w miarę walidacji nowych potwierdzonych przykładów phishingowych przez zewnętrzne API.
- **Wzbogacenie WHOIS**: Dodanie danych rejestratora i informacji ASN jako dodatkowych cech.
- **Wykrywanie grafowe**: Modelowanie relacji między domenami dzielącymi ten sam adres IP, rejestratora lub wystawcę certyfikatu w celu wykrywania klastrów infrastruktury phishingowej.
- **Dynamiczna lista marek**: Automatyczne aktualizowanie listy monitorowanych marek na podstawie trendów w danych PhishTank/OpenPhish.
