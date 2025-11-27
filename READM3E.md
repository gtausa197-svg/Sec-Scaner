# SecScanner - Professional Security Reconnaissance Tool

🔍 Професійний інструмент для сканування безпеки з пасивною та активною розвідкою.

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Python](https://img.shields.io/badge/python-3.8%2B-blue)

## ✨ Особливості

### 🎯 Пасивне Сканування (як в Amass)
- **Certificate Transparency Logs** - crt.sh, Certspotter
- **DNS Бази Даних** - VirusTotal, SecurityTrails, HackerTarget, RapidDNS
- **Пошукові Системи** - Google, Bing, DuckDuckGo dorking
- **Веб-Архіви** - Wayback Machine для історичних даних

### ⚡ Активне Сканування
- **DNS Brute-Forcing** - Async багатопотокове сканування
- **Wildcard Детекція** - Автоматична фільтрація хибних результатів
- **Permutation Generation** - dev-, staging-, prod- варіації
- **Directory Fuzzing** - HTTP сканування директорій та файлів

### 🎨 Красивий Консольний Інтерфейс
- ASCII арт банер
- Кольоровий вивід (Rich library)
- Таблиці з результатами
- Real-time прогрес бари
- Live статистика сканування

### 💾 Експорт Даних
- SQLite база даних
- CSV експорт
- JSON формат
- Статистика та звіти

## 📦 Встановлення

### Вимоги
- Python 3.8 або новіший
- pip

### Швидке встановлення

```bash
# Клонувати або завантажити проект
cd security_tool

# Створити віртуальне середовище (рекомендовано)
python -m venv venv

# Активувати віртуальне середовище
# Windows:
venv\Scripts\activate
# Linux/Mac:
source venv/bin/activate

# Встановити залежності
pip install -r requirements.txt
```

## 🚀 Використання

### Базові команди

```bash
# Пасивне сканування субдоменів
python main.py -d example.com -m passive

# Активне сканування субдоменів
python main.py -d example.com -m active

# Повне сканування (пасивне + активне)
python main.py -d example.com -m full

# Сканування директорій
python main.py -u https://example.com -m directory
```

### Розширені опції

```bash
# З власним wordlist
python main.py -d example.com -m active -w custom_wordlist.txt

# З генерацією permutations
python main.py -d example.com -m active --permutations

# Експорт у CSV
python main.py -d example.com -m passive -o results.csv --format csv

# Експорт у JSON
python main.py -d example.com -m full -o results.json --format json

# Без верифікації (швидше)
python main.py -d example.com -m passive --no-verify

# Тихий режим
python main.py -d example.com -m active --quiet
```

## 🔑 API Ключі (Опційно)

Для додаткових можливостей пасивного сканування створіть файл `.env`:

```env
VIRUSTOTAL_API_KEY=your_key_here
SECURITYTRAILS_API_KEY=your_key_here
SHODAN_API_KEY=your_key_here
```

Або додайте їх у `config.yaml`:

```yaml
api_keys:
  virustotal: "your_key_here"
  securitytrails: "your_key_here"
  shodan: "your_key_here"
```

**Примітка**: Інструмент працює без API ключів, але з обмеженими можливостями пасивного сканування.

## 📊 Приклади Виводу

### Пасивне Сканування
```
╔════════════════════════════════════════════════════════╗
║   ____            ____                                 ║
║  / ___|  ___  ___/ ___|  ___ __ _ _ __  _ __   ___ _  ║
║  \___ \ / _ \/ __\___ \ / __/ _` | '_ \| '_ \ / _ \ | ║
║   ___) |  __/ (___) | | (_| (_| | | | | | | |  __/ |  ║
║  |____/ \___|\___|____/  \___\__,_|_| |_|_| |_|\___|_| ║
╚════════════════════════════════════════════════════════╝

✓ Found 45 subdomains from crt.sh
✓ Found 23 subdomains from HackerTarget
✓ Found 67 subdomains from Wayback Machine
✓ Total unique subdomains found: 89
```

### Таблиця Результатів
```
┌────┬─────────────────────────┬────────────────┬──────────────────────┬──────────┐
│ #  │ Subdomain               │ IP Address     │ Source               │ Status   │
├────┼─────────────────────────┼────────────────┼──────────────────────┼──────────┤
│ 1  │ www.example.com         │ 93.184.216.34  │ cert_transparency    │ ✓ Active │
│ 2  │ mail.example.com        │ 93.184.216.35  │ dns_database         │ ✓ Active │
│ 3  │ api.example.com         │ 93.184.216.36  │ web_archive          │ ✓ Active │
└────┴─────────────────────────┴────────────────┴──────────────────────┴──────────┘
```

## 🛠️ Конфігурація

Налаштуйте `config.yaml` для зміни параметрів:

```yaml
scanner:
  max_workers: 50
  dns_timeout: 5
  http_timeout: 10
  
  subdomain:
    wordlist: "wordlists/subdomains-top1000.txt"
    verify_alive: true
    check_wildcard: true
```

## 📁 Структура Проекту

```
security_tool/
├── main.py                 # Головний файл
├── config.py              # Конфігурація
├── logger.py              # Логування
├── console_ui.py          # Консольний UI
├── database.py            # База даних
├── utils.py               # Утиліти
├── validators.py          # Валідатори
├── passive_recon/         # Пасивне сканування
│   ├── cert_transparency.py
│   ├── dns_databases.py
│   ├── search_engines.py
│   ├── web_archives.py
│   └── aggregator.py
├── active_recon/          # Активне сканування
│   ├── subdomain_scanner.py
│   └── directory_scanner.py
├── wordlists/             # Словники
│   ├── subdomains-top1000.txt
│   └── directories-common.txt
├── config.yaml            # Конфігурація
├── requirements.txt       # Залежності
└── README.md             # Документація
```

## ⚠️ Правові Застереження

**ВАЖЛИВО**: Цей інструмент призначений ТІЛЬКИ для легального тестування безпеки.

- ✅ Використовуйте ЛИШЕ на власних системах
- ✅ Отримайте письмовий дозвіл перед тестуванням сторонніх систем
- ❌ НЕ використовуйте для несанкціонованого доступу
- ❌ Автори НЕ несуть відповідальності за неправомірне використання

## 🤝 Внесок

Вітаємо внески! Створюйте issues та pull requests.

## 📝 Ліцензія

MIT License - використовуйте вільно з відповідальністю.

## 🙏 Подяки

Натхнення взято з:
- Amass
- Subfinder
- Gobuster
- Sublist3r

---

**Зроблено з ❤️ для спільноти кібербезпеки**
