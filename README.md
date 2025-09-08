# Hairex

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)

Hairex — единый консольный мульти‑тул для аудита и тестирования безопасности. Запускается одним файлом `Hairex.py`, включает набор мощных инструментов с красивым интерфейсом и удобным меню выбора по цифрам.

## Возможности
- Port Scanner — быстрый сканер TCP‑портов с экспортом в JSON/CSV
- WiFi Scanner — кроссплатформенный сканер WiFi сетей (Windows/Linux/macOS)
- Subdomain Finder — поиск поддоменов по словарю
- Brute Forcer — перебор паролей для веб‑форм логина
- Packet Sniffer — сниффер трафика (Scapy) с экспортом
- Hash Cracker — перебор хэшей (md5/sha1/sha256/sha512)
- XSS Scanner — базовое тестирование на отражённые XSS
- DirBuster — отдельный бинарник на Go (опционально)

## Установка
```bash
pip install -r requirements.txt
```
Зависимости: `rich`, `requests`, `scapy`, `colorama`, `tqdm`, `beautifulsoup4`, `dnspython`.

Для WiFi Scanner требуется:
- Windows: `netsh`
- Linux: `nmcli`
- macOS: `airport` (`/System/Library/.../airport`)

Scapy требует права администратора/корневые права для сниффинга.

## Запуск
```bash
python Hairex.py
```
Выберите инструмент по номеру. В каждом модуле есть интерактивные подсказки.

## Примеры
### Port Scanner
- Скан порта диапазона 1‑1024, экспорт в CSV: выбрать "Port Scanner" → указать хост, порты `1-1024`, выбрать `csv`.

### WiFi Scanner
- Windows: интерфейс выбирается автоматически через меню, длительность скана в секундах, экспорт в JSON/CSV.

### Subdomain Finder
- Файл словаря: `subdomains.txt` (по строке на поддомен). Выберите экспорт при необходимости.

### Brute Forcer
- URL формы логина и файлы `users.txt`, `passwords.txt`. Результаты — в JSON/CSV.

### Packet Sniffer
- Выбор интерфейса, количество пакетов или бесконечно. Экспорт — JSON/CSV.

### Hash Cracker
- Тип хэша и значение, словарь паролей, экспорт JSON/CSV.

### XSS Scanner
- URL, параметр, стандартные payload‑ы.

## Кроссплатформенность
- Поддерживаются Windows, Linux и macOS
- Для WiFi‑сканирования используются системные утилиты (netsh/nmcli/airport)
- DirBuster доступен как отдельный бинарник на Go (по желанию)

## Авторы
- BengaminButton — `https://benjaminbutton.ru/` — GitHub: `https://github.com/BengaminButton`
- Xillen Killers — `https://xillenkillers.ru/`

## Лицензия
MIT
