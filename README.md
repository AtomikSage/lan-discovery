# LAN Discovery

Discovery of devices on the local network. Web interface on localhost.

Two implementations: **Python** (`python/`) and **Rust** single-exe (`rust/`, see Releases).

## Features
- parallel subnet ping (up to /22), the subnet is detected automatically;
- for each device: IP, hostname, MAC address (ARP), vendor by OUI, response time;
- progress bar and live log;
- **auto-shutdown**: close the tab - the process terminates itself after ~15 seconds.

## Run

### Python (`python/`)
Pure Python, no dependencies. `Запуск.bat` or double-click `lan_discovery.py` - the browser opens at http://localhost:5011.

### Rust (`rust/`)
Download `lan_discovery.exe` from Releases (or build with `cargo build --release`) and double-click it - the browser opens at http://localhost:5017. No dependencies.

---

# LAN Discovery

Обнаружение устройств в локальной сети. Веб-интерфейс на localhost.

Две реализации: **Python** (`python/`) и **Rust** одним exe (`rust/`, см. Releases).

## Возможности
- параллельный ping подсети (до /22), своя подсеть определяется автоматически;
- для каждого устройства: IP, имя хоста, MAC-адрес (ARP), производитель по OUI, время отклика;
- прогресс-бар и живой лог;
- **автовыключение**: закрыли вкладку - процесс сам завершается через ~15 секунд.

## Запуск

### Python (`python/`)
Чистый Python, без зависимостей. `Запуск.bat` или двойной клик по `lan_discovery.py` - откроется браузер (http://localhost:5011).

### Rust (`rust/`)
Скачайте `lan_discovery.exe` из Releases (или сберите `cargo build --release`) и запустите двойным кликом - откроется браузер на http://localhost:5017. Без зависимостей.
