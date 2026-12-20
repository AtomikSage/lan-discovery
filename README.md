# LAN Discovery

Discovery of devices on the local network. Web interface on localhost, pure Python with no dependencies.

## Features
- parallel subnet ping (up to /22), the subnet is detected automatically;
- for each device: IP, hostname, MAC address (ARP), vendor by OUI, response time;
- progress bar and live log;
- **auto-shutdown**: close the tab — the process terminates itself after ~15 seconds.

## Run
`Запуск.bat` or double-click `lan_discovery.py` → the browser opens (http://localhost:5011).

---

# LAN Discovery

Обнаружение устройств в локальной сети. Веб-интерфейс на localhost, чистый Python без зависимостей.

## Возможности
- параллельный ping подсети (до /22), подсеть определяется автоматически;
- для каждого устройства: IP, имя хоста, MAC-адрес (ARP), производитель по OUI, время отклика;
- прогресс-бар и живой лог;
- **автовыключение**: закрыли вкладку — процесс сам завершается через ~15 секунд.

## Запуск
`Запуск.bat` или двойной клик по `lan_discovery.py` → откроется браузер (http://localhost:5011).
