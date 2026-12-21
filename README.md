# Net Tools — network control center

All network utilities in one window with a side menu. Web interface on localhost, pure Python with no dependencies.

## Tools
- **DNS test** — checks 20 public DNS servers (ping ×10 + tracert), sets the best one with a single button, restores DHCP;
- **Port scanner** — host/subnet scanning, presets, CSV export;
- **Who is on the network** — devices in the subnet: IP, hostname, MAC, vendor, ping;
- **Wi-Fi analysis** — nearby networks, signal strength, 2.4 GHz channel load;
- **Connection quality** — continuous ping with a live chart: loss, jitter, verdict for gaming/calls;
- **Speed test** — download speed via Cloudflare edge with a progress bar;
- **SSL certificate** — issuer, expiry with days-left warning, SAN, TLS version for any host:port;
- **IP / WHOIS** — IP geolocation and provider, WHOIS for domains and addresses;
- **Wake-on-LAN** — device list, wake-up, availability check.

**Auto-shutdown**: close the tab — the process terminates itself after ~15 seconds.

## Run
`Запуск.bat` or double-click `net_tools.py` → the browser opens (http://localhost:5015).

Standalone versions of each tool: [network-tester](https://github.com/AtomikSage/network-tester), [port-scanner](https://github.com/AtomikSage/port-scanner), [lan-discovery](https://github.com/AtomikSage/lan-discovery), [wifi-analyzer](https://github.com/AtomikSage/wifi-analyzer), [wake-on-lan](https://github.com/AtomikSage/wake-on-lan).

---

# Net Tools — сетевой центр

Все сетевые утилиты в одном окне с боковым меню. Веб-интерфейс на localhost, чистый Python без зависимостей.

## Инструменты
- **DNS-тест** — проверка 20 публичных DNS (ping ×10 + tracert), установка лучшего одной кнопкой, возврат на DHCP;
- **Сканер портов** — хост/подсеть, пресеты, экспорт CSV;
- **Кто в сети** — устройства в подсети: IP, имя, MAC, производитель, пинг;
- **Wi-Fi анализ** — сети вокруг, сигнал, загруженность каналов 2.4 ГГц;
- **Качество канала** — непрерывный ping с живым графиком: потери, джиттер, оценка для игр/звонков;
- **Скорость сети** — download-замер через Cloudflare с прогресс-баром;
- **SSL-сертификат** — издатель, срок действия с предупреждением, SAN, версия TLS;
- **IP / WHOIS** — геолокация и провайдер по IP, WHOIS доменов и адресов;
- **Wake-on-LAN** — список устройств, пробуждение, проверка доступности.

**Автовыключение**: закрыли вкладку — процесс сам завершается через ~15 секунд.

## Запуск
`Запуск.bat` или двойной клик по `net_tools.py` → откроется браузер (http://localhost:5015).

Отдельные версии каждого инструмента: [network-tester](https://github.com/AtomikSage/network-tester), [port-scanner](https://github.com/AtomikSage/port-scanner), [lan-discovery](https://github.com/AtomikSage/lan-discovery), [wifi-analyzer](https://github.com/AtomikSage/wifi-analyzer), [wake-on-lan](https://github.com/AtomikSage/wake-on-lan).
