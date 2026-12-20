# Net Tools — сетевой центр

Все сетевые утилиты в одном окне с боковым меню. Веб-интерфейс на localhost, чистый Python без зависимостей.

## Инструменты
- **DNS-тест** — проверка 20 публичных DNS (ping ×10 + tracert), установка лучшего одной кнопкой, возврат на DHCP;
- **Сканер портов** — хост/подсеть, пресеты, экспорт CSV;
- **Кто в сети** — устройства в подсети: IP, имя, MAC, производитель, пинг;
- **Wi-Fi анализ** — сети вокруг, сигнал, загруженность каналов 2.4 ГГц;
- **Wake-on-LAN** — список устройств, пробуждение, проверка доступности.

**Автовыключение**: закрыли вкладку — процесс сам завершается через ~15 секунд.

## Запуск
`Запуск.bat` или двойной клик по `net_tools.py` → откроется браузер (http://localhost:5015).

Отдельные версии каждого инструмента: [network-tester](https://github.com/AtomikSage/network-tester), [port-scanner](https://github.com/AtomikSage/port-scanner), [lan-discovery](https://github.com/AtomikSage/lan-discovery), [wifi-analyzer](https://github.com/AtomikSage/wifi-analyzer), [wake-on-lan](https://github.com/AtomikSage/wake-on-lan).
