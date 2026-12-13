# Харнес «Тихого порта»

Тесты запускаются в Linux-контейнерах. Изменений в Windows не требуется. Рабочий контейнер и пользовательские тома для теста не нужны.

## Карта проекта

| Где | За что отвечает |
| --- | --- |
| `quiet_port/main.py` | Точка входа Uvicorn |
| `quiet_port/api/` | HTTP-граница, валидация, сессия, SSE, маршруты админки |
| `quiet_port/networking/` | OpenVPN, управление туннелем, правила и TCP/UDP-сессии |
| `quiet_port/storage/` | Шифрованное хранилище и формат ZIP |
| `quiet_port/deployment/` | Публикации Docker, проверка портов и генерация Compose через stdin |
| `quiet_port/web/` | HTML, CSS, JS и встроенные GIF-подсказки |
| `Dockerfile`, `.dockerignore`, `compose.yaml` | Сборка и обычный запуск из исходников |
| `harness/compose.yaml` | Изолированный стенд |
| `harness/fixtures/openvpn_lab.py` | Четыре OpenVPN-сервера, временные сертификаты, HTTP и UDP-эхо |
| `harness/tests/check.py` | Проверки хранилища, сети и API |
| `harness/ui/capture.cjs`, `harness/tools/make_help_gifs.py` | Снимки интерфейса и сборка анимаций |
| `.github/workflows/harness.yml` | Тесты в GitHub Actions и публикация при релизном теге |

## Основной прогон

Из корня репозитория:

```powershell
docker compose build gateway
docker compose -f harness/compose.yaml build fixture
docker compose -f harness/compose.yaml up --abort-on-container-exit --exit-code-from check
docker compose -f harness/compose.yaml down
```

Код выхода контейнера **check** должен быть `0`. При штатной остановке тестовый OpenVPN-контейнер может завершиться с `137`; это не результат проверки. При ошибке смотри первый traceback или последнюю строку `PASS` у `check`. Журналы можно получить до очистки командой `docker compose -f harness/compose.yaml logs check gateway fixture`.

Стенд не публикует порты и использует внутреннюю сеть и временные хранилища. Проверяется:

- Профиль с серверным сертификатом без CN подключается напрямую через OpenVPN 3; проверяем вход с паролем, 2FA по TCP, трафик через туннель и отказ при чужом CA.
- Прямой и туннельный TCP/UDP, переключение правил, закрытие UDP и TCP при блокировке или падении туннеля, отсутствие перехода правила на чужой VPN.
- Проверка типов, профилей, портов и привязок, обязательное подтверждение внешнего адреса, отказ в чужом HTTP origin, обновления SSE.
- Целостность зашифрованного тома, неверный пароль, экспорт и импорт на чистом экземпляре.
- Генерация переносимой команды запуска без проекта, постоянный том и локальная админка. Никаких реальных адресов или секретов клиента.

## Интерфейс, скриншоты и GIF

Для снимков используй только отдельный демо-стенд: порт `18485` привязан к `127.0.0.1`, VPN — изолированный тестовый, хранилище — временное. Не снимай рабочую админку. Для захвата нужны Node.js, Playwright и Chromium или Edge; для GIF — Python с Pillow. Зависимости можно хранить локально в `.venv`, без глобальных установок.

```powershell
docker compose -p quiet-port-preview -f harness/compose.yaml -f harness/preview.compose.yaml up -d gateway fixture
$env:NODE_PATH = Join-Path (Get-Location) '.venv/node_modules'
node harness/ui/capture.cjs
.venv/Scripts/python.exe harness/tools/make_help_gifs.py
docker compose -p quiet-port-preview -f harness/compose.yaml -f harness/preview.compose.yaml down
```

Захват проверяет сохранение портов и команду, переключение VPN и видимость подсказок. Скриншоты README и все кадры анимаций имеют размер 1920×1080. Кадры до сборки лежат в игнорируемой `.runtime/docs-capture`. Сами подсказки выводятся из ресурсов приложения, включая неподвижный кадр в режиме уменьшения движения. В этом режиме нажатие «?» или «Проиграть GIF» запускает анимацию. По клику на само изображение GIF открывается крупно в модальном окне. Для отдельной проверки запускай `node harness/ui/capture.cjs --verify-help` на заново созданном превью.

После изменений Docker, VPN, маршрутизации или хранения прогони основной харнес. После изменений интерфейса также проверь демо в браузере. Релизный тег создаётся только после явного согласования владельцем.

Команда применения портов проверяется на Windows без изменения Docker: `./harness/ports-apply.ps1`. Тест отклоняет устаревший ID, чужой проект, том и цель Compose.
