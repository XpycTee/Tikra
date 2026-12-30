<h1 align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/banners/readme-ru-dark.svg"><img src="docs/assets/banners/readme-ru-light.svg" alt="Tikra — собственный ACME-сервер для центра сертификации MikroTik RouterOS"></picture>
</h1>
<p align="center"><a href="README.md">English</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português (Brasil)</a> · <a href="README.ru.md">Русский</a></p>
<p align="center">
  <a href="https://github.com/XpycTee/Tikra/releases"><img alt="Последний выпуск, включая предварительные" src="https://img.shields.io/github/v/release/XpycTee/Tikra?include_prereleases&style=flat-square"></a>
  <a href="https://github.com/XpycTee/Tikra/actions/workflows/tests.yml"><img alt="Тесты" src="https://img.shields.io/github/actions/workflow/status/XpycTee/Tikra/tests.yml?branch=main&style=flat-square&label=tests"></a>
  <a href="https://github.com/XpycTee/Tikra/pkgs/container/tikra"><img alt="Контейнер GHCR" src="https://img.shields.io/badge/GHCR-xpyctee%2Ftikra-blue?style=flat-square"></a>
  <a href="LICENSE"><img alt="Лицензия MIT" src="https://img.shields.io/badge/license-MIT-green?style=flat-square"></a>
</p>
<p align="center"><a href="https://xpyctee.github.io/Tikra/">Сайт</a> · <a href="https://xpyctee.github.io/Tikra/docs/">Документация</a> · <a href="#быстрый-старт">Быстрый старт</a> · <a href="https://github.com/XpycTee/Tikra/releases">Релизы</a></p>

> При расхождениях приоритет имеет [английский оригинал](README.md).

**Превратите ваш центр сертификации MikroTik RouterOS в ACME-сервер.** Tikra — легковесный ACME-сервер для самостоятельного развёртывания: он автоматизирует выпуск сертификатов, проверяя запросы и передавая CSR существующему CA RouterOS на подпись. ACME-клиенты могут автоматически продлевать сертификаты. Закрытый ключ CA остаётся на RouterOS.

**Протестировано с:** MikroTik RouterOS · Caddy · acme.sh · Proxmox VE · Posh-ACME

## Возможности

<table>
<tr><td><img src="docs/assets/icons/acme.svg" width="32" alt=""> <strong>ACME v2</strong><br>Автоматический выпуск сертификатов стандартными клиентами.</td><td><img src="docs/assets/icons/certificate.svg" width="32" alt=""> <strong>CA RouterOS</strong><br>Подпись существующим центром сертификации.</td></tr>
<tr><td><img src="docs/assets/icons/validation.svg" width="32" alt=""> <strong>Проверка</strong><br>Задания HTTP-01, DNS-01 и TLS-ALPN-01.</td><td><img src="docs/assets/icons/access-control.svg" width="32" alt=""> <strong>Контроль доступа</strong><br>External Account Binding и список разрешённых доменов.</td></tr>
<tr><td><img src="docs/assets/icons/container.svg" width="32" alt=""> <strong>Контейнеры</strong><br>Развёртывание в Docker Compose или контейнере RouterOS.</td><td><img src="docs/assets/icons/https.svg" width="32" alt=""> <strong>HTTPS</strong><br>Прямой HTTPS с ручным или автоматическим получением сертификата.</td></tr>
</table>

## Архитектура

<picture><source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/assets/architecture-ru-mobile-dark.svg"><source media="(max-width: 600px)" srcset="docs/assets/architecture-ru-mobile-light.svg"><source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-ru-dark.svg"><img src="docs/assets/architecture-ru-light.svg" alt="Клиенты ACME подключаются к Tikra; он проверяет запросы и отправляет их на подпись в CA RouterOS"></picture>

## Быстрый старт

1. Установите Docker Compose и подготовьте существующий CA и отдельного пользователя REST по [инструкции по настройке RouterOS](https://xpyctee.github.io/Tikra/docs/routeros/#preparing-routeros). Для установки на сам маршрутизатор используйте **[инструкцию по контейнеру RouterOS](https://xpyctee.github.io/Tikra/docs/install/#mikrotik-container)**.

2. В клоне репозитория скопируйте конфигурацию:

```bash
cp example.env .env
```

3. **До запуска** отредактируйте `.env`. Задайте `TIKRA_BASE_URL=http://acme.example.com:8000` и включите `server.example.com` в `TIKRA_ALLOWED_DOMAINS`. Укажите `TIKRA_MIKROTIK_URL`, `TIKRA_MIKROTIK_USER`, `TIKRA_MIKROTIK_PASSWORD` и `TIKRA_MIKROTIK_SIGNING_CA_NAME` для вашего CA. Замените примеры своими значениями и храните `.env` в секрете.

Если HTTPS-сертификат REST RouterOS подписан частным CA, разместите его публичный сертификат CA (без закрытого ключа) на хосте, например как `./routeros-ca.pem`. В `docker-compose.yml` добавьте монтирование только для чтения в `services.tikra.volumes` рядом с существующим томом данных:

```yaml
    volumes:
      - tikra-data:/data
      - ./routeros-ca.pem:/config/routeros-ca.pem:ro
```

Укажите в `.env` значение `TIKRA_MIKROTIK_TLS_CA_FILE=/config/routeros-ca.pem`; это путь внутри контейнера. Не отключайте проверку TLS. См. [частный CA для REST в Docker Compose](https://xpyctee.github.io/Tikra/docs/routeros/#private-rest-ca-with-docker-compose).

> [!WARNING]
> По умолчанию подпись выполняет RouterOS: нужны адрес, учётные данные REST и существующий CA. Ограничьте отдельного пользователя REST адресом контейнера или хоста Tikra через `address=CONTAINER_IP`, иначе другие хосты смогут использовать его учётные данные. См. [полную инструкцию](https://xpyctee.github.io/Tikra/docs/routeros/#preparing-routeros). Для REST RouterOS используйте HTTPS с проверкой сертификата: HTTP передаёт пароль открытым текстом и допустим только в доверенной тестовой сети. Не используйте отладочный dummy CA в production.

4. Запустите Tikra:

```bash
docker compose up -d
docker compose logs -f tikra
```

5. Для HTTP-стенда направьте в DNS `acme.example.com` на Tikra, а `server.example.com` — на ACME-клиент. Разрешите Tikra доступ к порту 80 клиента для HTTP-01. Адрес каталога: `http://acme.example.com:8000/directory`. Если включён EAB, укажите его учётные данные в клиенте. Устройства, использующие сертификаты, должны доверять CA RouterOS.

Установите acme.sh и освободите порт 80 на клиенте (потребуются права на его открытие). Выпустите сертификат в автономном режиме:

```bash
acme.sh --issue --standalone -d server.example.com --server http://acme.example.com:8000/directory
```

Или используйте встроенный ACME-клиент RouterOS, предварительно обеспечив доступность HTTP-01:

```routeros
/certificate/add-acme name=tikra-test directory-url="http://acme.example.com:8000/directory" domain-names=server.example.com
```

Для HTTPS настройте Tikra или обратный прокси, DNS, доверенный TLS-сертификат и порт 443; задайте `TIKRA_BASE_URL=https://acme.example.com` и используйте `https://acme.example.com/directory`. См. [конфигурацию](https://xpyctee.github.io/Tikra/docs/configuration/) и [процесс ACME](https://xpyctee.github.io/Tikra/docs/acme/).

## Совместимость

- **Протестировано:** [MikroTik RouterOS](https://xpyctee.github.io/Tikra/docs/integrations/routeros/), [Caddy](https://xpyctee.github.io/Tikra/docs/integrations/caddy/), [acme.sh](https://xpyctee.github.io/Tikra/docs/integrations/acme-sh/), [Proxmox VE](https://xpyctee.github.io/Tikra/docs/integrations/proxmox/), [Posh-ACME](https://xpyctee.github.io/Tikra/docs/integrations/posh-acme/).
- **Не проверено:** [Certbot](https://xpyctee.github.io/Tikra/docs/integrations/certbot/), [lego](https://xpyctee.github.io/Tikra/docs/integrations/lego/), Traefik, win-acme. Совместимость не гарантируется.

## Документация

- [Обзор](https://xpyctee.github.io/Tikra/docs/) · [Установка](https://xpyctee.github.io/Tikra/docs/install/) · [Конфигурация](https://xpyctee.github.io/Tikra/docs/configuration/)
- [CA RouterOS](https://xpyctee.github.io/Tikra/docs/routeros/) · [Процесс ACME](https://xpyctee.github.io/Tikra/docs/acme/) · [Интеграции](https://xpyctee.github.io/Tikra/docs/integrations/) · [FAQ](https://xpyctee.github.io/Tikra/docs/faq/)

## Разработка

Создайте виртуальное окружение и настройте `.env` по [CONTRIBUTING.md](CONTRIBUTING.md), затем выполните:

```bash
.venv/bin/python -m tikra
.venv/bin/python -m pytest -q
```

## Участие в проекте

Сообщения об ошибках и pull request приветствуются. Подробности — в [CONTRIBUTING.md](CONTRIBUTING.md).

## Безопасность

Сообщайте об уязвимостях конфиденциально, как описано в [SECURITY.md](SECURITY.md), а не в публичных issues.

## Поддержка

<details>
<summary>Поддержать проект финансово</summary>

- USDT (TON network): `UQCyONkweyRW7xsMdIIIXckyIgJZE4PGMw6l3vthfQ1O6VyD`
- USDT (TRC20 network): `TH6CTQm3Hzuz4mswgDm5Bu5BkScUmp7mjz`
- Gram: `UQCyONkweyRW7xsMdIIIXckyIgJZE4PGMw6l3vthfQ1O6VyD`

Спасибо за поддержку.

</details>

## Лицензия

Проект распространяется по лицензии MIT. Полный текст — в файле [LICENSE](LICENSE).
