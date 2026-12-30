<h1 align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/banners/readme-es-dark.svg"><img src="docs/assets/banners/readme-es-light.svg" alt="Tikra — servidor ACME autoalojado para MikroTik RouterOS"></picture>
</h1>
<p align="center"><a href="README.md">English</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português (Brasil)</a> · <a href="README.ru.md">Русский</a></p>
<p align="center">
  <a href="https://github.com/XpycTee/Tikra/releases"><img alt="Última versión, incluidas las preliminares" src="https://img.shields.io/github/v/release/XpycTee/Tikra?include_prereleases&style=flat-square"></a>
  <a href="https://github.com/XpycTee/Tikra/actions/workflows/tests.yml"><img alt="Pruebas" src="https://img.shields.io/github/actions/workflow/status/XpycTee/Tikra/tests.yml?branch=main&style=flat-square&label=tests"></a>
  <a href="https://github.com/XpycTee/Tikra/pkgs/container/tikra"><img alt="Contenedor en GHCR" src="https://img.shields.io/badge/GHCR-xpyctee%2Ftikra-blue?style=flat-square"></a>
  <a href="LICENSE"><img alt="Licencia MIT" src="https://img.shields.io/badge/license-MIT-green?style=flat-square"></a>
</p>
<p align="center"><a href="https://xpyctee.github.io/Tikra/">Sitio web</a> · <a href="https://xpyctee.github.io/Tikra/docs/">Documentación</a> · <a href="#inicio-rápido">Inicio rápido</a> · <a href="https://github.com/XpycTee/Tikra/releases">Versiones</a></p>

> En caso de discrepancia, prevalece la [versión original en inglés](README.md).

**Convierte la autoridad de certificación (CA) de MikroTik RouterOS en un servidor ACME.** Tikra es una autoridad de registro ACME v2 ligera que puedes alojar en tu propia red. Valida las solicitudes de firma de certificados (CSR) y las envía a la CA de RouterOS. Los clientes ACME pueden renovar los certificados automáticamente. La clave privada de la CA permanece en RouterOS.

**Probado con:** MikroTik RouterOS · Caddy · acme.sh · Proxmox VE · Posh-ACME

## Funciones

<table>
<tr><td><img src="docs/assets/icons/acme.svg" width="32" alt=""> <strong>ACME v2</strong><br>Emisión automática de certificados con clientes estándar.</td><td><img src="docs/assets/icons/certificate.svg" width="32" alt=""> <strong>CA de RouterOS</strong><br>Firma con tu autoridad de certificación actual.</td></tr>
<tr><td><img src="docs/assets/icons/validation.svg" width="32" alt=""> <strong>Validación</strong><br>Desafíos HTTP-01, DNS-01 y TLS-ALPN-01.</td><td><img src="docs/assets/icons/access-control.svg" width="32" alt=""> <strong>Control de acceso</strong><br>Vinculación de cuentas externas (EAB) y lista de dominios permitidos.</td></tr>
<tr><td><img src="docs/assets/icons/container.svg" width="32" alt=""> <strong>Contenedores</strong><br>Instalación con Docker Compose o en un contenedor de RouterOS.</td><td><img src="docs/assets/icons/https.svg" width="32" alt=""> <strong>HTTPS</strong><br>HTTPS directo opcional con certificados manuales o automáticos.</td></tr>
</table>

## Arquitectura

<picture><source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/assets/architecture-es-mobile-dark.svg"><source media="(max-width: 600px)" srcset="docs/assets/architecture-es-mobile-light.svg"><source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-es-dark.svg"><img src="docs/assets/architecture-es-light.svg" alt="Tikra valida las solicitudes de los clientes ACME y las envía a la CA de RouterOS para su firma"></picture>

## Inicio rápido

1. Instala Docker Compose y sigue la [guía de configuración de la CA de RouterOS](https://xpyctee.github.io/Tikra/docs/routeros/#preparing-routeros) para preparar la CA existente y crear un usuario exclusivo para la API REST. Para ejecutar Tikra en el propio router, consulta la **[guía de instalación en un contenedor de RouterOS](https://xpyctee.github.io/Tikra/docs/install/#mikrotik-container)**.

2. En la raíz del repositorio clonado, copia la configuración de ejemplo:

```bash
cp example.env .env
```

3. **Antes de iniciar Tikra**, edita `.env`. Define `TIKRA_BASE_URL=http://acme.example.com:8000` e incluye `server.example.com` en `TIKRA_ALLOWED_DOMAINS`. Configura `TIKRA_MIKROTIK_URL`, `TIKRA_MIKROTIK_USER`, `TIKRA_MIKROTIK_PASSWORD` y `TIKRA_MIKROTIK_SIGNING_CA_NAME` para tu CA. Sustituye los valores de ejemplo y protege el archivo `.env`.

Si una CA privada firma el certificado HTTPS de la API REST de RouterOS, guarda el certificado público de esa CA (sin la clave privada) en el host como `./routeros-ca.pem`. En `docker-compose.yml`, añade un montaje de solo lectura en `services.tikra.volumes` junto al volumen de datos existente:

```yaml
    volumes:
      - tikra-data:/data
      - ./routeros-ca.pem:/config/routeros-ca.pem:ro
```

En `.env`, define `TIKRA_MIKROTIK_TLS_CA_FILE=/config/routeros-ca.pem` con la ruta dentro del contenedor. Mantén activada la verificación TLS. Consulta la [guía para usar una CA privada con Docker Compose](https://xpyctee.github.io/Tikra/docs/routeros/#private-rest-ca-with-docker-compose).

> [!WARNING]
> Por defecto, RouterOS firma los certificados. Necesitas la dirección del router, credenciales REST y una CA existente. Limita el acceso del usuario REST a la IP del contenedor o del host de Tikra con `address=CONTAINER_IP`; de lo contrario, otros equipos podrían reutilizar sus credenciales. Consulta la [guía completa](https://xpyctee.github.io/Tikra/docs/routeros/#preparing-routeros). Usa HTTPS con verificación del certificado para la API REST de RouterOS. HTTP expone las credenciales; úsalo solo en una red de pruebas de confianza. Nunca uses la CA de prueba del modo de depuración en producción.

4. Inicia Tikra:

```bash
docker compose up -d
docker compose logs -f tikra
```

5. En este laboratorio con HTTP, configura el DNS para que `acme.example.com` apunte a Tikra y `server.example.com` al cliente ACME. Permite que Tikra acceda al puerto 80 del cliente para HTTP-01. La URL del directorio es `http://acme.example.com:8000/directory`. Si activaste EAB, configura las credenciales correspondientes en el cliente. Los equipos que usen los certificados deben confiar en la CA de RouterOS.

Con acme.sh instalado, el puerto 80 libre y permisos para abrirlo en el cliente, solicita un certificado en modo autónomo:

```bash
acme.sh --issue --standalone -d server.example.com --server http://acme.example.com:8000/directory
```

También puedes usar el cliente ACME integrado de RouterOS si Tikra puede acceder a él para validar el desafío HTTP-01:

```routeros
/certificate/add-acme name=tikra-test directory-url="http://acme.example.com:8000/directory" domain-names=server.example.com
```

Para usar HTTPS, configura Tikra o un proxy inverso, el DNS, un certificado TLS de confianza y el puerto 443. Define `TIKRA_BASE_URL=https://acme.example.com` y usa `https://acme.example.com/directory`. Consulta la [configuración](https://xpyctee.github.io/Tikra/docs/configuration/) y el [flujo ACME](https://xpyctee.github.io/Tikra/docs/acme/).

## Compatibilidad

- **Probados:** [MikroTik RouterOS](https://xpyctee.github.io/Tikra/docs/integrations/routeros/), [Caddy](https://xpyctee.github.io/Tikra/docs/integrations/caddy/), [acme.sh](https://xpyctee.github.io/Tikra/docs/integrations/acme-sh/), [Proxmox VE](https://xpyctee.github.io/Tikra/docs/integrations/proxmox/), [Posh-ACME](https://xpyctee.github.io/Tikra/docs/integrations/posh-acme/).
- **Sin verificar:** [Certbot](https://xpyctee.github.io/Tikra/docs/integrations/certbot/), [lego](https://xpyctee.github.io/Tikra/docs/integrations/lego/), Traefik, win-acme. No se garantiza la compatibilidad.

## Documentación

- [Descripción general](https://xpyctee.github.io/Tikra/docs/) · [Instalación](https://xpyctee.github.io/Tikra/docs/install/) · [Configuración](https://xpyctee.github.io/Tikra/docs/configuration/)
- [CA de RouterOS](https://xpyctee.github.io/Tikra/docs/routeros/) · [Flujo ACME](https://xpyctee.github.io/Tikra/docs/acme/) · [Integraciones](https://xpyctee.github.io/Tikra/docs/integrations/) · [Preguntas frecuentes](https://xpyctee.github.io/Tikra/docs/faq/)

## Desarrollo

Sigue las instrucciones de [CONTRIBUTING.md](CONTRIBUTING.md) para configurar un entorno virtual y el archivo `.env`. Después, ejecuta:

```bash
.venv/bin/python -m tikra
.venv/bin/python -m pytest -q
```

## Cómo contribuir

Puedes abrir una incidencia o enviar un pull request. Consulta [CONTRIBUTING.md](CONTRIBUTING.md).

## Seguridad

Comunica las vulnerabilidades en privado siguiendo las instrucciones de [SECURITY.md](SECURITY.md). Evita publicar detalles en incidencias públicas.

## Apoyo al proyecto

<details>
<summary>Apoyar económicamente el proyecto</summary>

- USDT (TON network): `UQCyONkweyRW7xsMdIIIXckyIgJZE4PGMw6l3vthfQ1O6VyD`
- USDT (TRC20 network): `TH6CTQm3Hzuz4mswgDm5Bu5BkScUmp7mjz`
- Gram: `UQCyONkweyRW7xsMdIIIXckyIgJZE4PGMw6l3vthfQ1O6VyD`

¡Gracias por tu apoyo!

</details>

## Licencia

Este proyecto se distribuye bajo la licencia MIT. Consulta el texto completo en [LICENSE](LICENSE).
