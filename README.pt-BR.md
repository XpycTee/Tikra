<h1 align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/banners/readme-pt-br-dark.svg"><img src="docs/assets/banners/readme-pt-br-light.svg" alt="Tikra — servidor ACME auto-hospedado para MikroTik RouterOS"></picture>
</h1>
<p align="center"><a href="README.md">English</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português (Brasil)</a> · <a href="README.ru.md">Русский</a></p>
<p align="center">
  <a href="https://github.com/XpycTee/Tikra/releases"><img alt="Versão mais recente, incluindo pré-lançamentos" src="https://img.shields.io/github/v/release/XpycTee/Tikra?include_prereleases&style=flat-square"></a>
  <a href="https://github.com/XpycTee/Tikra/actions/workflows/tests.yml"><img alt="Testes" src="https://img.shields.io/github/actions/workflow/status/XpycTee/Tikra/tests.yml?branch=main&style=flat-square&label=tests"></a>
  <a href="https://github.com/XpycTee/Tikra/pkgs/container/tikra"><img alt="Contêiner no GHCR" src="https://img.shields.io/badge/GHCR-xpyctee%2Ftikra-blue?style=flat-square"></a>
  <a href="LICENSE"><img alt="Licença MIT" src="https://img.shields.io/badge/license-MIT-green?style=flat-square"></a>
</p>
<p align="center"><a href="https://xpyctee.github.io/Tikra/">Site</a> · <a href="https://xpyctee.github.io/Tikra/docs/">Documentação</a> · <a href="#início-rápido">Início rápido</a> · <a href="https://github.com/XpycTee/Tikra/releases">Versões</a></p>

> Em caso de divergência, prevalece a [versão original em inglês](README.md).

**Transforme a autoridade certificadora (AC) do MikroTik RouterOS em um servidor ACME.** O Tikra é uma autoridade de registro ACME v2 leve que você pode hospedar na própria rede. Ele valida as solicitações de assinatura de certificado (CSR) e as envia à AC do RouterOS. Os clientes ACME podem renovar os certificados automaticamente. A chave privada da AC permanece no RouterOS.

**Testado com:** MikroTik RouterOS · Caddy · acme.sh · Proxmox VE · Posh-ACME

## Recursos

<table>
<tr><td><img src="docs/assets/icons/acme.svg" width="32" alt=""> <strong>ACME v2</strong><br>Emissão automática de certificados com clientes padrão.</td><td><img src="docs/assets/icons/certificate.svg" width="32" alt=""> <strong>AC do RouterOS</strong><br>Assinatura com a autoridade certificadora que você já usa.</td></tr>
<tr><td><img src="docs/assets/icons/validation.svg" width="32" alt=""> <strong>Validação</strong><br>Desafios HTTP-01, DNS-01 e TLS-ALPN-01.</td><td><img src="docs/assets/icons/access-control.svg" width="32" alt=""> <strong>Controle de acesso</strong><br>Vinculação de contas externas (EAB) e lista de domínios permitidos.</td></tr>
<tr><td><img src="docs/assets/icons/container.svg" width="32" alt=""> <strong>Contêineres</strong><br>Instalação com Docker Compose ou em um contêiner do RouterOS.</td><td><img src="docs/assets/icons/https.svg" width="32" alt=""> <strong>HTTPS</strong><br>HTTPS direto opcional com certificados configurados manualmente ou emitidos automaticamente.</td></tr>
</table>

## Arquitetura

<picture><source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/assets/architecture-pt-br-mobile-dark.svg"><source media="(max-width: 600px)" srcset="docs/assets/architecture-pt-br-mobile-light.svg"><source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-pt-br-dark.svg"><img src="docs/assets/architecture-pt-br-light.svg" alt="O Tikra valida as solicitações dos clientes ACME e pede à AC do RouterOS que assine os certificados"></picture>

## Início rápido

1. Instale o Docker Compose e siga o [guia de configuração da AC do RouterOS](https://xpyctee.github.io/Tikra/docs/routeros/#preparing-routeros) para preparar a AC existente e criar um usuário exclusivo para a API REST. Para executar o Tikra no próprio roteador, consulte o **[guia de instalação em um contêiner do RouterOS](https://xpyctee.github.io/Tikra/docs/install/#mikrotik-container)**.

2. Na raiz do repositório clonado, copie a configuração de exemplo:

```bash
cp example.env .env
```

3. **Antes de iniciar o Tikra**, edite o arquivo `.env`. Defina `TIKRA_BASE_URL=http://acme.example.com:8000` e inclua `server.example.com` em `TIKRA_ALLOWED_DOMAINS`. Configure `TIKRA_MIKROTIK_URL`, `TIKRA_MIKROTIK_USER`, `TIKRA_MIKROTIK_PASSWORD` e `TIKRA_MIKROTIK_SIGNING_CA_NAME` para a sua AC. Substitua os valores de exemplo e restrinja o acesso ao arquivo `.env`.

Se uma AC privada assina o certificado HTTPS da API REST do RouterOS, salve o certificado público dessa AC (sem a chave privada) no host como `./routeros-ca.pem`. Em `docker-compose.yml`, adicione uma montagem somente leitura em `services.tikra.volumes` junto ao volume de dados existente:

```yaml
    volumes:
      - tikra-data:/data
      - ./routeros-ca.pem:/config/routeros-ca.pem:ro
```

Em `.env`, defina `TIKRA_MIKROTIK_TLS_CA_FILE=/config/routeros-ca.pem` com o caminho dentro do contêiner. Mantenha a verificação TLS ativada. Consulte o [guia para usar uma AC privada com Docker Compose](https://xpyctee.github.io/Tikra/docs/routeros/#private-rest-ca-with-docker-compose).

> [!WARNING]
> Por padrão, o RouterOS assina os certificados. Você precisa do endereço do roteador, das credenciais REST e de uma AC existente. Restrinja o acesso do usuário REST ao IP do contêiner ou do host do Tikra com `address=CONTAINER_IP`; caso contrário, outras máquinas poderão reutilizar as credenciais. Consulte o [guia completo](https://xpyctee.github.io/Tikra/docs/routeros/#preparing-routeros). Use HTTPS com verificação de certificado para a API REST do RouterOS. O HTTP expõe as credenciais; use-o apenas em uma rede de testes confiável. Nunca use a AC de teste do modo de depuração em produção.

4. Inicie o Tikra:

```bash
docker compose up -d
docker compose logs -f tikra
```

5. Neste ambiente de testes com HTTP, configure o DNS para que `acme.example.com` aponte para o Tikra e `server.example.com` para o cliente ACME. Permita que o Tikra acesse a porta 80 do cliente para HTTP-01. A URL do diretório é `http://acme.example.com:8000/directory`. Se você ativou o EAB, configure as credenciais correspondentes no cliente. Os dispositivos que usarem os certificados devem confiar na AC do RouterOS.

Com o acme.sh instalado, a porta 80 livre e permissão para abri-la no cliente, solicite um certificado no modo autônomo:

```bash
acme.sh --issue --standalone -d server.example.com --server http://acme.example.com:8000/directory
```

Você também pode usar o cliente ACME integrado do RouterOS se o Tikra conseguir acessá-lo para validar o desafio HTTP-01:

```routeros
/certificate/add-acme name=tikra-test directory-url="http://acme.example.com:8000/directory" domain-names=server.example.com
```

Para usar HTTPS, configure o Tikra ou um proxy reverso, o DNS, um certificado TLS confiável e a porta 443. Defina `TIKRA_BASE_URL=https://acme.example.com` e use `https://acme.example.com/directory`. Consulte a [configuração](https://xpyctee.github.io/Tikra/docs/configuration/) e o [fluxo ACME](https://xpyctee.github.io/Tikra/docs/acme/).

## Compatibilidade

- **Testados:** [MikroTik RouterOS](https://xpyctee.github.io/Tikra/docs/integrations/routeros/), [Caddy](https://xpyctee.github.io/Tikra/docs/integrations/caddy/), [acme.sh](https://xpyctee.github.io/Tikra/docs/integrations/acme-sh/), [Proxmox VE](https://xpyctee.github.io/Tikra/docs/integrations/proxmox/), [Posh-ACME](https://xpyctee.github.io/Tikra/docs/integrations/posh-acme/).
- **Não verificados:** [Certbot](https://xpyctee.github.io/Tikra/docs/integrations/certbot/), [lego](https://xpyctee.github.io/Tikra/docs/integrations/lego/), Traefik, win-acme. A compatibilidade não é garantida.

## Documentação

- [Visão geral](https://xpyctee.github.io/Tikra/docs/) · [Instalação](https://xpyctee.github.io/Tikra/docs/install/) · [Configuração](https://xpyctee.github.io/Tikra/docs/configuration/)
- [AC do RouterOS](https://xpyctee.github.io/Tikra/docs/routeros/) · [Fluxo ACME](https://xpyctee.github.io/Tikra/docs/acme/) · [Integrações](https://xpyctee.github.io/Tikra/docs/integrations/) · [Perguntas frequentes](https://xpyctee.github.io/Tikra/docs/faq/)

## Desenvolvimento

Siga as instruções de [CONTRIBUTING.md](CONTRIBUTING.md) para configurar um ambiente virtual e o arquivo `.env`. Em seguida, execute:

```bash
.venv/bin/python -m tikra
.venv/bin/python -m pytest -q
```

## Como contribuir

Você pode abrir uma issue ou enviar um pull request. Consulte [CONTRIBUTING.md](CONTRIBUTING.md).

## Segurança

Relate vulnerabilidades em particular, conforme as instruções de [SECURITY.md](SECURITY.md). Evite divulgar detalhes em issues públicas.

## Apoie o projeto

<details>
<summary>Apoiar o projeto financeiramente</summary>

- USDT (TON network): `UQCyONkweyRW7xsMdIIIXckyIgJZE4PGMw6l3vthfQ1O6VyD`
- USDT (TRC20 network): `TH6CTQm3Hzuz4mswgDm5Bu5BkScUmp7mjz`
- Gram: `UQCyONkweyRW7xsMdIIIXckyIgJZE4PGMw6l3vthfQ1O6VyD`

Agradecemos o seu apoio!

</details>

## Licença

Este projeto é distribuído sob a licença MIT. Consulte o texto completo em [LICENSE](LICENSE).
