# osiServ

[![Сертификат VK Education Вадима Коробова за 2026 год. Открыть PDF](docs/vk-education-certificate.png)](docs/vk-education-certificate.pdf)

[**Сертификат VK Education (PDF)**](docs/vk-education-certificate.pdf) подтверждает, что Вадим Коробов успешно завершил практический проект «Сервис для скачивания OCI-совместимых образов с поддержкой gossip-протокола» в 2026 году.

Распределённый кеш OCI-образов для Docker и Podman. Клиент указывает адрес узла и псевдоним registry в имени образа. Docker также может использовать [зеркало публичных образов Docker Hub](docs/docker-mirror.md) для pull без префикса. Узлы обмениваются сведениями о слоях через gossip и передают содержимое по mTLS. При первом обращении к слою прокси проверяет SHA-256 перед публикацией в кеше.

В [Kubernetes с containerd](docs/kubernetes.md) kubelet загружает образ по digest через HTTPS-прокси на рабочем узле с авторизацией из imagePullSecrets.

Разработка ведётся по спецификации (SDD). [Инструкции для агента](AGENTS.md) связывают требования [задания](docs/task.txt), [архитектуру](docs/architecture.md), критерии [плана](docs/development-plan.md) и результаты [проверок](docs/progress.md) с отдельным коммитом каждого этапа.

[Технический отчёт и графики](docs/report.md) · [Запись терминала](docs/demo.cast) · [Архитектура](docs/architecture.md)

## Запуск трёх узлов

На выделенном Linux-хосте подготовьте [зависимости стенда](docs/compose.md). Для сборки нужен Go 1.27.5. Из корня репозитория выполните

```sh
make cluster-up UPSTREAM_BPS=1048576
make cluster-check
```

Первая команда собирает образ osiserv:lab и ограничивает скорость чтения из registry до 1 МиБ/с на запрос. Вторая публикует тестовый образ и проверяет сервисы. Порты узлов 15001–15003 доступны на 127.0.0.1. Секреты и CA находятся в .work/cluster. Используйте отдельные клиентские хранилища и не публикуйте этот каталог.

## Docker

Запустите выделенный клиентский dockerd с переменной окружения SSL_CERT_FILE, указывающей на абсолютный путь к .work/cluster/ca.crt. Направьте DOCKER_HOST на его сокет. Для локальной авторизации используйте временный каталог конфигурации.

```sh
export DOCKER_CONFIG="$(mktemp -d)"
host=127.0.0.1:15001
docker login -u tester --password-stdin "$host" < .work/cluster/tester.password
docker pull "$host/hub/team/demo:v1"
docker logout "$host"
```

## Podman

Во втором клиентском хранилище обратитесь к тому же репозиторию через соседний узел. Параметр cert-dir указывает на каталог доверенного CA.

```sh
host=127.0.0.1:15002
ca="$(mktemp -d)"
cp .work/cluster/ca.crt "$ca/"
podman login --cert-dir "$ca" -u tester --password-stdin "$host" < .work/cluster/tester.password
podman pull --cert-dir "$ca" "$host/hub/team/demo:v1"
podman logout "$host"
curl -fsS http://127.0.0.1:19002/metrics | grep '^osiserv_received_bytes_total'
```

Сравните приращение счётчиков peer и registry до и после pull. Для проверки приватного registry замените hub на corp. Слой может уже присутствовать после проверки стенда. Для измерения с пустым кешем используйте [сценарий отчёта](docs/report.md). Верните Docker CLI к демону стенда и выполните `make cluster-down`. Тома сохраняются.

## Настройка и разработка

- [Настройка TLS, ACL, registry и gossip](docs/configuration.md) и [пример прокси](configs/proxy.example.yaml)
- [Проверки](docs/testing.md) и [правила разработки](AGENTS.md)
- [Задание](docs/task.txt), [план](docs/development-plan.md), [решения](docs/decisions/0001-design.md) и [журнал](docs/progress.md)
