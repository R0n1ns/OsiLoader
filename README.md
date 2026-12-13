# osiServ

Распределённый кеш OCI-образов на Go 1.27. Цель проекта — ускорить повторный pull на соседнем узле без повторного скачивания слоёв из registry.

Запуск административного сервера из корня проекта через `go run ./cmd/osiserv -config configs/config.example.yaml`. Проверьте `http://127.0.0.1:9090/healthz` и `http://127.0.0.1:9090/readyz`. Для остановки нажмите Ctrl+C. На этапе 01 готовность относится только к административному серверу.

Для `make verify` нужны Go 1.27, компилятор C для race detector и golangci-lint v2.14.0, собранный Go 1.27. Путь к линтеру можно задать переменной GOLANGCI_LINT.

- [Задание](docs/task.txt)
- [Устройство узла](docs/architecture.md) и [решения](docs/decisions/0001-design.md)
- [План](docs/development-plan.md) и [текущее состояние](docs/progress.md)
- [Проверки](docs/testing.md) и [правила разработки](AGENTS.md)

Для одноузлового прокси [подготовьте сертификаты, пароли и ACL](docs/configuration.md), адаптируйте `configs/proxy.example.yaml` и запустите `go run ./cmd/osiserv -config configs/proxy.example.yaml`. После настройки доверия к CA войдите через `docker login localhost:5000` и скачайте `docker pull localhost:5000/corp/team/app:v1`. Для Podman используется тот же адрес.
